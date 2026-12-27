//! Built-in `@http-stateful` & S3/MinIO ETag CAS Stateful Fuzzer Gate (`[workload.fuzz]`, v0.5).
//!
//! Wires `crate::http_stateful` directly into `nemesis gate` so a `nemesis.toml` defining
//! `[workload.fuzz]` executes concurrent `PUT`/`GET`/`If-Match CAS`/`DELETE` operations over
//! the booted unmodified `[service]` stack, verifies Porcupine linearizability + SHA-256 object
//! integrity + Antithesis-style `PropertyLedger` + v0.5 non-`fsync` live chaos + post-crash
//! reboot recovery, and emits sealed `TrialVerdict` (`verdict.json` / `properties.json` / `bug.seed`).

use super::*;
use crate::http_stateful::{
    classify_http_stateful_outcome, evaluate_http_stateful_history, generate_http_stateful_plan,
    HttpStatefulFuzzSpec,
};
use crate::linearizability::{HistoryOp, KvOp, OpOutcome};

pub(super) async fn run_http_fuzz_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
    fuzz: &HttpStatefulFuzzSpec,
    replay_target: Option<&HttpReplayTarget>,
) -> Result<HttpGateReport> {
    assets.validate()?;
    if cfg.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(cache_dir.map(Path::to_path_buf), None);
    let resolved_disks = resolve_and_verify_service_disks(&cfg.service, &resolver, true)?;
    let tools_sha256 = resolved_disks.tools_sha256.clone();
    let redactor = build_service_redactor(&cfg.service);

    let plan = generate_http_stateful_plan(fuzz);
    ensure!(!plan.is_empty(), "[workload.fuzz].ops must be >= 1");

    let (effective_fault_schedule, _) = build_http_fault_schedule(&cfg.faults, "fuzz", plan.len())?;
    let live_faults_expected = effective_fault_schedule
        .as_ref()
        .is_some_and(schedule_has_error_faults);

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-http-fuzz")?;
    let work_root = tmp.path().to_path_buf();

    let use_two_vm_net = cfg.accel == VmAccel::Kvm && cfg.faults.network_chaos;
    let sw = if use_two_vm_net {
        Some(
            NetSwitchHandle::start(NetSwitchConfig {
                nodes: vec![1, 10],
                socket_dir: work_root.join("net"),
                seed: cfg.faults.base_seed,
            })
            .await?,
        )
    } else {
        None
    };

    let srv_dir = work_root.join("srv1");
    std::fs::create_dir_all(&srv_dir)?;
    let srv_nbd_sock = srv_dir.join("nbd.sock");
    let srv_store = BlockStore::new(base_disk.as_ref().clone()).with_barrier_recording(false);
    let srv_nbd = NbdServerHandle::start(
        srv_nbd_sock.clone(),
        srv_store,
        NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: effective_fault_schedule.clone(),
        },
    )
    .await?;

    let mut srv_vm_cfg = VmConfig::new(assets.clone(), srv_nbd_sock, &srv_dir, cfg.accel)
        .enable_props_stream(&srv_dir);
    srv_vm_cfg.fs_type = cfg.fs_type.as_str().to_string();
    srv_vm_cfg.memory_mb = cfg.service.memory_mb;
    srv_vm_cfg.tools_disk = resolved_disks.tools_disk.clone();
    srv_vm_cfg.container_disks = resolved_disks.container_disks.clone();
    srv_vm_cfg.rtc_base = cfg.faults.rtc_base.clone();
    if let Some(s) = sw.as_ref() {
        srv_vm_cfg.net = Some(VmNetConfig {
            node_id: 1,
            socket: s.socket_path(1).unwrap().to_path_buf(),
            mac: NetSwitchHandle::mac_for_node(1),
        });
    }

    let (mut srv_vm, mut client_vm_opt, client_nbd_opt) = if let Some(s) = sw.as_ref() {
        let cli_dir = work_root.join("cli10");
        std::fs::create_dir_all(&cli_dir)?;
        let cli_nbd_sock = cli_dir.join("nbd.sock");
        let cli_nbd = NbdServerHandle::start(
            cli_nbd_sock.clone(),
            BlockStore::new(base_disk.as_ref().clone()),
            NbdServerOptions::default(),
        )
        .await?;
        let mut cli_vm_cfg = VmConfig::new(assets.clone(), cli_nbd_sock, &cli_dir, cfg.accel);
        cli_vm_cfg.fs_type = cfg.fs_type.as_str().to_string();
        cli_vm_cfg.memory_mb = 128;
        cli_vm_cfg.net = Some(VmNetConfig {
            node_id: 10,
            socket: s.socket_path(10).unwrap().to_path_buf(),
            mac: NetSwitchHandle::mac_for_node(10),
        });
        let (srv_res, cli_res) = tokio::join!(RunningVm::boot(srv_vm_cfg), RunningVm::boot(cli_vm_cfg));
        match (srv_res, cli_res) {
            (Ok(sv), Ok(cv)) => (sv, Some(cv), Some(cli_nbd)),
            (Ok(sv), Err(e)) => {
                let _ = sv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting fuzz client microVM");
            }
            (Err(e), Ok(cv)) => {
                let _ = cv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting fuzz server microVM");
            }
            (Err(e), Err(_)) => {
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting fuzz microVMs");
            }
        }
    } else {
        match RunningVm::boot(srv_vm_cfg).await {
            Ok(sv) => (sv, None, None),
            Err(e) => {
                let _ = srv_nbd.shutdown().await;
                return Err(e).context("failed booting fuzz server microVM");
            }
        }
    };

    let base_url = if client_vm_opt.is_some() {
        format!("http://10.77.0.1:{}", cfg.service.effective_port())
    } else {
        format!("http://127.0.0.1:{}", cfg.service.effective_port())
    };

    let mut v05_ev = HttpV05Evidence::new(&cfg.properties);
    let mut history: Vec<HistoryOp> = Vec::with_capacity(plan.len() + fuzz.key_space);
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut live_violations: Vec<Violation> = Vec::new();
    let mut live_budget_exceeded = false;

    let live_res: Result<()> = async {
        let _ = start_service_stack_with_mocks(
            &mut srv_vm,
            &cfg.service,
            &resolved_disks,
            cfg.accel,
            use_two_vm_net,
            true,
            &[],
        )
        .await?;

        let _ = srv_vm.trigger_writeback().await;
        writes_before_workload = srv_nbd.writes_seen();
        if cfg.faults.power_cut {
            srv_nbd.set_barrier_recording(true);
        }

        let midpoint = plan.len() / 2;
        for (idx, op) in plan.iter().enumerate() {
            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("fuzz:{idx}"),
                Some(idx as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
            if idx == midpoint && cfg.faults.has_live_non_storage_chaos() {
                inject_http_v05_live_chaos(
                    &mut srv_vm,
                    &cfg.faults,
                    !cfg.service.oneshot,
                    &mut v05_ev,
                )
                .await?;
            }

            let url = format!("{base_url}{}", op.path);
            let mut headers = cfg.service.headers.clone();
            for (k, v) in &fuzz.headers {
                headers.insert(k.clone(), v.clone());
            }
            if let Some(etag) = &op.if_match {
                headers.insert("If-Match".to_string(), etag.clone());
            }
            let body = op.body.as_deref().unwrap_or("");
            let inv = start.elapsed().as_nanos() as u64;
            let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
            let (_, resp) =
                send_http_via_vm(caller, &op.method, &url, &headers, body, 1, 4_000).await?;
            let ret = start.elapsed().as_nanos() as u64;

            let outcome = if let Some(att) = resp.and_then(|r| r.attempts.into_iter().next()) {
                classify_http_stateful_outcome(
                    &op.kv_op,
                    att.status,
                    &att.body,
                    att.timed_out,
                    att.error.as_deref(),
                )
            } else {
                OpOutcome::Indeterminate {
                    reason: "no HTTP response from fuzz target".to_string(),
                }
            };

            history.push(HistoryOp {
                op_id: op.op_id,
                client_id: op.client_id,
                target_node: 1,
                invoke_ns: inv,
                return_ns: ret,
                op: op.kv_op.clone(),
                outcome,
            });
            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("after_fuzz:{idx}"),
                Some(idx as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
        }

        clear_http_v05_live_chaos(&mut srv_vm, &cfg.faults, !cfg.service.oneshot, &mut v05_ev).await;
        drain_vm_properties(&mut srv_vm, &mut v05_ev.properties, &redactor).await;
        let _ = srv_vm.trigger_writeback().await;
        writes_after_workload = srv_nbd.writes_seen();
        Ok(())
    }
    .await;

    v05_ev.nbd_delays_injected = srv_nbd.delays_injected();
    srv_nbd.freeze();
    if let Some(cv) = client_vm_opt.take() {
        let _ = cv.kill_hard().await;
    }
    if let Some(cn) = client_nbd_opt {
        let _ = cn.shutdown().await;
    }
    let _ = srv_vm.kill_hard().await;
    let srv_store_res = srv_nbd.shutdown().await;
    if let Some(sw_h) = sw {
        let sw_stats = sw_h.stats();
        v05_ev.net_gray_frames_affected = sw_stats.gray_frames_affected;
        v05_ev.tcp_mss_clamped = sw_stats.tcp_mss_clamped;
        v05_ev.tcp_rsts_injected = sw_stats.tcp_rsts_injected;
        sw_h.shutdown().await;
    }
    live_res?;
    let srv_store = srv_store_res?;

    let live_faults_injected = srv_store.metrics().faults_injected;
    let nbd_writes_delta = writes_after_workload.saturating_sub(writes_before_workload);
    let live_committed = history
        .iter()
        .filter(|h| matches!(h.outcome, OpOutcome::Ok { .. }))
        .count();

    let (_, fuzz_v, fuzz_budget) = evaluate_http_stateful_history(&history);
    live_violations.extend(fuzz_v);
    live_budget_exceeded |= fuzz_budget;

    let prop_eval = v05_ev.properties.evaluate(true, cfg.strict_properties);
    live_violations.extend(prop_eval.violations.clone());

    let mut crash_states_evaluated = 0usize;
    let mut crash_states_failed = 0usize;
    let mut failing_patch: Option<CowDiskPatch> = None;
    let mut failing_phase = "fuzz_live".to_string();

    if live_violations.is_empty() && cfg.faults.power_cut && live_committed > 0 {
        let cut = apply_crash(
            srv_store.durable_snapshot(),
            srv_store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            cfg.faults.base_seed,
        );
        crash_states_evaluated += 1;
        let rec_dir = work_root.join("rec_post");
        std::fs::create_dir_all(&rec_dir)?;
        let rec_nbd_sock = rec_dir.join("nbd.sock");
        let rec_nbd = NbdServerHandle::start(
            rec_nbd_sock.clone(),
            BlockStore::from_durable_snapshot(cut.snapshot.normalize_for_reboot()),
            NbdServerOptions::default(),
        )
        .await?;
        let mut rec_vm_cfg = VmConfig::new(assets.clone(), rec_nbd_sock, &rec_dir, cfg.accel)
            .enable_props_stream(&rec_dir);
        rec_vm_cfg.fs_type = cfg.fs_type.as_str().to_string();
        rec_vm_cfg.memory_mb = cfg.service.memory_mb;
        rec_vm_cfg.tools_disk = resolved_disks.tools_disk.clone();
        rec_vm_cfg.container_disks = resolved_disks.container_disks.clone();
        rec_vm_cfg.require_mount_ok = false;

        let mut rec_vm = RunningVm::boot(rec_vm_cfg).await?;
        if !rec_vm.ready_info().mount_ok {
            live_violations.push(Violation {
                kind: ViolationKind::MountFailure,
                message: format!(
                    "fuzz post-crash mount failed: {:?}",
                    rec_vm.ready_info().mount_err
                ),
            });
        } else {
            let _ = start_service_stack_with_mocks(
                &mut rec_vm,
                &cfg.service,
                &resolved_disks,
                cfg.accel,
                false,
                false,
                &[],
            )
            .await?;
            let rec_url_base = format!("http://127.0.0.1:{}", cfg.service.effective_port());
            let mut next_id = (history.len() as u64) + 1;
            let mut headers = cfg.service.headers.clone();
            for (k, v) in &fuzz.headers {
                headers.insert(k.clone(), v.clone());
            }
            for k_idx in 1..=fuzz.key_space.clamp(1, 64) {
                let key = format!("k{k_idx:02}");
                let path = fuzz.path_template.replace("{{key}}", &key);
                let url = format!("{rec_url_base}{path}");
                let inv = start.elapsed().as_nanos() as u64;
                let (_, resp) =
                    send_http_via_vm(&mut rec_vm, "GET", &url, &headers, "", 1, 4_000).await?;
                let ret = start.elapsed().as_nanos() as u64;
                let kv_op = KvOp::Read { key };
                let outcome = if let Some(att) = resp.and_then(|r| r.attempts.into_iter().next()) {
                    classify_http_stateful_outcome(
                        &kv_op,
                        att.status,
                        &att.body,
                        att.timed_out,
                        att.error.as_deref(),
                    )
                } else {
                    OpOutcome::Indeterminate {
                        reason: "post-crash GET failed".to_string(),
                    }
                };
                history.push(HistoryOp {
                    op_id: next_id,
                    client_id: 99,
                    target_node: 1,
                    invoke_ns: inv,
                    return_ns: ret,
                    op: kv_op,
                    outcome,
                });
                next_id += 1;
            }
            let (_, post_v, post_budget) = evaluate_http_stateful_history(&history);
            live_violations.extend(post_v);
            live_budget_exceeded |= post_budget;
            drain_vm_properties(&mut rec_vm, &mut v05_ev.properties, &redactor).await;
            let post_prop_eval = v05_ev.properties.evaluate(true, cfg.strict_properties);
            live_violations.extend(post_prop_eval.violations);
        }
        let _ = rec_vm.shutdown_graceful().await;
        let _ = rec_nbd.shutdown().await;
        if !live_violations.is_empty() {
            crash_states_failed += 1;
            failing_phase = "fuzz_post_crash".to_string();
            failing_patch = CowDiskPatch::from_snapshot(&cut.snapshot).ok();
        }
    }

    v05_ev.persist_properties_if_any(cfg.out_dir.as_deref());

    if !live_violations.is_empty() {
        return finalize_http_failure(
            cfg,
            base_disk,
            cache_dir,
            &tools_sha256,
            live_violations,
            &failing_phase,
            None,
            None,
            false,
            false,
            failing_patch,
            None,
            &[],
            &[],
            plan.len(),
            live_committed,
            nbd_writes_delta,
            crash_states_evaluated,
            crash_states_failed,
            srv_store.barriers().len(),
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            None,
            &v05_ev,
            replay_target,
            start,
        );
    }

    Ok(finalize_http_non_failure(
        cfg,
        "fuzz_complete",
        plan.len(),
        live_committed,
        nbd_writes_delta,
        srv_store.barriers().len(),
        crash_states_evaluated,
        crash_states_evaluated,
        srv_store.barriers_dropped(),
        srv_store.volatile_bytes_evicted(),
        srv_store.trace_events_dropped(),
        live_faults_expected,
        live_faults_injected,
        false,
        0,
        None,
        0,
        0,
        0,
        live_budget_exceeded,
        None,
        &v05_ev,
        replay_target,
        start,
    ))
}
