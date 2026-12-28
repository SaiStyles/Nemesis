//! Built-in Concurrent `@http-stateful` & S3/MinIO ETag CAS Stateful Fuzzer Gate (`[workload.fuzz]`, v0.5).
//!
//! Wires `crate::http_stateful` directly into `nemesis gate` with TRUE concurrent multi-client
//! execution:
//! - On KVM (2-VM `nemesis-net` topology): converts Client VM 10 into an `id`-multiplexed
//!   `MultiplexedVm` and spawns `fuzz.concurrency` (`1..=8`) simultaneous Tokio worker tasks
//!   issuing overlapping `PUT`/`GET`/`If-Match CAS`/`DELETE` requests over `10.77.0.1` while
//!   Server VM 1 concurrently stamps `OpMarker` barriers and injects armed v0.5 live chaos
//!   (clock step, cgroup freeze, CPU throttle, memory pressure, OOMKill + safe auto-restart, slow disk)!
//! - On 1-VM TCG fallback: fans out concurrent worker waves over a `MultiplexedVm` on loopback.
//! - Verifies overlapping `[invoke_ns, return_ns]` history via Porcupine linearizability + SHA-256
//!   object integrity + `PropertyLedger` + post-power-cut cold reboot durability!

use super::*;
use crate::http_stateful::{
    classify_http_stateful_outcome, evaluate_http_stateful_history, generate_http_stateful_plan,
    HttpStatefulFuzzSpec, PlannedHttpFuzzOp,
};
use crate::linearizability::{HistoryOp, KvOp, OpOutcome};
use std::collections::VecDeque;
use std::sync::Mutex as StdMutex;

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
    let redactor = build_service_redactor_with_fuzz(&cfg.service, Some(fuzz));

    let plan = generate_http_stateful_plan(fuzz);
    ensure!(!plan.is_empty(), "[workload.fuzz].ops must be >= 1");

    let (effective_fault_schedule, _) = build_http_fault_schedule(&cfg.faults, "fuzz", plan.len())?;
    let live_faults_expected = effective_fault_schedule
        .as_ref()
        .is_some_and(schedule_has_error_faults);

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-http-fuzz")?;
    let work_root = tmp.path().to_path_buf();

    // Always use 2-VM topology on KVM so Client VM 10 runs `fuzz.concurrency` genuine simultaneous
    // HTTP client workers over `MultiplexedVm` while Server VM 1 concurrently runs live chaos!
    let use_two_vm_net = cfg.accel == VmAccel::Kvm;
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
    if cfg.faults.vm_pause_ms.is_some() {
        srv_vm_cfg = srv_vm_cfg.enable_qmp(&srv_dir);
    }
    srv_vm_cfg.fs_type = cfg.fs_type.as_str().to_string();
    srv_vm_cfg.memory_mb = cfg.service.memory_mb;
    srv_vm_cfg.vcpus = cfg.service.vcpus.clamp(1, 4);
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

    let (mut srv_vm, client_mux_opt, client_nbd_opt) = if let Some(s) = sw.as_ref() {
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
        let (srv_res, cli_res) =
            tokio::join!(RunningVm::boot(srv_vm_cfg), RunningVm::boot(cli_vm_cfg));
        match (srv_res, cli_res) {
            (Ok(sv), Ok(cv)) => match cv.into_multiplexed() {
                Ok(cmux) => (sv, Some(Arc::new(cmux)), Some(cli_nbd)),
                Err(e) => {
                    let _ = sv.kill_hard().await;
                    let _ = srv_nbd.shutdown().await;
                    let _ = cli_nbd.shutdown().await;
                    if let Some(sw_h) = sw {
                        sw_h.shutdown().await;
                    }
                    return Err(e).context("failed multiplexing fuzz client microVM");
                }
            },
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

    let base_url = if client_mux_opt.is_some() {
        format!("http://10.77.0.1:{}", cfg.service.effective_port())
    } else {
        format!("http://127.0.0.1:{}", cfg.service.effective_port())
    };

    let mut v05_ev = HttpV05Evidence::new(&cfg.properties);
    let mut history: Vec<HistoryOp> = Vec::with_capacity(plan.len() + fuzz.key_space);
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut writes_before_enospc_fill: Option<u64> = None;
    let mut live_enospc_fired = false;
    let mut live_violations: Vec<Violation> = Vec::new();
    let mut live_budget_exceeded = false;

    let live_res: Result<()> = async {
        let boot1_mock_endpoints = start_service_stack_with_mocks(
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

        let midpoint = cfg
            .faults
            .eio_at_op
            .unwrap_or(plan.len() / 2)
            .min(plan.len().saturating_sub(1));
        if let Some(cli_mux) = client_mux_opt.as_ref() {
            // TRUE CONCURRENT MULTI-CLIENT EXECUTION: split into pre-chaos (`0..midpoint`) and
            // post-chaos (`midpoint..plan.len()`) parallel waves so midpoint chaos (`disk_eio`,
            // `enospc`, `cgroup.freeze`, `oom_kill`, `clock_step`, `slow_disk`) is guaranteed to
            // overlap phase-2 workers with zero polling race and immediate panic propagation!
            let workers = fuzz.concurrency.clamp(1, 8);
            let hist_shared: Arc<StdMutex<Vec<HistoryOp>>> =
                Arc::new(StdMutex::new(Vec::with_capacity(plan.len())));
            let base_headers: BTreeMap<String, String> = {
                let mut h = cfg.service.headers.clone();
                for (k, v) in &fuzz.headers {
                    h.insert(k.clone(), v.clone());
                }
                h
            };

            let run_concurrent_wave = |wave_ops: Vec<(usize, PlannedHttpFuzzOp)>| {
                let queue: Arc<StdMutex<VecDeque<(usize, PlannedHttpFuzzOp)>>> =
                    Arc::new(StdMutex::new(wave_ops.into()));
                let mut set: JoinSet<Result<()>> = JoinSet::new();
                for wid in 0..workers {
                    let q = Arc::clone(&queue);
                    let hs = Arc::clone(&hist_shared);
                    let cmux = Arc::clone(cli_mux);
                    let burl = base_url.clone();
                    let bheaders = base_headers.clone();
                    set.spawn(async move {
                        loop {
                            let next = { q.lock().unwrap_or_else(|e| e.into_inner()).pop_front() };
                            let Some((_, op)) = next else {
                                break;
                            };
                            let url = format!("{burl}{}", op.path);
                            let mut headers = bheaders.clone();
                            if let Some(etag) = &op.if_match {
                                headers.insert("If-Match".to_string(), etag.clone());
                            }
                            let body = op.body.as_deref().unwrap_or("");
                            let op_json = serde_json::json!({
                                "method": op.method,
                                "url": url,
                                "headers": headers,
                                "body": body,
                                "concurrent": 1,
                            })
                            .to_string();
                            let inv = start.elapsed().as_nanos() as u64;
                            let out = cmux.client_op(wid as u8, "@http", &op_json, 4_000).await;
                            let ret = start.elapsed().as_nanos() as u64;
                            let outcome = match out {
                                Ok(o) => {
                                    if let Ok(resp) =
                                        serde_json::from_str::<GuestHttpResp>(&o.result_json)
                                    {
                                        if let Some(att) = resp.attempts.into_iter().next() {
                                            classify_http_stateful_outcome(
                                                &op.kv_op,
                                                att.status,
                                                &att.body,
                                                att.timed_out,
                                                att.error.as_deref(),
                                            )
                                        } else {
                                            OpOutcome::Indeterminate {
                                                reason: "empty HTTP attempt list".to_string(),
                                            }
                                        }
                                    } else {
                                        OpOutcome::Indeterminate {
                                            reason: o
                                                .error
                                                .unwrap_or_else(|| "malformed @http reply".to_string()),
                                        }
                                    }
                                }
                                Err(e) => OpOutcome::Indeterminate {
                                    reason: format!("client_op err: {e:#}"),
                                },
                            };
                            hs.lock().unwrap_or_else(|e| e.into_inner()).push(HistoryOp {
                                op_id: op.op_id,
                                client_id: (wid + 1) as u8,
                                target_node: 1,
                                invoke_ns: inv,
                                return_ns: ret,
                                op: op.kv_op,
                                outcome,
                            });
                        }
                        Ok(())
                    });
                }
                set
            };

            let indexed: Vec<(usize, PlannedHttpFuzzOp)> =
                plan.iter().cloned().enumerate().collect();
            let (wave1, wave2) = indexed.split_at(midpoint);
            let mut set1 = run_concurrent_wave(wave1.to_vec());
            while let Some(res) = set1.join_next().await {
                res.context("concurrent fuzz wave-1 worker panicked")??;
            }

            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("fuzz:{midpoint}"),
                Some(midpoint as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
            if cfg.faults.has_live_non_storage_chaos() {
                inject_http_v05_live_chaos(
                    &mut srv_vm,
                    &cfg.faults,
                    !cfg.service.oneshot,
                    &mut v05_ev,
                )
                .await?;
            }
            if cfg.faults.enospc {
                let _ = srv_vm.trigger_writeback().await;
                writes_before_enospc_fill = Some(srv_nbd.writes_seen());
                if srv_vm
                    .fill_disk(cfg.faults.enospc_leave_bytes)
                    .await
                    .is_ok()
                {
                    live_enospc_fired = true;
                }
            }

            let mut set2 = run_concurrent_wave(wave2.to_vec());
            while let Some(res) = set2.join_next().await {
                res.context("concurrent fuzz wave-2 worker panicked")??;
            }
            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("after_fuzz:{midpoint}"),
                Some(midpoint as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
            history = std::mem::take(&mut *hist_shared.lock().unwrap_or_else(|e| e.into_inner()));
        } else {
            // 1-VM TCG fallback: drive plan sequentially with midpoint chaos & ENOSPC injection.
            for (idx, op) in plan.iter().enumerate() {
                stamp_http_marker(
                    &mut srv_vm,
                    &srv_nbd,
                    &format!("fuzz:{idx}"),
                    Some(idx as u64),
                    MarkerFence::QuiesceInflight,
                )
                .await;
                if idx == midpoint {
                    if cfg.faults.has_live_non_storage_chaos() {
                        inject_http_v05_live_chaos(
                            &mut srv_vm,
                            &cfg.faults,
                            !cfg.service.oneshot,
                            &mut v05_ev,
                        )
                        .await?;
                    }
                    if cfg.faults.enospc {
                        let _ = srv_vm.trigger_writeback().await;
                        writes_before_enospc_fill = Some(srv_nbd.writes_seen());
                        if srv_vm
                            .fill_disk(cfg.faults.enospc_leave_bytes)
                            .await
                            .is_ok()
                        {
                            live_enospc_fired = true;
                        }
                    }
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
                let (_, resp) =
                    send_http_via_vm(&mut srv_vm, &op.method, &url, &headers, body, 1, 4_000)
                        .await?;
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
        }

        if let Err(e) = clear_http_v05_live_chaos(
            &mut srv_vm,
            &cfg.service,
            &resolved_disks,
            cfg.accel,
            use_two_vm_net,
            &cfg.faults,
            &boot1_mock_endpoints,
            &mut v05_ev,
        )
        .await
        {
            live_violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
        }
        if cfg.faults.enospc && cfg.faults.enospc_release_before_crash && live_enospc_fired {
            let _ = srv_vm.release_disk().await;
        }
        drain_vm_properties(&mut srv_vm, &mut v05_ev.properties, &redactor).await;
        let _ = srv_vm.trigger_writeback().await;
        writes_after_workload = srv_nbd.writes_seen();
        Ok(())
    }
    .await;

    v05_ev.nbd_delays_injected = srv_nbd.delays_injected();
    srv_nbd.freeze();
    if let Some(cm) = client_mux_opt {
        let _ = cm.kill_hard().await;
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
    let nbd_writes_delta = if let Some(pre_fill) = writes_before_enospc_fill {
        pre_fill.saturating_sub(writes_before_workload)
    } else {
        writes_after_workload.saturating_sub(writes_before_workload)
    };
    let live_committed = history
        .iter()
        .filter(|h| matches!(h.outcome, OpOutcome::Ok { .. }))
        .count();

    let (_, fuzz_v, fuzz_budget) = evaluate_http_stateful_history(&history);
    live_violations.extend(fuzz_v);
    live_budget_exceeded |= fuzz_budget;

    let boot1_prop_eval = v05_ev.properties.evaluate(false, false);
    live_violations.extend(boot1_prop_eval.violations);

    let pre_crash_history = history.clone();
    let mut crash_states_evaluated = 0usize;
    let mut crash_states_failed = 0usize;
    let mut failing_patch: Option<CowDiskPatch> = None;
    let mut failing_phase = "fuzz_live".to_string();
    let mut failing_policy_torn_4k = false;
    let want_torn = cfg.faults.torn_4k || replay_target.is_some_and(|rt| rt.require_torn_4k);
    let mut total_volatile_ops_torn = 0usize;
    let mut window_multipage_ops = 0usize;

    if live_violations.is_empty() && cfg.faults.power_cut && live_committed > 0 {
        let allow_pre_fs_err = live_faults_injected > 0 || live_enospc_fired;
        let mut candidates: Vec<(String, bool, DurableSnapshot, usize)> = Vec::new();
        let drop_cut = apply_crash(
            srv_store.durable_snapshot(),
            srv_store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            cfg.faults.base_seed,
        );
        candidates.push(("fuzz_post_crash".to_string(), false, drop_cut.snapshot, 0));

        if want_torn {
            // Evaluate TornWrite4K on the trailing volatile buffer (after all ops in
            // `pre_crash_history` completed) so Porcupine compares strictly consistent history
            // with zero false positives on crash-safe fsyncing DBs, while matching `hunt.rs`
            // `PowerCutTorn4k` seeds 1:1.
            let trailing_mp = srv_store
                .volatile_ops()
                .iter()
                .filter(|op| op.len > 4096)
                .count();
            window_multipage_ops = window_multipage_ops.saturating_add(trailing_mp);
            for (pat_idx, pat) in [Tear4kPattern::HeadOnly, Tear4kPattern::TailOnly]
                .into_iter()
                .enumerate()
            {
                let cut = apply_crash(
                    srv_store.durable_snapshot(),
                    srv_store.volatile_ops(),
                    &CrashPolicy::TornWrite4K {
                        keep_prob_pct: 100,
                        tear_prob_pct: 100,
                        pattern: pat,
                    },
                    cfg.faults.base_seed ^ ((pat_idx as u64) + 1),
                );
                if cut.volatile_ops_torn > 0 {
                    candidates.push((
                        format!("fuzz_torn4k_trailing_{pat_idx}"),
                        true,
                        cut.snapshot,
                        cut.volatile_ops_torn,
                    ));
                }
            }
        }

        for (c_idx, (phase_label, is_torn, snap_cand, torn_cnt)) in
            candidates.into_iter().enumerate()
        {
            crash_states_evaluated += 1;
            total_volatile_ops_torn = total_volatile_ops_torn.saturating_add(torn_cnt);
            let rec_dir = work_root.join(format!("rec_{c_idx}"));
            std::fs::create_dir_all(&rec_dir)?;
            let (rec_viols, rec_budget, rec_props) = evaluate_fuzz_recovery_candidate(
                assets,
                &cfg.service,
                fuzz,
                &resolved_disks,
                cfg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                allow_pre_fs_err,
                &rec_dir,
                snap_cand.clone(),
                pre_crash_history.clone(),
                &phase_label,
            )
            .await?;
            v05_ev.properties.merge(&rec_props);
            live_violations.extend(rec_viols);
            live_budget_exceeded |= rec_budget;
            if !live_violations.is_empty() {
                crash_states_failed += 1;
                failing_phase = phase_label;
                failing_policy_torn_4k = is_torn;
                failing_patch = CowDiskPatch::from_snapshot(&snap_cand).ok();
                break;
            }
        }
    }

    let agg_prop_eval = v05_ev.properties.evaluate(true, cfg.strict_properties);
    if !agg_prop_eval.violations.is_empty() {
        live_violations.extend(agg_prop_eval.violations);
        if failing_phase == "fuzz_live" && crash_states_evaluated > 0 {
            failing_phase = "fuzz_properties".to_string();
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
            failing_policy_torn_4k,
            false,
            failing_patch,
            None,
            &[],
            &[],
            &pre_crash_history,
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
        replay_target.is_some_and(|rt| rt.require_torn_4k) && cfg.faults.power_cut,
        total_volatile_ops_torn,
        Some(window_multipage_ops),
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

/// Shared post-crash recovery evaluator for `[workload.fuzz]` (used by live `fuzz.rs`,
/// `nemesis replay --exact-disk`, and `nemesis hunt` `PowerCut` branches).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_fuzz_recovery_candidate(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    fuzz: &HttpStatefulFuzzSpec,
    disks: &ResolvedServiceDisks,
    sqlite_integrity_check: Option<&str>,
    accel: VmAccel,
    fs_type: FsType,
    allow_preexisting_fs_errors: bool,
    work_dir: &Path,
    crashed_snapshot: DurableSnapshot,
    mut cut_history: Vec<HistoryOp>,
    phase: &str,
) -> Result<(Vec<Violation>, bool, crate::properties::PropertyLedger)> {
    std::fs::create_dir_all(work_dir)?;
    let nbd_sock = work_dir.join("nbd.sock");
    let pre_mount_fs_errors = crashed_snapshot
        .read_fs_superblock_health()
        .map(|h| u64::from(h.error_count))
        .unwrap_or(0);
    let allowed_baseline = if allow_preexisting_fs_errors {
        pre_mount_fs_errors
    } else {
        0
    };
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot()),
        NbdServerOptions::default(),
    )
    .await?;

    let mut rec_vm_cfg =
        VmConfig::new(assets.clone(), nbd_sock, work_dir, accel).enable_props_stream(work_dir);
    rec_vm_cfg.fs_type = fs_type.as_str().to_string();
    rec_vm_cfg.memory_mb = svc.memory_mb;
    rec_vm_cfg.vcpus = svc.vcpus.clamp(1, 4);
    rec_vm_cfg.tools_disk = disks.tools_disk.clone();
    rec_vm_cfg.container_disks = disks.container_disks.clone();
    rec_vm_cfg.require_mount_ok = false;

    let mut rec_vm = match RunningVm::boot(rec_vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e.context(format!("fuzz recovery VM harness failed to boot at {phase}")));
        }
    };

    let mut violations = Vec::new();
    let mut budget_exceeded = false;
    let mut rec_props = crate::properties::PropertyLedger::default();
    let rec_redactor = build_service_redactor_with_fuzz(svc, Some(fuzz));

    let body_res: Result<()> = async {
        let ready = rec_vm.ready_info().clone();
        if !ready.mount_ok {
            violations.push(Violation {
                kind: ViolationKind::MountFailure,
                message: format!(
                    "fuzz post-crash {} mount failed at {phase}: {:?}",
                    fs_type.as_str(),
                    ready.mount_err
                ),
            });
            return Ok(());
        }

        if let Err(e) =
            start_service_stack_with_mocks(&mut rec_vm, svc, disks, accel, false, false, &[]).await
        {
            if let Ok(fh) = rec_vm.fs_health().await {
                if let Some(msg) = check_post_fs_health(&fh, allowed_baseline) {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!("data fs degraded during fuzz restart at {phase}: {msg}"),
                    });
                }
            }
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("HTTP service failed to restart after crash at {phase}: {e:#}"),
            });
            return Ok(());
        }

        let rec_url_base = format!("http://127.0.0.1:{}", svc.effective_port());
        let mut next_id = cut_history.iter().map(|h| h.op_id).max().unwrap_or(0) + 1;
        // Strictly order post-crash GETs AFTER all Boot-1 timestamps (critical for `--exact-disk`
        // where `t0 = Instant::now()` starts near 0 while `cut_history` holds Boot-1 nanoseconds!).
        let base_ns = cut_history
            .iter()
            .map(|h| h.return_ns)
            .max()
            .unwrap_or(0)
            .saturating_add(1_000);
        let t0 = Instant::now();
        let mut headers = svc.headers.clone();
        for (k, v) in &fuzz.headers {
            headers.insert(k.clone(), v.clone());
        }
        for k_idx in 1..=fuzz.key_space.clamp(1, 64) {
            let key = format!("k{k_idx:02}");
            let path = fuzz.path_template.replace("{{key}}", &key);
            let url = format!("{rec_url_base}{path}");
            let inv = base_ns.saturating_add(t0.elapsed().as_nanos() as u64);
            let (_, resp) =
                send_http_via_vm(&mut rec_vm, "GET", &url, &headers, "", 1, 4_000).await?;
            let ret = base_ns
                .saturating_add(t0.elapsed().as_nanos() as u64)
                .max(inv.saturating_add(1));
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
            cut_history.push(HistoryOp {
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

        let (_, post_v, post_budget) = evaluate_http_stateful_history(&cut_history);
        violations.extend(post_v);
        budget_exceeded |= post_budget;

        let _ = rec_vm.service_stop().await;
        if let Some(db_path) = sqlite_integrity_check {
            let db_rel = translate_sqlite_path_for_guest(db_path, svc);
            match rec_vm.sqlite_verify_integrity_only(&db_rel).await {
                Ok(sv) => {
                    let bad_fs = check_post_fs_health(&sv.fs_health, allowed_baseline);
                    if !sv.integrity_ok || bad_fs.is_some() {
                        violations.push(Violation {
                            kind: ViolationKind::IntegrityCorruption,
                            message: format!(
                                "sqlite PRAGMA integrity_check failed for {db_rel:?} at {phase}: db_exists={} out={} fs_health={:?}",
                                sv.db_exists, sv.integrity_output, bad_fs
                            ),
                        });
                    }
                }
                Err(e) => {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!(
                            "sqlite_verify RPC failed for {db_rel:?} at {phase}: {e:#}"
                        ),
                    });
                }
            }
        }
        if let Ok(fh) = rec_vm.fs_health().await {
            if let Some(msg) = check_post_fs_health(&fh, allowed_baseline) {
                violations.push(Violation {
                    kind: ViolationKind::IntegrityCorruption,
                    message: format!("data fs health degraded at {phase}: {msg}"),
                });
            }
        }

        Ok(())
    }
    .await;

    if body_res.is_ok() {
        drain_vm_properties(&mut rec_vm, &mut rec_props, &rec_redactor).await;
        let rec_pe = rec_props.evaluate(false, false);
        violations.extend(rec_pe.violations);
    }

    if body_res.is_err() || !violations.is_empty() {
        let _ = rec_vm.kill_hard().await;
    } else {
        let _ = rec_vm.shutdown_graceful().await;
    }
    let _ = nbd.shutdown().await;
    body_res?;
    Ok((violations, budget_exceeded, rec_props))
}
