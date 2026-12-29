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
    classify_http_stateful_outcome_for_driver, evaluate_http_stateful_history,
    generate_http_stateful_plan, insert_header_ci, set_default_header_ci, HttpStatefulFuzzSpec,
    PlannedHttpFuzzOp,
};
use crate::linearizability::{HistoryOp, KvOp, KvOutput, OpOutcome};
use std::collections::VecDeque;
use std::sync::Mutex as StdMutex;

type FuzzHistoryEntry = (HistoryOp, u64, u64, bool);

fn slice_fuzz_history_for_barrier(
    entries: &[FuzzHistoryEntry],
    cut_seq: u64,
) -> (Vec<HistoryOp>, usize) {
    let mut cut_hist = Vec::with_capacity(entries.len());
    let mut committed_writes = 0usize;
    for (h, s, e, _) in entries {
        if *e <= cut_seq {
            if matches!(
                (&h.op, &h.outcome),
                (KvOp::Write { .. }, OpOutcome::Ok { output: KvOutput::WriteOk })
                    | (
                        KvOp::Cas { .. },
                        OpOutcome::Ok {
                            output: KvOutput::CasResult { swapped: true }
                        }
                    )
            ) {
                committed_writes += 1;
            }
            cut_hist.push(h.clone());
        } else if *s <= cut_seq {
            let mut copy = h.clone();
            if matches!(copy.outcome, OpOutcome::Ok { .. }) {
                copy.outcome = OpOutcome::Indeterminate {
                    reason: "in-flight at interior barrier cut".to_string(),
                };
            }
            cut_hist.push(copy);
        }
    }
    (cut_hist, committed_writes)
}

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
    fuzz.validate()?;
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
    let mut history_entries: Vec<FuzzHistoryEntry> =
        Vec::with_capacity(plan.len() + fuzz.key_space);
    let mut post_init_trace_seq = 0u64;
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
        post_init_trace_seq = srv_nbd.with_store(|st| st.trace_seq());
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
            // Stamp `fuzz:0` before Wave 1 so anchored Flush/Read EIO rules (`after_marker = "fuzz:0"`)
            // fire reliably during concurrent multi-client execution!
            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                "fuzz:0",
                Some(0),
                MarkerFence::QuiesceInflight,
            )
            .await;

            // TRUE CONCURRENT MULTI-CLIENT EXECUTION: split into pre-chaos (`0..midpoint`) and
            // post-chaos (`midpoint..plan.len()`) parallel waves so midpoint chaos (`disk_eio`,
            // `enospc`, `cgroup.freeze`, `oom_kill`, `clock_step`, `slow_disk`) is guaranteed to
            // overlap phase-2 workers with zero polling race and immediate panic propagation!
            let workers = fuzz.concurrency.clamp(1, 8);
            let hist_shared: Arc<StdMutex<Vec<FuzzHistoryEntry>>> =
                Arc::new(StdMutex::new(Vec::with_capacity(plan.len())));
            let trace_reader = srv_nbd.trace_seq_reader();
            let base_headers: BTreeMap<String, String> = {
                let mut h = cfg.service.headers.clone();
                for (k, v) in &fuzz.headers {
                    insert_header_ci(&mut h, k, v.clone());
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
                    let tr = trace_reader.clone();
                    let cmux = Arc::clone(cli_mux);
                    let burl = base_url.clone();
                    let bheaders = base_headers.clone();
                    let drv = fuzz.driver.clone();
                    set.spawn(async move {
                        loop {
                            let next = { q.lock().unwrap_or_else(|e| e.into_inner()).pop_front() };
                            let Some((_, op)) = next else {
                                break;
                            };
                            let url = format!("{burl}{}", op.path);
                            let mut headers = bheaders.clone();
                            if let Some(etag) = &op.if_match {
                                insert_header_ci(&mut headers, "If-Match", etag.clone());
                            }
                            if let Some(ct) = &op.content_type {
                                insert_header_ci(&mut headers, "Content-Type", ct.clone());
                            } else if op.body.as_ref().is_some_and(|b| !b.is_empty()) {
                                set_default_header_ci(
                                    &mut headers,
                                    "Content-Type",
                                    "application/octet-stream".to_string(),
                                );
                            }
                            let body = op.body.as_deref().unwrap_or("");
                            let is_mp = body.len() > 4096;
                            let op_json = serde_json::json!({
                                "method": op.method,
                                "url": url,
                                "headers": headers,
                                "body": body,
                                "concurrent": 1,
                            })
                            .to_string();
                            let seq_start = tr.trace_seq();
                            let inv = start.elapsed().as_nanos() as u64;
                            let out = cmux.client_op(wid as u8, "@http", &op_json, 4_000).await;
                            let ret = start.elapsed().as_nanos() as u64;
                            let seq_end = tr.trace_seq();
                            let outcome = match out {
                                Ok(o) => {
                                    if let Ok(resp) =
                                        serde_json::from_str::<GuestHttpResp>(&o.result_json)
                                    {
                                        if let Some(att) = resp.attempts.into_iter().next() {
                                            classify_http_stateful_outcome_for_driver(
                                                &drv,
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
                            hs.lock().unwrap_or_else(|e| e.into_inner()).push((
                                HistoryOp {
                                    op_id: op.op_id,
                                    client_id: (wid + 1) as u8,
                                    target_node: 1,
                                    invoke_ns: inv,
                                    return_ns: ret,
                                    op: op.kv_op,
                                    outcome,
                                },
                                seq_start,
                                seq_end,
                                is_mp,
                            ));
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

            if midpoint > 0 {
                stamp_http_marker(
                    &mut srv_vm,
                    &srv_nbd,
                    &format!("fuzz:{midpoint}"),
                    Some(midpoint as u64),
                    MarkerFence::QuiesceInflight,
                )
                .await;
            }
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
            history_entries =
                std::mem::take(&mut *hist_shared.lock().unwrap_or_else(|e| e.into_inner()));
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
                    insert_header_ci(&mut headers, k, v.clone());
                }
                if let Some(etag) = &op.if_match {
                    insert_header_ci(&mut headers, "If-Match", etag.clone());
                }
                if let Some(ct) = &op.content_type {
                    insert_header_ci(&mut headers, "Content-Type", ct.clone());
                } else if op.body.as_ref().is_some_and(|b| !b.is_empty()) {
                    set_default_header_ci(
                        &mut headers,
                        "Content-Type",
                        "application/octet-stream".to_string(),
                    );
                }
                let body = op.body.as_deref().unwrap_or("");
                let is_mp = body.len() > 4096;
                let seq_start = srv_nbd.with_store(|st| st.trace_seq());
                let inv = start.elapsed().as_nanos() as u64;
                let (_, resp) =
                    send_http_via_vm(&mut srv_vm, &op.method, &url, &headers, body, 1, 4_000)
                        .await?;
                let ret = start.elapsed().as_nanos() as u64;
                let seq_end = srv_nbd.with_store(|st| st.trace_seq());
                let outcome = if let Some(att) = resp.and_then(|r| r.attempts.into_iter().next()) {
                    classify_http_stateful_outcome_for_driver(
                        &fuzz.driver,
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
                history_entries.push((
                    HistoryOp {
                        op_id: op.op_id,
                        client_id: op.client_id,
                        target_node: 1,
                        invoke_ns: inv,
                        return_ns: ret,
                        op: op.kv_op.clone(),
                        outcome,
                    },
                    seq_start,
                    seq_end,
                    is_mp,
                ));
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
    let history: Vec<HistoryOp> = history_entries.iter().map(|(h, _, _, _)| h.clone()).collect();
    let live_writes_committed = history_entries
        .iter()
        .filter(|(h, _, _, _)| {
            matches!(
                (&h.op, &h.outcome),
                (KvOp::Write { .. }, OpOutcome::Ok { output: KvOutput::WriteOk })
                    | (
                        KvOp::Cas { .. },
                        OpOutcome::Ok {
                            output: KvOutput::CasResult { swapped: true }
                        }
                    )
            )
        })
        .count();
    let live_multipage_writes_committed = history_entries
        .iter()
        .filter(|(h, _, _, is_mp)| {
            *is_mp
                && matches!(
                    (&h.op, &h.outcome),
                    (KvOp::Write { .. }, OpOutcome::Ok { output: KvOutput::WriteOk })
                        | (
                            KvOp::Cas { .. },
                            OpOutcome::Ok {
                                output: KvOutput::CasResult { swapped: true }
                            }
                        )
                )
        })
        .count();
    let live_committed = live_writes_committed;

    let (_, fuzz_v, fuzz_budget) = evaluate_http_stateful_history(&history);
    live_violations.extend(fuzz_v);
    live_budget_exceeded |= fuzz_budget;

    let boot1_prop_eval = v05_ev.properties.evaluate(false, false);
    live_violations.extend(boot1_prop_eval.violations);

    let pre_crash_history = history.clone();
    let mut failing_history = pre_crash_history.clone();
    let mut crash_states_evaluated = 0usize;
    let mut crash_states_failed = 0usize;
    let mut failing_patch: Option<CowDiskPatch> = None;
    let mut failing_phase = "fuzz_live".to_string();
    let mut failing_barrier_flush: Option<u64> = None;
    let mut failing_barrier_anchor: Option<BarrierAnchor> = None;
    let mut failing_policy_torn_4k = false;
    let want_torn = cfg.faults.torn_4k || replay_target.is_some_and(|rt| rt.require_torn_4k);
    let mut total_volatile_ops_torn = 0usize;
    let mut window_multipage_ops = 0usize;
    let mut fua_writes_in_window = 0u64;
    let mut anchored_window_captured = 0usize;
    let mut anchored_window_evaluated = 0usize;

    struct FuzzCrashCandidate {
        phase_label: String,
        flush_num: Option<u64>,
        barrier_anchor: Option<BarrierAnchor>,
        is_torn: bool,
        snap: DurableSnapshot,
        cut_history: Vec<HistoryOp>,
        torn_cnt: usize,
    }

    if live_violations.is_empty() && cfg.faults.power_cut && live_writes_committed > 0 {
        let allow_pre_fs_err = live_faults_injected > 0 || live_enospc_fired;
        let mut candidates: Vec<FuzzCrashCandidate> = Vec::new();
        let mut seen_disks: BTreeSet<(String, usize)> = BTreeSet::new();

        // Evaluate interior `PreFlushBarrier`s with exact NBD `trace_seq` causal history slicing
        // so mid-workload `DropAllUnflushed` and `TornWrite4K` (HeadOnly/TailOnly) cuts exercise
        // multi-page WAL/data writes with zero false positives!
        let post_init_barriers: Vec<_> = srv_store
            .barriers()
            .iter()
            .filter(|b| {
                b.trace_seq_before_flush > post_init_trace_seq
                    && !b.volatile_before_flush.is_empty()
            })
            .collect();
        let is_verify_fix = replay_target.is_some_and(|rt| rt.verify_fix_mode);
        let selected_barriers = if let Some(rt) = replay_target.filter(|r| r.verify_fix_mode) {
            let max_win = if rt.max_window_barriers == 0 {
                MAX_VERIFY_WINDOW_BARRIERS
            } else {
                rt.max_window_barriers
            };
            let (win, _over) = match_barrier_window(
                &post_init_barriers,
                rt.barrier_anchor.as_ref(),
                None,
                rt.barrier_flush,
                max_win,
            );
            anchored_window_captured = win.len();
            win
        } else {
            let max_b = if cfg.accel.is_tcg() { 2usize } else { 8usize };
            let mut sel = select_evenly_spaced(post_init_barriers.len(), max_b);
            if let Some(tf) = replay_target.and_then(|rt| rt.barrier_flush) {
                for (pos, b) in post_init_barriers.iter().enumerate() {
                    if b.flush_epoch_after == tf && !sel.contains(&pos) {
                        sel.push(pos);
                    }
                }
                sel.sort_unstable();
            }
            sel
        };

        for &pos in &selected_barriers {
            let bar = post_init_barriers[pos];
            let bar_mp = bar
                .volatile_before_flush
                .iter()
                .filter(|op| op.len > 4096)
                .count();
            window_multipage_ops = window_multipage_ops.saturating_add(bar_mp);
            if bar.is_fua {
                fua_writes_in_window = fua_writes_in_window.saturating_add(1);
            }
            if is_verify_fix {
                anchored_window_evaluated += 1;
            }
            let (cut_hist, cut_writes) =
                slice_fuzz_history_for_barrier(&history_entries, bar.trace_seq_before_flush);
            if cut_writes == 0 {
                continue;
            }
            let feat = analyze_barrier(bar);
            let anchor = Some(BarrierAnchor {
                op_marker_id: bar.op_marker_id.clone(),
                barrier_class: Some(feat.class.as_str().to_string()),
                extent_hash: Some(format!("{:016x}", feat.extent_hash)),
            });
            let drop_cut = apply_crash(
                &bar.durable_before_flush,
                &bar.volatile_before_flush,
                &CrashPolicy::DropAllUnflushed,
                cfg.faults.base_seed ^ (bar.flush_epoch_after << 16),
            );
            if seen_disks.insert((drop_cut.post_crash_disk_sha256, cut_hist.len())) {
                candidates.push(FuzzCrashCandidate {
                    phase_label: format!("barrier_flush_{}", bar.flush_epoch_after),
                    flush_num: Some(bar.flush_epoch_after),
                    barrier_anchor: anchor.clone(),
                    is_torn: false,
                    snap: drop_cut.snapshot,
                    cut_history: cut_hist.clone(),
                    torn_cnt: 0,
                });
            }
            if want_torn && !cfg.accel.is_tcg() {
                for (pat_idx, pat) in [Tear4kPattern::HeadOnly, Tear4kPattern::TailOnly]
                    .into_iter()
                    .enumerate()
                {
                    let cut = apply_crash(
                        &bar.durable_before_flush,
                        &bar.volatile_before_flush,
                        &CrashPolicy::TornWrite4K {
                            keep_prob_pct: 100,
                            tear_prob_pct: 100,
                            pattern: pat,
                        },
                        cfg.faults.base_seed
                            ^ (bar.flush_epoch_after << 16)
                            ^ ((pat_idx as u64) + 1),
                    );
                    if cut.volatile_ops_torn > 0
                        && seen_disks.insert((cut.post_crash_disk_sha256, cut_hist.len()))
                    {
                        candidates.push(FuzzCrashCandidate {
                            phase_label: format!(
                                "barrier_flush_{}_torn_{pat_idx}",
                                bar.flush_epoch_after
                            ),
                            flush_num: Some(bar.flush_epoch_after),
                            barrier_anchor: anchor.clone(),
                            is_torn: true,
                            snap: cut.snapshot,
                            cut_history: cut_hist.clone(),
                            torn_cnt: cut.volatile_ops_torn,
                        });
                    }
                }
            }
        }

        // Always include the trailing post-workload cut (+ trailing TornWrite4K if armed).
        let drop_cut = apply_crash(
            srv_store.durable_snapshot(),
            srv_store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            cfg.faults.base_seed,
        );
        if seen_disks.insert((drop_cut.post_crash_disk_sha256, pre_crash_history.len())) {
            candidates.push(FuzzCrashCandidate {
                phase_label: "fuzz_post_crash".to_string(),
                flush_num: None,
                barrier_anchor: None,
                is_torn: false,
                snap: drop_cut.snapshot,
                cut_history: pre_crash_history.clone(),
                torn_cnt: 0,
            });
        }

        if want_torn {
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
                if cut.volatile_ops_torn > 0
                    && seen_disks.insert((cut.post_crash_disk_sha256, pre_crash_history.len()))
                {
                    candidates.push(FuzzCrashCandidate {
                        phase_label: format!("fuzz_torn4k_trailing_{pat_idx}"),
                        flush_num: None,
                        barrier_anchor: None,
                        is_torn: true,
                        snap: cut.snapshot,
                        cut_history: pre_crash_history.clone(),
                        torn_cnt: cut.volatile_ops_torn,
                    });
                }
            }
        }

        for (c_idx, cand) in candidates.into_iter().enumerate() {
            crash_states_evaluated += 1;
            total_volatile_ops_torn = total_volatile_ops_torn.saturating_add(cand.torn_cnt);
            let snap_eval = if cfg.faults.recovery_crash {
                let rec1_dir = work_root.join(format!("rec1_{c_idx}"));
                apply_http_recovery_crash_stage2(
                    assets,
                    &cfg.service,
                    &resolved_disks,
                    cfg.accel,
                    cfg.fs_type,
                    &rec1_dir,
                    cand.snap,
                    cfg.faults.base_seed ^ (c_idx as u64),
                    cfg.faults.recovery_crash_torn,
                )
                .await?
            } else {
                cand.snap
            };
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
                snap_eval.clone(),
                cand.cut_history.clone(),
                &cand.phase_label,
            )
            .await?;
            v05_ev.properties.merge(&rec_props);
            live_violations.extend(rec_viols);
            live_budget_exceeded |= rec_budget;
            if !live_violations.is_empty() {
                crash_states_failed += 1;
                failing_phase = cand.phase_label;
                failing_barrier_flush = cand.flush_num;
                failing_barrier_anchor = cand.barrier_anchor;
                failing_policy_torn_4k = cand.is_torn;
                failing_history = cand.cut_history;
                failing_patch = if snap_eval.dirty_sector_count() <= 150_000 {
                    CowDiskPatch::from_snapshot(&snap_eval).ok()
                } else {
                    None
                };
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
            failing_barrier_flush,
            failing_barrier_anchor,
            failing_policy_torn_4k,
            false,
            failing_patch,
            None,
            &[],
            &[],
            &failing_history,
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

    let explicit_inconclusive = if live_writes_committed == 0 {
        Some(format!(
            "0/{} live fuzz writes committed (only reads/404s/412s) — refusing vacuous PASS",
            plan.len()
        ))
    } else if fuzz.is_multipage_profile() && live_multipage_writes_committed == 0 {
        Some(format!(
            "0 multi-page (>4 KiB) fuzz writes committed under payload_profile={:?} — refusing vacuous PASS",
            fuzz.payload_profile
        ))
    } else {
        None
    };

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
        fua_writes_in_window,
        anchored_window_captured,
        anchored_window_evaluated,
        live_budget_exceeded,
        explicit_inconclusive,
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
            insert_header_ci(&mut headers, k, v.clone());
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
                classify_http_stateful_outcome_for_driver(
                    &fuzz.driver,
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
