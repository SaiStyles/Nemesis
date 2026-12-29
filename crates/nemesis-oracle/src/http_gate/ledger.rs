use super::*;

/// Execute the full Zero-Adapter HTTP Service Merge Gate (supports both Payment Ledger
/// `[workload.http]` and unified Idempotent Webhook/CRUD `[workload.webhook]`, on static/musl
/// binaries OR rootless OCI container pods!).
pub async fn run_http_service_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
) -> Result<HttpGateReport> {
    run_http_service_gate_inner(assets, base_disk, cfg, None).await
}

pub(super) async fn run_http_service_gate_inner(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
    replay_target: Option<&HttpReplayTarget>,
) -> Result<HttpGateReport> {
    if let Some(byo) = &cfg.byo {
        return run_byo_gate(assets, base_disk, cfg, byo, replay_target).await;
    }
    if let Some(fuzz) = &cfg.fuzz {
        return run_http_fuzz_gate(assets, base_disk, cfg, fuzz, replay_target).await;
    }
    if let Some(wh) = &cfg.webhook {
        return run_webhook_http_gate(assets, base_disk, cfg, wh, replay_target).await;
    }
    assets.validate()?;
    if cfg.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(cache_dir.map(Path::to_path_buf), None);
    let resolved_disks = resolve_and_verify_service_disks(&cfg.service, &resolver, true)?;
    let tools_sha256 = resolved_disks.tools_sha256.clone();
    let transfers = plan_transfers(&cfg.workload)?;
    let (effective_fault_schedule, eio_target_idx) =
        build_http_fault_schedule(&cfg.faults, "tx", transfers.len())?;
    let ledger_spec = LedgerSpec {
        initial_balances: cfg
            .workload
            .accounts
            .iter()
            .map(|a| (a.clone(), cfg.workload.initial_balance))
            .collect(),
        min_balance: cfg.workload.min_balance,
    };

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-http-gate")?;
    let work_root = tmp.path().to_path_buf();

    // Use 2-VM nemesis-net topology on KVM (true L2 asymmetric response blackhole!),
    // or lean 1-VM loopback mode on TCG so non-KVM CI runs finish fast.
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
    // Defer barrier recording until AFTER startup + seeding to avoid cloning initdb sectors!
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
                return Err(e).context("failed to boot HTTP client microVM");
            }
            (Err(e), Ok(cv)) => {
                let _ = cv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed to boot HTTP server microVM");
            }
            (Err(e), Err(_)) => {
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed to boot HTTP server & client microVMs");
            }
        }
    } else {
        match RunningVm::boot(srv_vm_cfg).await {
            Ok(sv) => (sv, None, None),
            Err(e) => {
                let _ = srv_nbd.shutdown().await;
                return Err(e).context("failed to boot HTTP server microVM");
            }
        }
    };

    let base_url = if client_vm_opt.is_some() {
        format!("http://10.77.0.1:{}", cfg.service.effective_port())
    } else {
        format!("http://127.0.0.1:{}", cfg.service.effective_port())
    };

    // Execute live phase inside a closure-equivalent async block so ANY early `?` error
    // tears down Server VM, Client VM, NBD servers, and net switch cleanly!
    let mut attempts: Vec<TransferAttempt> = Vec::new();
    let mut skew_keys: Vec<String> = Vec::new();
    let mut client_mux_opt: Option<Arc<nemesis_vm::MultiplexedVm>> = None;
    let mut op_trace_milestones: Vec<(u64, u64, usize, usize)> = Vec::new();
    let mut post_seed_trace_seq = 0u64;
    let mount_end_op_seq = srv_nbd.with_store(|st| st.op_seq());
    let mount_end_writes = srv_nbd.writes_seen();
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut data_has_reg_files = true;
    let mut live_violations = Vec::new();
    let mut live_budget_exceeded = false;
    let redactor = build_service_redactor(&cfg.service);
    let mut v05_ev = HttpV05Evidence::new(&cfg.properties);

    let live_res: Result<()> = async {
        stamp_http_marker(
            &mut srv_vm,
            &srv_nbd,
            "seed",
            None,
            MarkerFence::QuiesceInflight,
        )
        .await;
        // Start optional declarative loopback mocks + unmodified HTTP service + optional sidecars on Server VM 1.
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

        // Seed initial accounts cleanly before enabling NBD barrier recording.
        let (seed_method, seed_path) = parse_method_path(&cfg.workload.http.seed)?;
        let seed_url = format!("{base_url}{seed_path}");
        for acct in &cfg.workload.accounts {
            let body = render_template(
                &cfg.workload.http.seed_body,
                &[
                    ("account", acct.clone()),
                    ("initial_balance", cfg.workload.initial_balance.to_string()),
                ],
            );
            let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
            let (_, resp) =
                send_http_via_vm(caller, &seed_method, &seed_url, &cfg.service.headers, &body, 1, 5_000)
                    .await?;
            let ok = resp.as_ref().is_some_and(|r| matches!(r.status, Some(200..=299)));
            if !ok {
                bail!("failed to seed account {acct:?}: {resp:?}");
            }
        }

        let _ = srv_vm.trigger_writeback().await;
        post_seed_trace_seq = srv_nbd.with_store(|st| st.trace_seq());
        writes_before_workload = srv_nbd.writes_seen();
        if cfg.faults.power_cut {
            srv_nbd.set_barrier_recording(true);
        }

        // Execute transfers with network chaos (TCP-payload response blackhole + retry,
        // concurrent duplicate storm) and record causal OpMarker + trace_seq progress per transfer.
        let (tx_method, tx_path) = parse_method_path(&cfg.workload.http.transfer)?;
        let tx_url = format!("{base_url}{tx_path}");
        let mut attempt_seq = 1u64;

        let chaos_midpoint = transfers.len() / 2;
        for (idx, pt) in transfers.iter().enumerate() {
            let _ = eio_target_idx;
            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("tx:{idx}"),
                Some(idx as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
            if idx == chaos_midpoint && cfg.faults.has_live_non_storage_chaos() {
                inject_http_v05_live_chaos(
                    &mut srv_vm,
                    &cfg.faults,
                    !cfg.service.oneshot,
                    &mut v05_ev,
                )
                .await?;
            }

            let body = render_template(
                &cfg.workload.http.transfer_body,
                &[
                    ("from", pt.from.clone()),
                    ("to", pt.to.clone()),
                    ("amount", pt.amount.to_string()),
                    ("idempotency_key", pt.key.clone()),
                ],
            );
            let mut headers = cfg.service.headers.clone();
            headers.insert(cfg.workload.http.idempotency_header.clone(), pt.key.clone());

            let att_before = attempts.len();
            let trace_before = srv_nbd.with_store(|st| st.trace_seq());

            let do_enospc = cfg.faults.enospc && transfers.len() >= 3 && idx + 1 == transfers.len();
            if do_enospc {
                // Sample pre-ENOSPC disk writes BEFORE filling disk so ENOSPC filler never masks MisconfiguredDataMount!
                let _ = srv_vm.trigger_writeback().await;
                writes_after_workload = srv_nbd.writes_seen();
                srv_vm
                    .fill_disk(cfg.faults.enospc_leave_bytes)
                    .await
                    .context("ledger gate ENOSPC fill_disk failed")?;
            }

            let do_blackhole =
                !do_enospc && cfg.faults.network_chaos && (idx == 2 || (transfers.len() >= 8 && idx == 6));
            let do_concurrent_dup =
                !do_enospc && cfg.faults.network_chaos && (idx == 3 || (transfers.len() >= 8 && idx == 7));
            let do_lossy_link = !do_enospc && cfg.faults.network_chaos && idx == 4;

            if do_blackhole {
                if let Some(s) = sw.as_ref() {
                    // Real TCP-payload asymmetric response blackhole: TCP SYN/SYN-ACK completes,
                    // Client 10 delivers the HTTP POST payload to Server 1 (server commits!),
                    // and the switch atomically blocks Server 1 -> Client 10 HTTP 200 OK!
                    s.block_after_tcp_payload(10, 1, 1, 10);
                    let inv = start.elapsed().as_nanos() as u64;
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r1) =
                        send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 1, 900)
                            .await?;
                    let ret = start.elapsed().as_nanos() as u64;
                    let out1 = r1
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_http_attempt(&a))
                        .unwrap_or(TransferOutcome::Indeterminate {
                            reason: "response blackhole timeout".to_string(),
                        });
                    attempts.push(TransferAttempt {
                        attempt_id: attempt_seq,
                        idempotency_key: pt.key.clone(),
                        from_account: pt.from.clone(),
                        to_account: pt.to.clone(),
                        amount: pt.amount,
                        client_id: 10,
                        target_node: 1,
                        invoke_ns: inv,
                        return_ns: ret,
                        outcome: out1,
                    });
                    attempt_seq += 1;
                    s.heal_all();
                    // Retry identical POST + Idempotency-Key on a fresh TCP connection!
                    let inv2 = start.elapsed().as_nanos() as u64;
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r2) =
                        send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 1, 4_000)
                            .await?;
                    let ret2 = start.elapsed().as_nanos() as u64;
                    let out2 = r2
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_http_attempt(&a))
                        .unwrap_or(TransferOutcome::Indeterminate {
                            reason: "retry failed".to_string(),
                        });
                    attempts.push(TransferAttempt {
                        attempt_id: attempt_seq,
                        idempotency_key: pt.key.clone(),
                        from_account: pt.from.clone(),
                        to_account: pt.to.clone(),
                        amount: pt.amount,
                        client_id: 10,
                        target_node: 1,
                        invoke_ns: inv2,
                        return_ns: ret2,
                        outcome: out2,
                    });
                    attempt_seq += 1;
                } else {
                    // Single-VM TCG loopback fallback: sequential duplicate retry with identical Idempotency-Key.
                    for _ in 0..2 {
                        let inv = start.elapsed().as_nanos() as u64;
                        let (_, r) = send_http_via_vm(
                            &mut srv_vm,
                            &tx_method,
                            &tx_url,
                            &headers,
                            &body,
                            1,
                            5_000,
                        )
                        .await?;
                        let ret = start.elapsed().as_nanos() as u64;
                        let out = r
                            .and_then(|resp| resp.attempts.into_iter().next())
                            .map(|a| classify_http_attempt(&a))
                            .unwrap_or(TransferOutcome::Indeterminate {
                                reason: "loopback retry failed".to_string(),
                            });
                        attempts.push(TransferAttempt {
                            attempt_id: attempt_seq,
                            idempotency_key: pt.key.clone(),
                            from_account: pt.from.clone(),
                            to_account: pt.to.clone(),
                            amount: pt.amount,
                            client_id: 1,
                            target_node: 1,
                            invoke_ns: inv,
                            return_ns: ret,
                            outcome: out,
                        });
                        attempt_seq += 1;
                    }
                }
            } else if do_concurrent_dup {
                // Keep zero packet drop/delay during concurrent duplicate storms so TCP SYNs
                // never hit Linux's 1000ms RTO and de-synchronize the TOCTOU race window.
                if let Some(s) = sw.as_ref() {
                    s.set_duplicate_pct(15);
                }
                let inv = start.elapsed().as_nanos() as u64;
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) =
                    send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 3, 5_000)
                        .await?;
                let ret = start.elapsed().as_nanos() as u64;
                if let Some(s) = sw.as_ref() {
                    s.heal_all();
                }
                let sub_atts = r.map(|resp| resp.attempts).unwrap_or_default();
                if sub_atts.is_empty() {
                    attempts.push(TransferAttempt {
                        attempt_id: attempt_seq,
                        idempotency_key: pt.key.clone(),
                        from_account: pt.from.clone(),
                        to_account: pt.to.clone(),
                        amount: pt.amount,
                        client_id: 10,
                        target_node: 1,
                        invoke_ns: inv,
                        return_ns: ret,
                        outcome: TransferOutcome::Indeterminate {
                            reason: "concurrent dup storm failed".to_string(),
                        },
                    });
                    attempt_seq += 1;
                } else {
                    for a in sub_atts {
                        attempts.push(TransferAttempt {
                            attempt_id: attempt_seq,
                            idempotency_key: pt.key.clone(),
                            from_account: pt.from.clone(),
                            to_account: pt.to.clone(),
                            amount: pt.amount,
                            client_id: 10,
                            target_node: 1,
                            invoke_ns: inv,
                            return_ns: ret,
                            outcome: classify_http_attempt(&a),
                        });
                        attempt_seq += 1;
                    }
                }
            } else {
                if let Some(s) = sw.as_ref().filter(|_| do_lossy_link) {
                    s.set_drop_pct(5);
                    s.set_delay_ms(10);
                }
                let inv = start.elapsed().as_nanos() as u64;
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) =
                    send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 1, 5_000)
                        .await?;
                let ret = start.elapsed().as_nanos() as u64;
                if let Some(s) = sw.as_ref().filter(|_| do_lossy_link) {
                    s.heal_all();
                }
                let out = r
                    .and_then(|resp| resp.attempts.into_iter().next())
                    .map(|a| classify_http_attempt(&a))
                    .unwrap_or(TransferOutcome::Indeterminate {
                        reason: "transfer HTTP call failed".to_string(),
                    });
                attempts.push(TransferAttempt {
                    attempt_id: attempt_seq,
                    idempotency_key: pt.key.clone(),
                    from_account: pt.from.clone(),
                    to_account: pt.to.clone(),
                    amount: pt.amount,
                    client_id: if client_vm_opt.is_some() { 10 } else { 1 },
                    target_node: 1,
                    invoke_ns: inv,
                    return_ns: ret,
                    outcome: out,
                });
                attempt_seq += 1;
            }

            if do_enospc && cfg.faults.enospc_release_before_crash {
                srv_vm
                    .release_disk()
                    .await
                    .context("ledger gate ENOSPC release_disk failed")?;
            }

            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("after_tx:{idx}"),
                Some(idx as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
            let trace_after = srv_nbd.with_store(|st| st.trace_seq());
            op_trace_milestones.push((trace_before, trace_after, att_before, attempts.len()));
        }

        // Clear any live v0.5 chaos (cgroup freeze / CPU throttle / memory pressure / OOM-kill
        // restart) and defensively heal the L2 switch BEFORE firing the concurrent write-skew
        // wave so resource starvation never causes false timeouts or silent probe skips.
        let mut chaos_cleared_ok = true;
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
            chaos_cleared_ok = false;
            live_violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
        }
        if let Some(s) = sw.as_ref() {
            s.heal_all();
        }

        // Concurrent distinct-debit contention wave (0-FP write-skew / lost-update probe):
        // Fire 3 genuinely parallel distinct-key debits (each > half of available spendable
        // headroom above `min_balance`) over Client VM 10 (`MultiplexedVm`). Correctly locked
        // servers commit at most 1 and reject the others (`400/409/422`), whereas check-then-act
        // / READ COMMITTED races overdraft into `NegativeBalance` or lose updates.
        if chaos_cleared_ok
            && cfg.faults.network_chaos
            && !cfg.faults.enospc
            && !srv_nbd.is_sticky_write_fault_active()
            && cfg.workload.accounts.len() >= 2
            && client_vm_opt.is_some()
        {
            // Upgrade Client VM 10 to `MultiplexedVm` BEFORE `pre_skew_wave` so virtio-serial
            // stream poisoning can never hide a harness transport error as an app violation.
            let mux = Arc::new(client_vm_opt.take().unwrap().into_multiplexed()?);
            client_mux_opt = Some(mux.clone());

            let pre_wave_bal = query_ledger_snapshot_via_mux(
                &mux,
                &base_url,
                &cfg.workload.http,
                &cfg.service.headers,
                &[],
                0,
                "pre_skew_wave",
                start,
            )
            .await?
            .ok();

            if let Some(snap) = pre_wave_bal {
                if let Some((src_acct, &src_bal)) = snap
                    .balances
                    .iter()
                    .filter(|(k, _)| cfg.workload.accounts.contains(k))
                    .max_by(|(ka, ba), (kb, bb)| ba.cmp(bb).then_with(|| kb.cmp(ka)))
                {
                    let available = i128::from(src_bal) - i128::from(cfg.workload.min_balance);
                    if available >= 2 {
                        let raw_skew = ((available * 2) / 3).max(available / 2 + 1);
                        if let Ok(skew_amount) = i64::try_from(raw_skew) {
                            if let Some(dst_acct) = cfg
                                .workload
                                .accounts
                                .iter()
                                .find(|a| a.as_str() != src_acct.as_str())
                            {
                                // Use numeric milestone index `transfers.len()` so `parse_op_marker_id`
                                // maps `tx:{skew_idx}` / `after_tx:{skew_idx}` 1-to-1 onto
                                // `op_trace_milestones[skew_idx]` (preserving FUA, async-flush,
                                // and `verify-fix` +/-1 causal window semantics!).
                                let skew_idx = transfers.len();
                                stamp_http_marker(
                                    &mut srv_vm,
                                    &srv_nbd,
                                    &format!("tx:{skew_idx}"),
                                    Some(skew_idx as u64),
                                    MarkerFence::QuiesceInflight,
                                )
                                .await;
                                let att_before = attempts.len();
                                let trace_before = srv_nbd.with_store(|st| st.trace_seq());

                                let mut wave_specs = Vec::with_capacity(3);
                                for w in 0..3u8 {
                                    let key = format!("skew-{}-{w}", cfg.workload.workload_seed);
                                    let body = render_template(
                                        &cfg.workload.http.transfer_body,
                                        &[
                                            ("from", src_acct.clone()),
                                            ("to", dst_acct.clone()),
                                            ("amount", skew_amount.to_string()),
                                            ("idempotency_key", key.clone()),
                                        ],
                                    );
                                    let mut headers = cfg.service.headers.clone();
                                    headers.insert(
                                        cfg.workload.http.idempotency_header.clone(),
                                        key.clone(),
                                    );
                                    wave_specs.push((w, key, headers, body));
                                }

                                let inv = start.elapsed().as_nanos() as u64;
                                let f0 = send_http_via_mux(
                                    &mux,
                                    wave_specs[0].0,
                                    &tx_method,
                                    &tx_url,
                                    &wave_specs[0].2,
                                    &wave_specs[0].3,
                                    1,
                                    5_000,
                                );
                                let f1 = send_http_via_mux(
                                    &mux,
                                    wave_specs[1].0,
                                    &tx_method,
                                    &tx_url,
                                    &wave_specs[1].2,
                                    &wave_specs[1].3,
                                    1,
                                    5_000,
                                );
                                let f2 = send_http_via_mux(
                                    &mux,
                                    wave_specs[2].0,
                                    &tx_method,
                                    &tx_url,
                                    &wave_specs[2].2,
                                    &wave_specs[2].3,
                                    1,
                                    5_000,
                                );
                                let (r0, r1, r2) = tokio::join!(f0, f1, f2);
                                let ret = start.elapsed().as_nanos() as u64;

                                for (idx_w, res_w) in [r0, r1, r2].into_iter().enumerate() {
                                    // Propagate virtio-serial transport `Err` as harness error (exit 1),
                                    // never masking a dead Client VM as an application failure.
                                    let (_, parsed_opt) = res_w?;
                                    let key = wave_specs[idx_w].1.clone();
                                    skew_keys.push(key.clone());
                                    let out = match parsed_opt {
                                        Some(resp) => resp
                                            .attempts
                                            .into_iter()
                                            .next()
                                            .map(|a| classify_http_attempt(&a))
                                            .unwrap_or(TransferOutcome::Indeterminate {
                                                reason: "write-skew wave empty attempts".to_string(),
                                            }),
                                        None => TransferOutcome::Indeterminate {
                                            reason: "write-skew wave unparseable response"
                                                .to_string(),
                                        },
                                    };
                                    attempts.push(TransferAttempt {
                                        attempt_id: attempt_seq,
                                        idempotency_key: key,
                                        from_account: src_acct.clone(),
                                        to_account: dst_acct.clone(),
                                        amount: skew_amount,
                                        client_id: 10,
                                        target_node: 1,
                                        invoke_ns: inv,
                                        return_ns: ret,
                                        outcome: out,
                                    });
                                    attempt_seq += 1;
                                }

                                stamp_http_marker(
                                    &mut srv_vm,
                                    &srv_nbd,
                                    &format!("after_tx:{skew_idx}"),
                                    Some(skew_idx as u64),
                                    MarkerFence::QuiesceInflight,
                                )
                                .await;
                                let trace_after = srv_nbd.with_store(|st| st.trace_seq());
                                op_trace_milestones.push((
                                    trace_before,
                                    trace_after,
                                    att_before,
                                    attempts.len(),
                                ));
                            }
                        }
                    }
                }
            }
        }

        drain_vm_properties(&mut srv_vm, &mut v05_ev.properties, &redactor).await;
        stamp_http_marker(
            &mut srv_vm,
            &srv_nbd,
            "post_workload",
            None,
            MarkerFence::None,
        )
        .await;

        let mut all_keys: Vec<String> = transfers.iter().map(|t| t.key.clone()).collect();
        all_keys.extend(skew_keys.iter().cloned());
        let live_snap: std::result::Result<BalanceSnapshot, String> =
            if let Some(mux) = client_mux_opt.as_ref() {
                query_ledger_snapshot_via_mux(
                    mux,
                    &base_url,
                    &cfg.workload.http,
                    &cfg.service.headers,
                    &all_keys,
                    1,
                    "live",
                    start,
                )
                .await?
            } else {
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                query_ledger_snapshot(
                    caller,
                    &base_url,
                    &cfg.workload.http,
                    &cfg.service.headers,
                    &all_keys,
                    1,
                    "live",
                    start,
                )
                .await
                .map_err(|e| format!("{e:#}"))
            };

        match live_snap {
            Ok(snap) => {
                let lv = evaluate_ledger_oracle(&ledger_spec, &attempts, &[], &[snap]);
                if lv.budget_exceeded {
                    live_budget_exceeded = true;
                }
                if !lv.violations.is_empty() {
                    live_violations.extend(lv.violations);
                }
            }
            Err(msg) => {
                live_violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("live balances query failed: {msg}"),
                });
            }
        }

        if !cfg.service.mocks.is_empty() {
            if let Ok((recs, dropped)) = srv_vm.mock_drain(false).await {
                if dropped == 0 {
                    let mv = evaluate_side_effect_divergence(
                        &cfg.service.mocks,
                        &recs,
                        None,
                        attempts.len(),
                        "live_network",
                    );
                    live_violations.extend(mv);
                }
            }
        }
        if !srv_nbd.is_sticky_write_fault_active() {
            let _ = srv_vm.trigger_writeback().await;
        }
        if writes_after_workload == 0 {
            writes_after_workload = srv_nbd.writes_seen();
        }
        if writes_after_workload.saturating_sub(writes_before_workload) == 0 {
            data_has_reg_files = srv_vm
                .fiemap_scan(None, 8, false)
                .await
                .map(|(files, _)| !files.is_empty())
                .unwrap_or(true);
        }
        Ok(())
    }
    .await;

    // ALWAYS freeze NBD, SIGKILL VMs, and shut down switch cleanly (even on live_res Err!).
    v05_ev.nbd_delays_injected = srv_nbd.delays_injected();
    srv_nbd.freeze();
    if let Some(cm) = client_mux_opt.take() {
        let _ = cm.kill_hard().await;
    }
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

    // Check immediate Boot-1 safety properties (`always(false)` / `unreachable`); aggregate
    // `sometimes` / `reachable` evaluation runs after Phase 2 so Boot-2 crash recovery can also
    // satisfy declared recovery properties!
    let boot1_prop_eval = v05_ev.properties.evaluate(false, false);
    live_violations.extend(boot1_prop_eval.violations);
    v05_ev.persist_properties_if_any(cfg.out_dir.as_deref());

    // Count planned committed transfers ONLY (excluding concurrent `skew_keys` where a buggy
    // server commits 2..3 conflicting debits while a fixed server legitimately commits 0..1!),
    // preventing false `Inconclusive` on `nemesis verify-fix` while preserving anti-cheat floors.
    let planned_keys: BTreeSet<&str> = transfers.iter().map(|t| t.key.as_str()).collect();
    let live_committed = if planned_keys.is_empty() {
        attempts
            .iter()
            .filter(|a| matches!(a.outcome, TransferOutcome::Committed { .. }))
            .map(|a| a.idempotency_key.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    } else {
        attempts
            .iter()
            .filter(|a| {
                matches!(a.outcome, TransferOutcome::Committed { .. })
                    && planned_keys.contains(a.idempotency_key.as_str())
            })
            .map(|a| a.idempotency_key.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };

    let nbd_writes_delta = writes_after_workload.saturating_sub(writes_before_workload);
    let total_post_mount_writes = writes_after_workload.saturating_sub(mount_end_writes);
    let live_faults_expected = effective_fault_schedule
        .as_ref()
        .is_some_and(schedule_has_error_faults);
    let live_faults_injected = srv_store.metrics().faults_injected;
    let first_fault_op_seq = srv_store.first_fault_op_seq();
    if !live_violations.is_empty() {
        return finalize_http_failure(
            cfg,
            base_disk,
            cache_dir,
            &tools_sha256,
            live_violations,
            "live_network",
            None,
            None,
            false,
            false,
            None,
            None,
            &attempts,
            &[],
            &[],
            attempts.len(),
            live_committed,
            nbd_writes_delta,
            0,
            0,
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

    // Zero-Write Blindspot Guard (`RC-B`): short-circuit as `MisconfiguredDataMount` (`exit 3`) ONLY
    // when the service wrote 0 sectors to `/mnt/data` across the ENTIRE post-mount run (startup +
    // setup_cmd + seed + workload). If the DB WAS initialized on `/mnt/data` (`total_post_mount_writes > 0`)
    // but workload commits wrote 0 sectors (e.g. `redb Durability::None` userspace buffering), proceed
    // into `post_workload_cut` to catch genuine `LostAcknowledgedWrite` (`exit 2`), while `TrialVerdict`
    // (`require_nbd_writes: true`) still refuses any vacuous `Pass` if `nbd_writes_delta == 0`.
    if live_committed > 0
        && nbd_writes_delta == 0
        && (total_post_mount_writes == 0 || !data_has_reg_files)
    {
        return Ok(finalize_http_non_failure(
            cfg,
            "live_network",
            attempts.len(),
            live_committed,
            0,
            srv_store.barriers().len(),
            0,
            0,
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
            false,
            Some(format!(
                "MisconfiguredDataMount: service committed {live_committed} transfers but wrote 0 sectors to the NBD {} data disk (ensure DB/state path is listed in `data_mounts`)",
                cfg.fs_type.as_str()
            )),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    if !cfg.faults.power_cut || live_committed == 0 {
        let agg_prop_eval = v05_ev.properties.evaluate(true, cfg.strict_properties);
        if !agg_prop_eval.violations.is_empty() {
            return finalize_http_failure(
                cfg,
                base_disk,
                cache_dir,
                &tools_sha256,
                agg_prop_eval.violations,
                "live_properties",
                None,
                None,
                false,
                false,
                None,
                None,
                &attempts,
                &[],
                &[],
                attempts.len(),
                live_committed,
                nbd_writes_delta,
                0,
                0,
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
        let explicit = if live_committed == 0 {
            Some(format!(
                "0/{} live transfers committed (check endpoint routes/auth or pass --env KEY=VAL) — refusing vacuous PASS",
                attempts.len()
            ))
        } else {
            None
        };
        return Ok(finalize_http_non_failure(
            cfg,
            "live_network",
            attempts.len(),
            live_committed,
            nbd_writes_delta,
            srv_store.barriers().len(),
            0,
            0,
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
            explicit,
            &v05_ev,
            replay_target,
            start,
        ));
    }

    // Phase 2: Build deduplicated post-seed crash disks from NBD PreFlushBarriers + final cut!
    struct CrashCandidate {
        label: String,
        flush_num: u64,
        is_torn_4k: bool,
        is_keep_all: bool,
        snapshot: DurableSnapshot,
        pre_amnesia_durable: DurableSnapshot,
        attempts_at_cut: Vec<TransferAttempt>,
        do_post_crash_retry: bool,
        barrier_anchor: Option<BarrierAnchor>,
    }

    let mut candidates: Vec<CrashCandidate> = Vec::new();
    let mut seen_disks: BTreeSet<(String, String)> = BTreeSet::new();

    // Filter by `trace_seq_before_flush > post_seed_trace_seq` (fixes Wave 1 FUA-only barrier drop on tx #0!).
    let post_seed_barriers: Vec<_> = srv_store
        .barriers()
        .iter()
        .filter(|b| b.trace_seq_before_flush > post_seed_trace_seq)
        .collect();

    let is_verify_fix = replay_target.is_some_and(|rt| rt.verify_fix_mode);
    let mut replay_target_found = false;
    let mut window_overflowed = false;
    let mut anchored_window_captured = 0usize;
    let mut selected_indices = if let Some(rt) = replay_target.filter(|r| r.verify_fix_mode) {
        let max_win = if rt.max_window_barriers == 0 {
            MAX_VERIFY_WINDOW_BARRIERS
        } else {
            rt.max_window_barriers
        };
        let (win, over) = match_barrier_window(
            &post_seed_barriers,
            rt.barrier_anchor.as_ref(),
            None,
            rt.barrier_flush,
            max_win,
        );
        anchored_window_captured = win.len();
        window_overflowed = over;
        replay_target_found = !win.is_empty();
        win
    } else {
        let max_barriers = if cfg.accel.is_tcg() { 2usize } else { 12usize };
        let mut sel = select_evenly_spaced(post_seed_barriers.len(), max_barriers);
        if let Some(target_f) = replay_target.and_then(|rt| rt.barrier_flush) {
            // Include ALL barriers matching `target_f` (FLUSH + any FUA barriers sharing that epoch!).
            for (pos, b) in post_seed_barriers.iter().enumerate() {
                if b.flush_epoch_after == target_f {
                    replay_target_found = true;
                    if !sel.contains(&pos) {
                        sel.push(pos);
                    }
                }
            }
            sel.sort_unstable();
        }
        sel
    };

    if is_verify_fix && window_overflowed {
        return Ok(finalize_http_non_failure(
            cfg,
            "verify_fix_window",
            attempts.len(),
            live_committed,
            nbd_writes_delta,
            srv_store.barriers().len(),
            0,
            0,
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            false,
            0,
            None,
            0,
            anchored_window_captured,
            0,
            false,
            Some(format!(
                "anchored causal window captured {anchored_window_captured} barriers (exceeds --max-window-barriers); refusing to subsample verify-fix"
            )),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    let mut applied_torn_4k = false;
    let mut applied_keep_all = false;
    let mut total_volatile_ops_torn = 0usize;
    let mut window_multipage_ops = 0usize;
    let mut fua_writes_in_window = 0u64;
    let mut marker_ordinals: BTreeMap<String, u64> = BTreeMap::new();
    for &b_idx in &selected_indices {
        let bar = post_seed_barriers[b_idx];
        let feat = analyze_barrier(bar);
        let m_key = bar.op_marker_id.clone().unwrap_or_default();
        let m_ord = {
            let e = marker_ordinals.entry(m_key.clone()).or_insert(0);
            *e += 1;
            *e
        };
        let mut m_hash: u64 = 0xcbf29ce484222325;
        for b in m_key.as_bytes() {
            m_hash ^= u64::from(*b);
            m_hash = m_hash.wrapping_mul(0x100000001b3);
        }
        if feat.max_write_bytes > 4096 {
            window_multipage_ops += 1;
        }
        if bar.is_fua {
            fua_writes_in_window += 1;
        }
        let anchor = BarrierAnchor {
            op_marker_id: bar.op_marker_id.clone(),
            barrier_class: Some(feat.class.as_str().to_string()),
            extent_hash: Some(format!("{:016x}", feat.extent_hash)),
        };

        // Map barrier marker / trace_seq back to completed vs in-flight attempts (works for FLUSH AND FUA!).
        let mut cut_attempts = Vec::new();
        let marker_cut = bar.op_marker_id.as_deref().map(parse_op_marker_id);
        match marker_cut {
            Some(CausalTarget::Tx(tx_idx)) => {
                for (m_idx, &(_, _, a_before, a_after)) in op_trace_milestones.iter().enumerate() {
                    if m_idx < tx_idx {
                        cut_attempts.extend(attempts[a_before..a_after].iter().cloned());
                    } else if m_idx == tx_idx {
                        for a in &attempts[a_before..a_after] {
                            let mut c = a.clone();
                            c.outcome = TransferOutcome::Indeterminate {
                                reason: format!("in-flight at NBD barrier #{} ({})", bar.flush_epoch_after, bar.op_marker_id.as_deref().unwrap_or("tx")),
                            };
                            cut_attempts.push(c);
                        }
                    }
                }
            }
            Some(CausalTarget::AfterTx(tx_idx)) => {
                for (m_idx, &(_, _, a_before, a_after)) in op_trace_milestones.iter().enumerate() {
                    if m_idx <= tx_idx {
                        cut_attempts.extend(attempts[a_before..a_after].iter().cloned());
                    }
                }
            }
            Some(CausalTarget::PostWorkload) => {
                cut_attempts.extend(attempts.iter().cloned());
            }
            _ => {
                for &(t_before, t_after, a_before, a_after) in &op_trace_milestones {
                    if t_after <= bar.trace_seq_before_flush {
                        cut_attempts.extend(attempts[a_before..a_after].iter().cloned());
                    } else if t_before < bar.trace_seq_before_flush {
                        for a in &attempts[a_before..a_after] {
                            let mut c = a.clone();
                            c.outcome = TransferOutcome::Indeterminate {
                                reason: format!("in-flight at NBD flush barrier #{}", bar.flush_epoch_after),
                            };
                            cut_attempts.push(c);
                        }
                    }
                }
            }
        }

        let require_torn = replay_target.is_some_and(|rt| rt.require_torn_4k);
        let require_keep_all = replay_target
            .is_some_and(|rt| rt.require_keep_all || cfg.faults.branches_per_barrier >= 3);
        let mut policies = vec![CrashPolicy::DropAllUnflushed];
        if (!cfg.accel.is_tcg() && cfg.faults.branches_per_barrier >= 2 && cfg.faults.torn_4k)
            || require_torn
        {
            policies.push(CrashPolicy::TornWrite4K {
                keep_prob_pct: 60,
                tear_prob_pct: 70,
                pattern: Tear4kPattern::Random,
            });
        }
        if (!cfg.accel.is_tcg() && cfg.faults.branches_per_barrier >= 3) || require_keep_all {
            policies.push(CrashPolicy::KeepAllUnflushed);
        }

        for (p_idx, policy) in policies.iter().enumerate() {
            let is_torn_4k = matches!(policy, CrashPolicy::TornWrite4K { .. });
            let is_keep_all = matches!(policy, CrashPolicy::KeepAllUnflushed);
            applied_torn_4k |= is_torn_4k;
            applied_keep_all |= is_keep_all;
            let policy_tag: u64 = match policy {
                CrashPolicy::DropAllUnflushed => 0,
                CrashPolicy::TornWrite4K { .. } => 1,
                CrashPolicy::KeepAllUnflushed => 2,
                _ => p_idx as u64,
            };
            let seed = if is_verify_fix {
                cfg.faults.base_seed ^ m_hash ^ (m_ord << 16) ^ policy_tag
            } else {
                cfg.faults.base_seed ^ (bar.flush_epoch_after << 16) ^ policy_tag
            };
            let outcome = apply_crash(
                &bar.durable_before_flush,
                &bar.volatile_before_flush,
                policy,
                seed,
            );
            total_volatile_ops_torn += outcome.volatile_ops_torn;
            let sha = outcome.post_crash_disk_sha256;
            let outcome_digest = canonical_attempts_digest(&cut_attempts);
            if seen_disks.insert((sha, outcome_digest)) {
                candidates.push(CrashCandidate {
                    label: format!("barrier_flush_{}", bar.flush_epoch_after),
                    flush_num: bar.flush_epoch_after,
                    is_torn_4k,
                    is_keep_all,
                    snapshot: outcome.snapshot,
                    pre_amnesia_durable: bar.durable_before_flush.clone(),
                    attempts_at_cut: cut_attempts.clone(),
                    do_post_crash_retry: false,
                    barrier_anchor: Some(anchor.clone()),
                });
            }
        }
    }

    // ALWAYS include the final post-workload cut (even if zero flushes happened -> catches sync-off!)
    // AND run post-crash reboot retry on it to kill in-memory idempotency caches!
    let final_feat = analyze_volatile_window(
        srv_store.metrics().flushes + 1,
        srv_store.durable_snapshot(),
        srv_store.volatile_ops(),
    );
    if final_feat.max_write_bytes > 4096 {
        window_multipage_ops += 1;
    }
    let final_outcome = apply_crash(
        srv_store.durable_snapshot(),
        srv_store.volatile_ops(),
        &CrashPolicy::DropAllUnflushed,
        cfg.faults.base_seed ^ 0xF1FA1,
    );
    candidates.push(CrashCandidate {
        label: "post_workload_cut".to_string(),
        flush_num: srv_store.metrics().flushes + 1,
        is_torn_4k: false,
        is_keep_all: false,
        snapshot: final_outcome.snapshot,
        pre_amnesia_durable: srv_store.durable_snapshot().clone(),
        attempts_at_cut: attempts.clone(),
        do_post_crash_retry: cfg.faults.network_chaos,
        barrier_anchor: Some(BarrierAnchor {
            op_marker_id: Some("post_workload".to_string()),
            barrier_class: Some(final_feat.class.as_str().to_string()),
            extent_hash: Some(format!("{:016x}", final_feat.extent_hash)),
        }),
    });
    let _ = &mut selected_indices;

    // Pick the last committed transfer for post-crash idempotency retry test.
    let last_committed_tx: Option<PlannedTransfer> = transfers
        .iter()
        .rev()
        .find(|pt| {
            attempts
                .iter()
                .any(|a| a.idempotency_key == pt.key && matches!(a.outcome, TransferOutcome::Committed { .. }))
        })
        .map(|pt| PlannedTransfer {
            key: pt.key.clone(),
            from: pt.from.clone(),
            to: pt.to.clone(),
            amount: pt.amount,
        });

    let total_candidates = candidates.len();
    let jobs = if cfg.accel.is_tcg() {
        1
    } else {
        cfg.jobs.max(1)
    };
    let sem = Arc::new(Semaphore::new(jobs));
    let mut join_set = JoinSet::new();
    let disks_arc = Arc::new(resolved_disks);

    for (idx, mut cand) in candidates.into_iter().enumerate() {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let assets_c = assets.clone();
        let svc_c = cfg.service.clone();
        let wl_c = cfg.workload.clone();
        let lspec_c = ledger_spec.clone();
        let disks_c = Arc::clone(&disks_arc);
        let sq_check_c = cfg.sqlite_integrity_check.clone();
        let accel_c = cfg.accel;
        let fs_type_c = cfg.fs_type;
        let allow_pre_err = live_faults_injected > 0 || cfg.faults.enospc;
        let do_rec_crash = cfg.faults.recovery_crash;
        let do_rec_torn = cfg.faults.recovery_crash_torn;
        let rec_seed = cfg.faults.base_seed ^ (idx as u64);
        let retry_tx_c = if cand.do_post_crash_retry {
            last_committed_tx.as_ref().map(|pt| PlannedTransfer {
                key: pt.key.clone(),
                from: pt.from.clone(),
                to: pt.to.clone(),
                amount: pt.amount,
            })
        } else {
            None
        };
        let rec1_dir = work_root.join(format!("rec1-{idx}"));
        let work_dir = work_root.join(format!("rec-{idx}"));

        join_set.spawn(async move {
            let _permit = permit;
            if do_rec_crash {
                match apply_http_recovery_crash_stage2(
                    &assets_c,
                    &svc_c,
                    &disks_c,
                    accel_c,
                    fs_type_c,
                    &rec1_dir,
                    cand.snapshot.clone(),
                    rec_seed,
                    do_rec_torn,
                )
                .await
                {
                    Ok(snap2) => cand.snapshot = snap2,
                    Err(e) => return (idx, cand, retry_tx_c.map(|t| t.key), Err(e)),
                }
            }
            let res = evaluate_http_recovery_candidate(
                &assets_c,
                &svc_c,
                &wl_c,
                &lspec_c,
                &disks_c,
                sq_check_c.as_deref(),
                accel_c,
                fs_type_c,
                allow_pre_err,
                &work_dir,
                cand.snapshot.clone(),
                cand.attempts_at_cut.clone(),
                retry_tx_c.as_ref(),
                &cand.label,
            )
            .await;
            (idx, cand, retry_tx_c.map(|t| t.key), res)
        });
    }

    type RecoverySlot = (
        CrashCandidate,
        Option<String>,
        Vec<Violation>,
        bool,
        crate::properties::PropertyLedger,
    );
    let mut ordered_results: Vec<Option<RecoverySlot>> =
        (0..total_candidates).map(|_| None).collect();
    let mut worker_err = None;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, cand, retry_key, Ok((viols, hit_budget, rec_props)))) => {
                ordered_results[idx] = Some((cand, retry_key, viols, hit_budget, rec_props));
            }
            Ok((_, _, _, Err(e))) => {
                worker_err = Some(e);
                join_set.shutdown().await;
                break;
            }
            Err(e) => {
                worker_err = Some(anyhow::anyhow!("recovery worker panicked: {e}"));
                join_set.shutdown().await;
                break;
            }
        }
    }
    if let Some(e) = worker_err {
        return Err(e);
    }

    let mut evaluated = 0usize;
    let mut failed = 0usize;
    let mut any_budget_exceeded = live_budget_exceeded;
    let mut first_fail: Option<(CrashCandidate, Option<String>, Vec<Violation>)> = None;

    for (cand, retry_key, viols, hit_budget, rec_props) in ordered_results.into_iter().flatten() {
        evaluated += 1;
        any_budget_exceeded |= hit_budget;
        v05_ev.properties.merge(&rec_props);
        if !viols.is_empty() {
            failed += 1;
            if first_fail.is_none() {
                first_fail = Some((cand, retry_key, viols));
            }
        }
    }
    v05_ev.persist_properties_if_any(cfg.out_dir.as_deref());

    if let Some((cand, retry_key, viols)) = first_fail {
        let mount_failed = viols.iter().any(|v| v.kind == ViolationKind::MountFailure);
        let fiemap_attr = if !mount_failed && cfg.fs_type == FsType::Ext4 && live_faults_injected > 0
        {
            run_forensic_fiemap_attribution(
                assets,
                cfg.accel,
                cfg.fs_type,
                &cand.snapshot,
                &cand.pre_amnesia_durable,
                live_faults_injected,
                first_fault_op_seq,
                mount_end_op_seq,
            )
            .await
        } else {
            None
        };
        let patch = if cand.snapshot.dirty_sector_count() <= 150_000 {
            Some(CowDiskPatch::from_snapshot(&cand.snapshot)?)
        } else {
            None
        };
        return finalize_http_failure(
            cfg,
            base_disk,
            cache_dir,
            &tools_sha256,
            viols,
            &cand.label,
            Some(cand.flush_num),
            cand.barrier_anchor,
            cand.is_torn_4k,
            cand.is_keep_all,
            patch,
            retry_key,
            &cand.attempts_at_cut,
            &[],
            &[],
            attempts.len(),
            live_committed,
            nbd_writes_delta,
            evaluated,
            failed,
            srv_store.barriers().len(),
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            fiemap_attr,
            &v05_ev,
            replay_target,
            start,
        );
    }

    let agg_prop_eval = v05_ev.properties.evaluate(true, cfg.strict_properties);
    if !agg_prop_eval.violations.is_empty() {
        return finalize_http_failure(
            cfg,
            base_disk,
            cache_dir,
            &tools_sha256,
            agg_prop_eval.violations,
            "aggregate_properties",
            None,
            None,
            false,
            false,
            None,
            None,
            &attempts,
            &[],
            &[],
            attempts.len(),
            live_committed,
            nbd_writes_delta,
            evaluated,
            failed,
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

    let mut explicit_inconclusive = None;
    let mut require_torn_ops = false;
    if let Some(rt) = replay_target {
        if rt.expect_barrier_phase && post_seed_barriers.is_empty() {
            explicit_inconclusive = Some(
                "replay captured 0 post-seed NBD flush barriers — cannot verify barrier_flush_* fix"
                    .to_string(),
            );
        } else if !rt.verify_fix_mode {
            if let Some(target_f) = rt
                .barrier_flush
                .filter(|_| !replay_target_found && selected_indices.len() < post_seed_barriers.len())
            {
                explicit_inconclusive = Some(format!(
                    "replay did not observe recorded barrier flush #{target_f} and subsampled {}/{} barriers — cannot verify fix without full barrier coverage",
                    selected_indices.len(),
                    post_seed_barriers.len()
                ));
            }
        }
        if explicit_inconclusive.is_none() && rt.require_torn_4k && !applied_torn_4k {
            explicit_inconclusive = Some(
                "replay did not evaluate required TornWrite4K policy — refusing vacuous PASS"
                    .to_string(),
            );
        } else if explicit_inconclusive.is_none() && rt.require_keep_all && !applied_keep_all {
            explicit_inconclusive = Some(
                "replay did not evaluate required KeepAllUnflushed policy — refusing vacuous PASS"
                    .to_string(),
            );
        }
        require_torn_ops = rt.require_torn_4k;
    }

    Ok(finalize_http_non_failure(
        cfg,
        "barrier_sweep",
        attempts.len(),
        live_committed,
        nbd_writes_delta,
        srv_store.barriers().len(),
        selected_indices.len(),
        evaluated,
        srv_store.barriers_dropped(),
        srv_store.volatile_bytes_evicted(),
        srv_store.trace_events_dropped(),
        live_faults_expected,
        live_faults_injected,
        require_torn_ops,
        total_volatile_ops_torn,
        Some(window_multipage_ops),
        fua_writes_in_window,
        anchored_window_captured,
        selected_indices.len(),
        any_budget_exceeded,
        explicit_inconclusive,
        &v05_ev,
        replay_target,
        start,
    ))
}

pub(super) fn canonical_attempts_digest(cut_attempts: &[TransferAttempt]) -> String {
    let mut h = Sha256::new();
    for a in cut_attempts {
        let tag = match &a.outcome {
            TransferOutcome::Committed { .. } => "C",
            TransferOutcome::Rejected { .. } => "R",
            TransferOutcome::Indeterminate { .. } => "I",
        };
        h.update(
            format!(
                "{}:{}:{}:{}:{}|",
                a.idempotency_key, a.from_account, a.to_account, a.amount, tag
            )
            .as_bytes(),
        );
    }
    let bytes = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in &bytes[..16] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_http_recovery_candidate(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    wl: &HttpLedgerWorkloadSpec,
    ledger_spec: &LedgerSpec,
    disks: &ResolvedServiceDisks,
    sqlite_integrity_check: Option<&str>,
    accel: VmAccel,
    fs_type: FsType,
    allow_preexisting_fs_errors: bool,
    work_dir: &Path,
    crashed_snapshot: DurableSnapshot,
    mut cut_attempts: Vec<TransferAttempt>,
    post_crash_retry_tx: Option<&PlannedTransfer>,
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
    let store = BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot());
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, work_dir, accel)
        .enable_props_stream(work_dir);
    vm_cfg.fs_type = fs_type.as_str().to_string();
    vm_cfg.memory_mb = svc.memory_mb;
    vm_cfg.vcpus = svc.vcpus.clamp(1, 4);
    vm_cfg.tools_disk = disks.tools_disk.clone();
    vm_cfg.container_disks = disks.container_disks.clone();
    vm_cfg.require_mount_ok = false;

    // Host/QEMU boot failure is a HARNESS error (exit 1), NEVER a target app violation (exit 2) (`RC-2 / O-12`)!
    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e.context(format!("recovery VM harness failed to boot at {phase}")));
        }
    };

    let mut violations = Vec::new();
    let mut budget_exceeded = false;
    let mut rec_props = crate::properties::PropertyLedger::default();
    let rec_redactor = build_service_redactor(svc);

    let body_res: Result<()> = async {
        let ready = vm.ready_info().clone();
        if !ready.mount_ok {
            violations.push(Violation {
                kind: ViolationKind::MountFailure,
                message: format!(
                    "{} mount failed after power-cut at {phase}: {:?}",
                    fs_type.as_str(),
                    ready.mount_err
                ),
            });
            return Ok(());
        }

        // Restart unmodified HTTP service / container pod on crashed disk BEFORE sqlite_verify
        // so UID-0 sqlite3 never creates root:root `-shm` files before non-root containers start!
        if let Err(e) =
            start_service_stack_with_mocks(&mut vm, svc, disks, accel, false, false, &[]).await
        {
            if let Ok(fh) = vm.fs_health().await {
                if let Some(msg) = check_post_fs_health(&fh, allowed_baseline) {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!("data fs degraded during restart at {phase}: {msg}"),
                    });
                }
            }
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("HTTP service failed to restart at {phase}: {e:#}"),
            });
            return Ok(());
        }

        let base_url = format!("http://127.0.0.1:{}", svc.effective_port());
        let keys: Vec<String> = cut_attempts
            .iter()
            .map(|a| a.idempotency_key.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let t0 = Instant::now();

        match query_ledger_snapshot(
            &mut vm,
            &base_url,
            &wl.http,
            &svc.headers,
            &keys,
            2,
            phase,
            t0,
        )
        .await
        {
            Ok(snap) => {
                let v = evaluate_ledger_oracle(ledger_spec, &cut_attempts, &[], &[snap]);
                budget_exceeded |= v.budget_exceeded;
                if !v.violations.is_empty() {
                    violations.extend(v.violations);
                }
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("post-crash balances query failed at {phase}: {e:#}"),
                });
            }
        }

        // Post-crash reboot retry killer (kills in-memory HashMap/LRU idempotency caches!).
        if violations.is_empty() {
            if let Some(retry_tx) = post_crash_retry_tx {
                let (tx_method, tx_path) = parse_method_path(&wl.http.transfer)?;
                let tx_url = format!("{base_url}{tx_path}");
                let body = render_template(
                    &wl.http.transfer_body,
                    &[
                        ("from", retry_tx.from.clone()),
                        ("to", retry_tx.to.clone()),
                        ("amount", retry_tx.amount.to_string()),
                        ("idempotency_key", retry_tx.key.clone()),
                    ],
                );
                let mut headers = svc.headers.clone();
                headers.insert(wl.http.idempotency_header.clone(), retry_tx.key.clone());
                let (_, r) =
                    send_http_via_vm(&mut vm, &tx_method, &tx_url, &headers, &body, 1, 5_000)
                        .await?;
                let out = r
                    .and_then(|resp| resp.attempts.into_iter().next())
                    .map(|a| classify_http_attempt(&a))
                    .unwrap_or(TransferOutcome::Indeterminate {
                        reason: "post-crash retry failed".to_string(),
                    });
                cut_attempts.push(TransferAttempt {
                    attempt_id: (cut_attempts.len() as u64) + 1000,
                    idempotency_key: retry_tx.key.clone(),
                    from_account: retry_tx.from.clone(),
                    to_account: retry_tx.to.clone(),
                    amount: retry_tx.amount,
                    client_id: 1,
                    target_node: 1,
                    invoke_ns: t0.elapsed().as_nanos() as u64,
                    return_ns: t0.elapsed().as_nanos() as u64,
                    outcome: out,
                });

                match query_ledger_snapshot(
                    &mut vm,
                    &base_url,
                    &wl.http,
                    &svc.headers,
                    &keys,
                    3,
                    "post_crash_retry",
                    t0,
                )
                .await
                {
                    Ok(snap2) => {
                        let v2 = evaluate_ledger_oracle(ledger_spec, &cut_attempts, &[], &[snap2]);
                        budget_exceeded |= v2.budget_exceeded;
                        if !v2.violations.is_empty() {
                            violations.extend(v2.violations);
                        }
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("post-crash-retry balances query failed: {e:#}"),
                        });
                    }
                }
            }
        }

        // Stop service cleanly before optional SQLite integrity_check so UID-0 sqlite3
        // never races live connections or leaves root:root `-shm` files for non-root containers!
        let _ = vm.service_stop().await;
        if let Some(db_path) = sqlite_integrity_check {
            let db_rel = translate_sqlite_path_for_guest(db_path, svc);
            let has_committed = cut_attempts
                .iter()
                .any(|a| matches!(a.outcome, TransferOutcome::Committed { .. }));
            match vm.sqlite_verify_integrity_only(&db_rel).await {
                Ok(sv) => {
                    let bad_fs = check_post_fs_health(&sv.fs_health, allowed_baseline);
                    if (has_committed && !sv.db_exists) || !sv.integrity_ok || bad_fs.is_some() {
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

        match vm.fs_health().await {
            Ok(fh) => {
                if let Some(msg) = check_post_fs_health(&fh, allowed_baseline) {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!("data fs health degraded at {phase}: {msg}"),
                    });
                }
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("fs_health RPC failed at {phase}: {e:#}"),
                });
            }
        }

        Ok(())
    }
    .await;

    if body_res.is_ok() {
        drain_vm_properties(&mut vm, &mut rec_props, &rec_redactor).await;
        let rec_pe = rec_props.evaluate(false, false);
        violations.extend(rec_pe.violations);
    }

    if body_res.is_err() || !violations.is_empty() {
        let _ = vm.kill_hard().await;
    } else {
        let _ = vm.shutdown_graceful().await;
    }
    let _ = nbd.shutdown().await;
    body_res?;
    Ok((violations, budget_exceeded, rec_props))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_http_non_failure(
    cfg: &HttpGateConfig,
    phase: &str,
    live_attempted: usize,
    live_committed: usize,
    nbd_writes_delta: u64,
    barriers_captured: usize,
    barriers_evaluated: usize,
    crash_states_evaluated: usize,
    barriers_dropped: u64,
    volatile_bytes_evicted: u64,
    trace_events_dropped: u64,
    faults_expected: bool,
    faults_injected: u64,
    require_torn_ops: bool,
    volatile_ops_torn: usize,
    window_multipage_ops: Option<usize>,
    fua_writes_in_window: u64,
    anchored_window_captured: usize,
    anchored_window_evaluated: usize,
    oracle_budget_exceeded: bool,
    explicit_inconclusive: Option<String>,
    v05_ev: &HttpV05Evidence,
    replay_target: Option<&HttpReplayTarget>,
    start: Instant,
) -> HttpGateReport {
    let wall_ms = start.elapsed().as_millis() as u64;
    let is_verify_fix = replay_target.is_some_and(|rt| rt.verify_fix_mode);
    let partial_note = match (
        tcg_partial_coverage_note(cfg.accel, &cfg.faults),
        replay_target.and_then(|rt| rt.partial_coverage_note_extra.clone()),
    ) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let mut cov = CoverageProof {
        ops_attempted: live_attempted as u64,
        ops_committed: live_committed as u64,
        nbd_writes_workload: nbd_writes_delta,
        barriers_captured,
        barriers_evaluated,
        barriers_dropped,
        volatile_bytes_evicted,
        trace_events_dropped,
        crash_states_evaluated,
        crash_states_failed: 0,
        faults_expected,
        faults_injected,
        freeze_expected: false,
        frozen_by_barrier: false,
        torn_required: require_torn_ops,
        volatile_ops_torn,
        oracle_budget_exceeded,
        fiemap_quirk: false,
        partial_coverage_note: partial_note,
        anchored_window_captured,
        anchored_window_evaluated,
        window_multipage_ops,
        fua_writes_in_window,
        artifact_changed: replay_target.and_then(|rt| rt.artifact_changed),
        ..Default::default()
    };
    let min_committed = replay_target
        .and_then(|rt| rt.min_committed_ops)
        .unwrap_or(1)
        .max(1);
    let mut reqs = CoverageRequirements {
        min_committed_ops: min_committed,
        require_nbd_writes: live_committed > 0,
        require_crash_states_evaluated: cfg.faults.power_cut && live_committed > 0,
        require_faults_fired: faults_expected,
        require_freeze_hit: false,
        require_torn_ops,
        require_exhaustive_window: is_verify_fix,
        require_artifact_changed: is_verify_fix
            && replay_target.is_some_and(|rt| rt.artifact_changed.is_some()),
        accel_parity: None,
        ..Default::default()
    };
    v05_ev.apply_to_coverage(
        &cfg.faults,
        cfg.strict_properties,
        replay_target,
        &mut cov,
        &mut reqs,
    );
    let (tv, _) = TrialVerdict::finalize(
        cfg.service.name.clone(),
        cfg.accel,
        cfg.fs_type,
        wall_ms,
        Some(phase.to_string()),
        Vec::new(),
        explicit_inconclusive,
        cov,
        &reqs,
        ArtifactPaths {
            seed_sha256: replay_target.and_then(|rt| rt.seed_sha256.clone()),
            config_sha256: replay_target
                .and_then(|rt| rt.config_sha256.clone())
                .or_else(|| cfg.config_sha256.clone()),
            ..Default::default()
        },
        None,
    );
    if let Some(out_dir) = &cfg.out_dir {
        let redactor = build_service_redactor_with_fuzz(&cfg.service, cfg.fuzz.as_ref());
        let _ = write_verdict_json_atomic(&out_dir.join("verdict.json"), &tv, &redactor);
    }
    let passed = tv.is_pass();
    let inconclusive_reason = tv.inconclusive_reason.clone();
    let budget_exceeded = tv.is_inconclusive();
    HttpGateReport {
        passed,
        budget_exceeded,
        inconclusive_reason,
        service_name: cfg.service.name.clone(),
        accel: cfg.accel,
        live_transfers_attempted: live_attempted,
        live_transfers_committed: live_committed,
        crash_states_evaluated,
        crash_states_failed: 0,
        barriers_captured,
        wall_ms,
        violations: Vec::new(),
        failure_signature: None,
        saved_seed: None,
        has_exact_disk_patch: false,
        trial_verdict: Some(tv),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_http_failure(
    cfg: &HttpGateConfig,
    base_disk: &Arc<BaseDisk>,
    cache_dir: Option<&Path>,
    tools_sha256: &str,
    violations: Vec<Violation>,
    phase: &str,
    failing_barrier_flush: Option<u64>,
    barrier_anchor: Option<BarrierAnchor>,
    failing_policy_torn_4k: bool,
    failing_policy_keep_all: bool,
    cow_patch: Option<CowDiskPatch>,
    post_crash_replay_key: Option<String>,
    cut_attempts: &[TransferAttempt],
    cut_webhook_attempts: &[WebhookAttempt],
    cut_fuzz_history: &[crate::linearizability::HistoryOp],
    live_attempted: usize,
    live_committed: usize,
    nbd_writes_delta: u64,
    evaluated: usize,
    failed: usize,
    barriers_captured: usize,
    barriers_dropped: u64,
    volatile_bytes_evicted: u64,
    trace_events_dropped: u64,
    faults_expected: bool,
    faults_injected: u64,
    fiemap_attr: Option<FiemapAttribution>,
    v05_ev: &HttpV05Evidence,
    replay_target: Option<&HttpReplayTarget>,
    start: Instant,
) -> Result<HttpGateReport> {
    let redactor = build_service_redactor_with_fuzz(&cfg.service, cfg.fuzz.as_ref());
    let scrubbed_violations: Vec<Violation> = violations
        .into_iter()
        .map(|v| Violation {
            kind: v.kind,
            message: redactor.scrub_untrusted_output(&v.message),
        })
        .collect();
    let mut fiemap_quirk = false;
    let mut partial_note = tcg_partial_coverage_note(cfg.accel, &cfg.faults);
    if let Some(attr) = &fiemap_attr {
        match attr {
            FiemapAttribution::KernelFsQuirk { reason, .. } => {
                // Advisory-only diagnostic: NEVER silently downgrade real violations or pollute
                // `failure_signature.violation_kinds` without an explicit `--fs xfs` differential!
                fiemap_quirk = true;
                let scrubbed = redactor.scrub_untrusted_output(reason);
                partial_note = Some(match partial_note {
                    Some(prev) => format!("{prev}; {scrubbed}"),
                    None => scrubbed,
                });
            }
            FiemapAttribution::DioreadNolockSuspect { note, .. } => {
                partial_note = Some(match partial_note {
                    Some(prev) => format!("{prev}; {note}"),
                    None => note.clone(),
                });
            }
            FiemapAttribution::ProvenAppBug { .. } => {}
        }
    }
    let mut kinds: Vec<ViolationKind> = scrubbed_violations.iter().map(|v| v.kind).collect();
    kinds.sort();
    kinds.dedup();
    let first_msg = scrubbed_violations
        .first()
        .map(|v| v.message.as_str())
        .unwrap_or("");
    let sig = HttpFailureSignature {
        violation_kinds: kinds.clone(),
        phase: phase.to_string(),
        failing_barrier_flush,
        failing_policy_torn_4k,
        failing_policy_keep_all,
        digest_sha256: compute_http_digest(&kinds, phase, first_msg),
        barrier_anchor,
    };

    let mut saved_seed = None;
    let mut has_exact_disk_patch = false;
    let mut exact_patch_path_str = None;
    let mut trace_jsonl_path_str = None;
    if let Some(out_dir) = &cfg.out_dir {
        std::fs::create_dir_all(out_dir)?;
        let is_verify_fix = replay_target.is_some_and(|rt| rt.verify_fix_mode);
        if !is_verify_fix {
            let seed_path = out_dir.join("bug.seed");
            let patch_name = cow_patch.as_ref().map(|_| "bug.seed.cow.json".to_string());
            let (mut svc_spec, needs_env) = redact_service_for_seed(&cfg.service, cache_dir);
            if !tools_sha256.is_empty() {
                svc_spec.tools_sha256 = Some(tools_sha256.to_string());
            }
            let exact_disk_attempts: Vec<TransferAttempt> = if patch_name.is_some() {
                cut_attempts
                    .iter()
                    .map(|a| sanitize_transfer_attempt_for_seed(a, &redactor))
                    .collect()
            } else {
                Vec::new()
            };
            let exact_disk_webhook_attempts: Vec<WebhookAttempt> = if patch_name.is_some() {
                cut_webhook_attempts
                    .iter()
                    .map(|a| sanitize_webhook_attempt_for_seed(a, &redactor))
                    .collect()
            } else {
                Vec::new()
            };
            let exact_disk_fuzz_history: Vec<crate::linearizability::HistoryOp> =
                if patch_name.is_some() {
                    cut_fuzz_history
                        .iter()
                        .map(|h| sanitize_history_op_for_seed(h, &redactor))
                        .collect()
                } else {
                    Vec::new()
                };
            let mut seed = HttpServiceSeed {
                schema_version: SCHEMA_VERSION,
                kind: "http_service_seed".to_string(),
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                service: svc_spec,
                workload: redact_ledger_workload_for_seed(&cfg.workload, &redactor),
                webhook: cfg
                    .webhook
                    .as_ref()
                    .map(|w| redact_webhook_for_seed(w, &redactor)),
                byo: None,
                fuzz: cfg
                    .fuzz
                    .as_ref()
                    .map(|f| redact_fuzz_for_seed(f, &redactor)),
                byo_scripts_sha256: None,
                faults: cfg.faults.clone(),
                properties: (!cfg.properties.is_default()).then(|| cfg.properties.clone()),
                sqlite_integrity_check: cfg.sqlite_integrity_check.clone(),
                accel: cfg.accel,
                base_disk_sha256: base_disk.sha256().to_string(),
                expected_failure: sig.clone(),
                post_crash_replay_key,
                exact_disk_patch_file: patch_name.clone(),
                exact_disk_attempts,
                exact_disk_webhook_attempts,
                exact_disk_fuzz_history,
                exact_disk_byo_receipts: Vec::new(),
                exact_disk_byo_ambiguous: Vec::new(),
                exact_disk_mock_effects: Vec::new(),
                needs_env,
                fs_type: cfg.fs_type,
                config_sha256: cfg.config_sha256.clone(),
                workload_sha256: None,
                live_committed_count: Some(live_committed as u64),
            };
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
            let pretty = serde_json::to_string_pretty(&seed)?;
            let mut encoded = if pretty.len() <= 4800 {
                pretty
            } else {
                serde_json::to_string(&seed)?
            };
            // If fuzz history pushes `bug.seed` past 5120 B, first compact per-key quiescent prefix
            // history (preserving full multi-page `--exact-disk` replayability!), then soundly drop
            // pure Read / Cas(swapped=false) ops if still over cap.
            if encoded.len() > 5120 && !seed.exact_disk_fuzz_history.is_empty() {
                seed.exact_disk_fuzz_history =
                    crate::http_stateful::compact_fuzz_history_for_seed(
                        &seed.exact_disk_fuzz_history,
                    );
                encoded = serde_json::to_string(&seed)?;
            }
            if encoded.len() > 5120 && !seed.exact_disk_fuzz_history.is_empty() {
                seed.exact_disk_fuzz_history.retain(|h| {
                    use crate::linearizability::{KvOp, KvOutput, OpOutcome};
                    !matches!(
                        (&h.op, &h.outcome),
                        (KvOp::Read { .. }, _)
                            | (
                                KvOp::Cas { .. },
                                OpOutcome::Ok {
                                    output: KvOutput::CasResult { swapped: false },
                                },
                            )
                            | (_, OpOutcome::Err { .. })
                    )
                });
                encoded = serde_json::to_string(&seed)?;
            }
            // Enforce `<5 KB` seed contract cleanly BEFORE writing `.cow.json` so zero orphan sidecars occur (`RC-A`).
            if encoded.len() > 5120 {
                seed.exact_disk_attempts.clear();
                seed.exact_disk_webhook_attempts.clear();
                seed.exact_disk_fuzz_history.clear();
                seed.exact_disk_patch_file = None;
                encoded = serde_json::to_string(&seed)?;
            }
            if let (Some(patch), Some(name)) = (cow_patch, seed.exact_disk_patch_file.as_ref()) {
                let p_path = out_dir.join(name);
                std::fs::write(&p_path, serde_json::to_string(&patch)?)?;
                has_exact_disk_patch = true;
                exact_patch_path_str = Some(p_path.display().to_string());
            }
            std::fs::write(&seed_path, encoded)?;
            saved_seed = Some(seed_path.display().to_string());
        }

        // Emit compact redacted `trace.jsonl` so CI artifacts & ICM repair stages have real attempt telemetry.
        let trace_path = out_dir.join(if is_verify_fix {
            "verify-fix.trace.jsonl"
        } else {
            "trace.jsonl"
        });
        let mut trace_lines = Vec::new();
        trace_lines.push(serde_json::to_string(&serde_json::json!({
            "record": "http_gate_header",
            "schema_version": SCHEMA_VERSION,
            "service": cfg.service.name,
            "accel": cfg.accel,
            "fs_type": cfg.fs_type,
            "phase": phase,
            "failing_barrier_flush": failing_barrier_flush,
        }))?);
        for a in cut_attempts {
            trace_lines.push(serde_json::to_string(&serde_json::json!({
                "record": "transfer_attempt",
                "attempt": sanitize_transfer_attempt_for_seed(a, &redactor),
            }))?);
        }
        for a in cut_webhook_attempts {
            trace_lines.push(serde_json::to_string(&serde_json::json!({
                "record": "webhook_attempt",
                "attempt": sanitize_webhook_attempt_for_seed(a, &redactor),
            }))?);
        }
        for h in cut_fuzz_history {
            trace_lines.push(serde_json::to_string(&serde_json::json!({
                "record": "fuzz_op",
                "op": sanitize_history_op_for_seed(h, &redactor),
            }))?);
        }
        trace_lines.push(serde_json::to_string(&serde_json::json!({
            "record": "violations",
            "violations": &scrubbed_violations,
        }))?);
        std::fs::write(&trace_path, format!("{}\n", trace_lines.join("\n")))?;
        trace_jsonl_path_str = Some(trace_path.display().to_string());
    }

    let wall_ms = start.elapsed().as_millis() as u64;
    let artifacts = ArtifactPaths {
        bug_seed: saved_seed.clone(),
        exact_disk_patch: exact_patch_path_str,
        trace_jsonl: trace_jsonl_path_str,
        repro_cmd: saved_seed.as_ref().map(|p| {
            if has_exact_disk_patch {
                format!("nemesis replay {p} --exact-disk")
            } else {
                format!("nemesis replay {p}")
            }
        }),
        verify_fix_cmd: saved_seed.as_ref().map(|p| {
            if cfg.service.has_containers() {
                format!("nemesis verify-fix {p} --image <patched.tar>")
            } else if cfg.service.program == "bin/app" {
                format!("nemesis verify-fix {p} --binary <patched-binary>")
            } else {
                format!("nemesis verify-fix {p} --pack-dir <patched-pack-dir>")
            }
        }),
        seed_sha256: replay_target.and_then(|rt| rt.seed_sha256.clone()),
        config_sha256: replay_target
            .and_then(|rt| rt.config_sha256.clone())
            .or_else(|| cfg.config_sha256.clone()),
    };
    let mut cov_fail = CoverageProof {
        ops_attempted: live_attempted as u64,
        ops_committed: live_committed as u64,
        nbd_writes_workload: nbd_writes_delta,
        barriers_captured,
        barriers_evaluated: evaluated,
        barriers_dropped,
        volatile_bytes_evicted,
        trace_events_dropped,
        crash_states_evaluated: evaluated,
        crash_states_failed: failed.max(1),
        faults_expected,
        faults_injected,
        fiemap_quirk,
        partial_coverage_note: partial_note,
        artifact_changed: replay_target.and_then(|rt| rt.artifact_changed),
        ..Default::default()
    };
    let mut dummy_reqs = CoverageRequirements::default();
    v05_ev.apply_to_coverage(
        &cfg.faults,
        cfg.strict_properties,
        replay_target,
        &mut cov_fail,
        &mut dummy_reqs,
    );
    let (tv, _) = TrialVerdict::finalize(
        cfg.service.name.clone(),
        cfg.accel,
        cfg.fs_type,
        wall_ms,
        Some(phase.to_string()),
        scrubbed_violations.clone(),
        None,
        cov_fail,
        &CoverageRequirements::default(),
        artifacts,
        None,
    );
    if let Some(out_dir) = &cfg.out_dir {
        let _ = write_verdict_json_atomic(&out_dir.join("verdict.json"), &tv, &redactor);
    }

    Ok(HttpGateReport {
        passed: false,
        budget_exceeded: false,
        inconclusive_reason: None,
        service_name: cfg.service.name.clone(),
        accel: cfg.accel,
        live_transfers_attempted: live_attempted,
        live_transfers_committed: live_committed,
        crash_states_evaluated: evaluated,
        crash_states_failed: failed,
        barriers_captured,
        wall_ms,
        violations: scrubbed_violations,
        failure_signature: Some(sig),
        saved_seed,
        has_exact_disk_patch,
        trial_verdict: Some(tv),
    })
}

