use super::*;

// ============================================================================
// Unified Generic Idempotent Webhook / CRUD Gate (`[workload.webhook]`)
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct PlannedWebhookEvent {
    pub(crate) event_id: String,
    pub(crate) seq: u64,
    pub(crate) body: String,
    pub(crate) expected_fields: BTreeMap<String, serde_json::Value>,
}

pub(crate) fn plan_webhook_events(ops: usize, wh: &HttpWebhookWorkloadSpec) -> Vec<PlannedWebhookEvent> {
    let mut out = Vec::with_capacity(ops);
    for i in 0..ops {
        let seq = (i as u64) + 1;
        let event_id = format!("evt-{seq:04}");
        let body = render_template(
            &wh.body,
            &[
                ("event_id", event_id.clone()),
                ("key", event_id.clone()),
                ("idempotency_key", event_id.clone()),
                ("seq", seq.to_string()),
            ],
        );
        let mut expected_fields = BTreeMap::new();
        if !wh.check_fields.is_empty() {
            if let Ok(parsed_body) = serde_json::from_str::<serde_json::Value>(&body) {
                for f in &wh.check_fields {
                    if let Some(v) = json_get_path(&parsed_body, f) {
                        expected_fields.insert(f.clone(), v.clone());
                    }
                }
            }
        }
        out.push(PlannedWebhookEvent {
            event_id,
            seq,
            body,
            expected_fields,
        });
    }
    out
}

pub(crate) async fn query_webhook_observation(
    caller_vm: &mut RunningVm,
    base_url: &str,
    wh: &HttpWebhookWorkloadSpec,
    base_headers: &BTreeMap<String, String>,
    event_ids: &[String],
) -> Result<WebhookListObservation> {
    if let Some(list_ep) = &wh.list {
        let (method, path) = parse_method_path(list_ep)?;
        let url = format!("{base_url}{path}");
        let (out, parsed) =
            send_http_via_vm(caller_vm, &method, &url, base_headers, "", 1, 5_000).await?;
        let resp = parsed.ok_or_else(|| {
            anyhow::anyhow!(
                "webhook list GET {url} failed (ok={} timed_out={} err={:?})",
                out.ok,
                out.timed_out,
                out.error
            )
        })?;
        if !matches!(resp.status, Some(200..=299)) {
            bail!(
                "webhook list {url} returned non-2xx {:?}: {}",
                resp.status,
                resp.body.trim()
            );
        }
        return parse_webhook_list_json(&resp.body, &wh.list_path, &wh.match_field);
    }

    if let Some(lookup_tpl) = &wh.lookup {
        let (method, path_tpl) = parse_method_path(lookup_tpl)?;
        let mut items_by_key: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
        for eid in event_ids {
            let path = render_template(
                &path_tpl,
                &[
                    ("event_id", eid.clone()),
                    ("key", eid.clone()),
                    ("idempotency_key", eid.clone()),
                ],
            );
            let url = format!("{base_url}{path}");
            let (out, parsed) =
                send_http_via_vm(caller_vm, &method, &url, base_headers, "", 1, 4_000).await?;
            let resp = parsed.ok_or_else(|| {
                anyhow::anyhow!(
                    "webhook lookup {url} failed (ok={} timed_out={} err={:?})",
                    out.ok,
                    out.timed_out,
                    out.error
                )
            })?;
            match resp.status {
                Some(200..=299) => {
                    let val = if resp.body.trim().is_empty() {
                        serde_json::json!({ &wh.match_field: eid })
                    } else {
                        serde_json::from_str::<serde_json::Value>(&resp.body).with_context(|| {
                            format!(
                                "webhook lookup {url} returned HTTP 2xx with corrupt non-JSON body: {:?}",
                                resp.body.trim()
                            )
                        })?
                    };
                    items_by_key.entry(eid.clone()).or_default().push(val);
                }
                Some(404) => {}
                other => {
                    bail!(
                        "webhook lookup {url} returned unexpected status {other:?}: {}",
                        resp.body.trim()
                    );
                }
            }
        }
        return Ok(WebhookListObservation {
            items_by_key,
            truncated: false,
        });
    }

    bail!("[workload.webhook] must configure at least one of `list` or `lookup`")
}

pub(super) fn canonical_webhook_attempts_digest(cut_attempts: &[WebhookAttempt]) -> String {
    let mut h = Sha256::new();
    for a in cut_attempts {
        let tag = match &a.outcome {
            WebhookOutcome::Committed => "C",
            WebhookOutcome::Rejected { .. } => "R",
            WebhookOutcome::Indeterminate { .. } => "I",
        };
        h.update(format!("{}:{}:{}|", a.event_id, a.seq, tag).as_bytes());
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

pub(super) async fn run_webhook_http_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
    wh: &HttpWebhookWorkloadSpec,
    replay_target: Option<&HttpReplayTarget>,
) -> Result<HttpGateReport> {
    assets.validate()?;
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(cache_dir.map(Path::to_path_buf), None);
    let resolved_disks = resolve_and_verify_service_disks(&cfg.service, &resolver, true)?;
    let tools_sha256 = resolved_disks.tools_sha256.clone();
    let events = plan_webhook_events(cfg.workload.ops.max(1), wh);
    let can_test_idempotency = wh.idempotent
        && (!wh.idempotency_header.trim().is_empty()
            || wh.body.contains("{{event_id}}")
            || wh.body.contains("{{key}}")
            || wh.body.contains("{{idempotency_key}}")
            || wh.mutate.contains("{{event_id}}")
            || wh.mutate.contains("{{key}}")
            || wh.mutate.contains("{{idempotency_key}}"));

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-webhook-gate")?;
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
    let (effective_fault_schedule, eio_target_idx) =
        build_http_fault_schedule(&cfg.faults, "wh", events.len())?;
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
                return Err(e).context("failed booting webhook client microVM");
            }
            (Err(e), Ok(cv)) => {
                let _ = cv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting webhook server microVM");
            }
            (Err(e), Err(_)) => {
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting webhook microVMs");
            }
        }
    } else {
        match RunningVm::boot(srv_vm_cfg).await {
            Ok(sv) => (sv, None, None),
            Err(e) => {
                let _ = srv_nbd.shutdown().await;
                return Err(e).context("failed booting webhook server microVM");
            }
        }
    };

    let base_url = if client_vm_opt.is_some() {
        format!("http://10.77.0.1:{}", cfg.service.effective_port())
    } else {
        format!("http://127.0.0.1:{}", cfg.service.effective_port())
    };

    let mut attempts: Vec<WebhookAttempt> = Vec::new();
    let mut op_trace_milestones: Vec<(u64, u64, usize, usize)> = Vec::new();
    let mut post_init_trace_seq = 0u64;
    let mount_end_op_seq = srv_nbd.with_store(|st| st.op_seq());
    let mount_end_writes = srv_nbd.writes_seen();
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut data_has_reg_files = true;
    let mut live_violations = Vec::new();
    let mut live_inconclusive = false;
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

        let (mut_method, mut_path_tpl) = parse_method_path(&wh.mutate)?;
        let mut attempt_seq = 1u64;

        let chaos_midpoint = events.len() / 2;
        for (idx, ev) in events.iter().enumerate() {
            let _ = eio_target_idx;
            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("wh:{idx}"),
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

            let mut_path = render_template(
                &mut_path_tpl,
                &[
                    ("event_id", ev.event_id.clone()),
                    ("key", ev.event_id.clone()),
                    ("idempotency_key", ev.event_id.clone()),
                    ("seq", ev.seq.to_string()),
                ],
            );
            let mut_url = format!("{base_url}{mut_path}");
            let mut headers = cfg.service.headers.clone();
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            if !wh.idempotency_header.trim().is_empty() {
                headers.insert(wh.idempotency_header.clone(), ev.event_id.clone());
            }

            // Optional true guest `-ENOSPC` injection on the final event (when ops >= 3).
            let do_enospc = cfg.faults.enospc && events.len() >= 3 && idx + 1 == events.len();
            if do_enospc {
                // Sample pre-ENOSPC disk writes BEFORE filling disk so filler I/O never defeats MisconfiguredDataMount!
                let _ = srv_vm.trigger_writeback().await;
                writes_after_workload = srv_nbd.writes_seen();
                srv_vm
                    .fill_disk(cfg.faults.enospc_leave_bytes)
                    .await
                    .context("webhook gate ENOSPC fill_disk failed")?;
            }

            let att_before = attempts.len();
            let trace_before = srv_nbd.with_store(|st| st.trace_seq());

            let do_blackhole =
                !do_enospc && can_test_idempotency && cfg.faults.network_chaos && idx == 1;
            let do_concurrent_dup =
                !do_enospc && can_test_idempotency && cfg.faults.network_chaos && idx == 2;

            if do_blackhole {
                if let Some(s) = sw.as_ref() {
                    s.block_after_tcp_payload(10, 1, 1, 10);
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r1) = send_http_via_vm(
                        caller,
                        &mut_method,
                        &mut_url,
                        &headers,
                        &ev.body,
                        1,
                        900,
                    )
                    .await?;
                    let out1 = r1
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_webhook_attempt(&a))
                        .unwrap_or(WebhookOutcome::Indeterminate {
                            reason: "response blackhole timeout".to_string(),
                        });
                    attempts.push(WebhookAttempt {
                        attempt_id: attempt_seq,
                        event_id: ev.event_id.clone(),
                        seq: ev.seq,
                        expected_fields: ev.expected_fields.clone(),
                        outcome: out1,
                    });
                    attempt_seq += 1;
                    s.heal_all();
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r2) = send_http_via_vm(
                        caller,
                        &mut_method,
                        &mut_url,
                        &headers,
                        &ev.body,
                        1,
                        5_000,
                    )
                    .await?;
                    let out2 = r2
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_webhook_retry_attempt(&a, &wh.duplicate_statuses))
                        .unwrap_or(WebhookOutcome::Indeterminate {
                            reason: "blackhole retry failed".to_string(),
                        });
                    attempts.push(WebhookAttempt {
                        attempt_id: attempt_seq,
                        event_id: ev.event_id.clone(),
                        seq: ev.seq,
                        expected_fields: ev.expected_fields.clone(),
                        outcome: out2,
                    });
                    attempt_seq += 1;
                } else {
                    for retry_i in 0..2 {
                        let (_, r) = send_http_via_vm(
                            &mut srv_vm,
                            &mut_method,
                            &mut_url,
                            &headers,
                            &ev.body,
                            1,
                            5_000,
                        )
                        .await?;
                        let out = r
                            .and_then(|resp| resp.attempts.into_iter().next())
                            .map(|a| {
                                if retry_i > 0 {
                                    classify_webhook_retry_attempt(&a, &wh.duplicate_statuses)
                                } else {
                                    classify_webhook_attempt(&a)
                                }
                            })
                            .unwrap_or(WebhookOutcome::Indeterminate {
                                reason: "loopback retry failed".to_string(),
                            });
                        attempts.push(WebhookAttempt {
                            attempt_id: attempt_seq,
                            event_id: ev.event_id.clone(),
                            seq: ev.seq,
                            expected_fields: ev.expected_fields.clone(),
                            outcome: out,
                        });
                        attempt_seq += 1;
                    }
                }
            } else if do_concurrent_dup {
                if let Some(s) = sw.as_ref() {
                    s.set_duplicate_pct(15);
                }
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) = send_http_via_vm(
                    caller,
                    &mut_method,
                    &mut_url,
                    &headers,
                    &ev.body,
                    3,
                    5_000,
                )
                .await?;
                if let Some(s) = sw.as_ref() {
                    s.heal_all();
                }
                let sub_atts = r.map(|resp| resp.attempts).unwrap_or_default();
                if sub_atts.is_empty() {
                    attempts.push(WebhookAttempt {
                        attempt_id: attempt_seq,
                        event_id: ev.event_id.clone(),
                        seq: ev.seq,
                        expected_fields: ev.expected_fields.clone(),
                        outcome: WebhookOutcome::Indeterminate {
                            reason: "concurrent dup storm failed".to_string(),
                        },
                    });
                    attempt_seq += 1;
                } else {
                    for a in sub_atts {
                        attempts.push(WebhookAttempt {
                            attempt_id: attempt_seq,
                            event_id: ev.event_id.clone(),
                            seq: ev.seq,
                            expected_fields: ev.expected_fields.clone(),
                            outcome: classify_webhook_attempt(&a),
                        });
                        attempt_seq += 1;
                    }
                }
            } else {
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) = send_http_via_vm(
                    caller,
                    &mut_method,
                    &mut_url,
                    &headers,
                    &ev.body,
                    1,
                    5_000,
                )
                .await?;
                let out = r
                    .and_then(|resp| resp.attempts.into_iter().next())
                    .map(|a| classify_webhook_attempt(&a))
                    .unwrap_or(WebhookOutcome::Indeterminate {
                        reason: "webhook HTTP call failed".to_string(),
                    });
                attempts.push(WebhookAttempt {
                    attempt_id: attempt_seq,
                    event_id: ev.event_id.clone(),
                    seq: ev.seq,
                    expected_fields: ev.expected_fields.clone(),
                    outcome: out,
                });
                attempt_seq += 1;
            }

            if do_enospc && cfg.faults.enospc_release_before_crash {
                srv_vm
                    .release_disk()
                    .await
                    .context("webhook gate ENOSPC release_disk failed")?;
            }

            stamp_http_marker(
                &mut srv_vm,
                &srv_nbd,
                &format!("after_wh:{idx}"),
                Some(idx as u64),
                MarkerFence::QuiesceInflight,
            )
            .await;
            let trace_after = srv_nbd.with_store(|st| st.trace_seq());
            op_trace_milestones.push((trace_before, trace_after, att_before, attempts.len()));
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
        drain_vm_properties(&mut srv_vm, &mut v05_ev.properties, &redactor).await;
        stamp_http_marker(
            &mut srv_vm,
            &srv_nbd,
            "post_workload",
            None,
            MarkerFence::None,
        )
        .await;

        let all_ids: Vec<String> = events.iter().map(|e| e.event_id.clone()).collect();
        let obs_res = {
            let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
            query_webhook_observation(caller, &base_url, wh, &cfg.service.headers, &all_ids).await
        };
        match obs_res {
            Ok(obs) => {
                let verdict =
                    evaluate_webhook_oracle(&attempts, &obs, &wh.check_fields, wh.idempotent, "live");
                live_inconclusive |= verdict.inconclusive;
                live_violations.extend(verdict.violations);
            }
            Err(e) => {
                live_violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("live webhook observation failed: {e:#}"),
                });
            }
        }

        if !srv_nbd.is_sticky_write_fault_active() {
            let _ = srv_vm.trigger_writeback().await;
        }
        if writes_after_workload == 0 {
            writes_after_workload = srv_nbd.writes_seen();
        }
        if writes_after_workload.saturating_sub(writes_before_workload) == 0 {
            // Read-only O_NOATIME check for any regular file under `/mnt/data` (ignoring empty
            // guest-created OCI volume subdirs and `lost+found`), so OCI `mkdir` metadata writes
            // never mask `MisconfiguredDataMount` while real on-disk buffered DBs (`redb`) still
            // proceed to `post_workload_cut`.
            data_has_reg_files = srv_vm
                .fiemap_scan(None, 8, false)
                .await
                .map(|(files, _)| !files.is_empty())
                .unwrap_or(true);
        }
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

    let boot1_prop_eval = v05_ev.properties.evaluate(false, false);
    live_violations.extend(boot1_prop_eval.violations);
    v05_ev.persist_properties_if_any(cfg.out_dir.as_deref());

    let live_committed = attempts
        .iter()
        .filter(|a| matches!(a.outcome, WebhookOutcome::Committed))
        .map(|a| a.event_id.as_str())
        .collect::<BTreeSet<_>>()
        .len();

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
            &[],
            &attempts,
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
                "MisconfiguredDataMount: service committed {live_committed} writes but wrote 0 sectors to the NBD {} data disk (ensure DB/state path is listed in `data_mounts`)",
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
                &[],
                &attempts,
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
                "0/{} live webhook events committed (check endpoint routes/auth or pass --env KEY=VAL) — refusing vacuous PASS",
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
            live_inconclusive,
            explicit,
            &v05_ev,
            replay_target,
            start,
        ));
    }

    struct WebhookCrashCandidate {
        label: String,
        flush_num: u64,
        is_torn_4k: bool,
        is_keep_all: bool,
        snapshot: DurableSnapshot,
        pre_amnesia_durable: DurableSnapshot,
        attempts_at_cut: Vec<WebhookAttempt>,
        do_post_crash_retry: bool,
        barrier_anchor: Option<BarrierAnchor>,
    }

    let mut candidates: Vec<WebhookCrashCandidate> = Vec::new();
    let mut seen_disks: BTreeSet<(String, String)> = BTreeSet::new();

    // Filter by `trace_seq_before_flush > post_init_trace_seq` (fixes Wave 1 FUA-only barrier drop on wh #0!).
    let post_init_barriers: Vec<_> = srv_store
        .barriers()
        .iter()
        .filter(|b| b.trace_seq_before_flush > post_init_trace_seq)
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
            &post_init_barriers,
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
        let max_barriers = if cfg.accel.is_tcg() { 2usize } else { 8usize };
        let mut sel = select_evenly_spaced(post_init_barriers.len(), max_barriers);
        if let Some(target_f) = replay_target.and_then(|rt| rt.barrier_flush) {
            for (pos, b) in post_init_barriers.iter().enumerate() {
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
    let mut wh_marker_ordinals: BTreeMap<String, u64> = BTreeMap::new();
    for &b_idx in &selected_indices {
        let bar = post_init_barriers[b_idx];
        let feat = analyze_barrier(bar);
        let m_key = bar.op_marker_id.clone().unwrap_or_default();
        let m_ord = {
            let e = wh_marker_ordinals.entry(m_key.clone()).or_insert(0);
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

        let mut cut_attempts = Vec::new();
        let marker_cut = bar.op_marker_id.as_deref().map(parse_op_marker_id);
        match marker_cut {
            Some(CausalTarget::Wh(wh_idx)) => {
                for (m_idx, &(_, _, a_before, a_after)) in op_trace_milestones.iter().enumerate() {
                    if m_idx < wh_idx {
                        cut_attempts.extend(attempts[a_before..a_after].iter().cloned());
                    } else if m_idx == wh_idx {
                        for a in &attempts[a_before..a_after] {
                            let mut c = a.clone();
                            c.outcome = WebhookOutcome::Indeterminate {
                                reason: format!("in-flight at NBD barrier #{} ({})", bar.flush_epoch_after, bar.op_marker_id.as_deref().unwrap_or("wh")),
                            };
                            cut_attempts.push(c);
                        }
                    }
                }
            }
            Some(CausalTarget::AfterWh(wh_idx)) => {
                for (m_idx, &(_, _, a_before, a_after)) in op_trace_milestones.iter().enumerate() {
                    if m_idx <= wh_idx {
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
                            c.outcome = WebhookOutcome::Indeterminate {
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
            let digest = canonical_webhook_attempts_digest(&cut_attempts);
            if seen_disks.insert((sha, digest)) {
                candidates.push(WebhookCrashCandidate {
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
    candidates.push(WebhookCrashCandidate {
        label: "post_workload_cut".to_string(),
        flush_num: srv_store.metrics().flushes + 1,
        is_torn_4k: false,
        is_keep_all: false,
        snapshot: final_outcome.snapshot,
        pre_amnesia_durable: srv_store.durable_snapshot().clone(),
        attempts_at_cut: attempts.clone(),
        do_post_crash_retry: can_test_idempotency,
        barrier_anchor: Some(BarrierAnchor {
            op_marker_id: Some("post_workload".to_string()),
            barrier_class: Some(final_feat.class.as_str().to_string()),
            extent_hash: Some(format!("{:016x}", final_feat.extent_hash)),
        }),
    });
    let _ = &mut selected_indices;

    let last_committed_evt: Option<PlannedWebhookEvent> = events
        .iter()
        .rev()
        .find(|ev| {
            attempts
                .iter()
                .any(|a| a.event_id == ev.event_id && matches!(a.outcome, WebhookOutcome::Committed))
        })
        .cloned();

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
        let wh_c = wh.clone();
        let disks_c = Arc::clone(&disks_arc);
        let sq_check_c = cfg.sqlite_integrity_check.clone();
        let accel_c = cfg.accel;
        let fs_type_c = cfg.fs_type;
        let allow_pre_err = live_faults_injected > 0 || cfg.faults.enospc;
        let do_rec_crash = cfg.faults.recovery_crash;
        let do_rec_torn = cfg.faults.recovery_crash_torn;
        let rec_seed = cfg.faults.base_seed ^ (idx as u64);
        let retry_c = if cand.do_post_crash_retry {
            last_committed_evt.clone()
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
                    Err(e) => return (idx, cand, retry_c.map(|e| e.event_id), Err(e)),
                }
            }
            let res = evaluate_webhook_recovery_candidate(
                &assets_c,
                &svc_c,
                &wh_c,
                &disks_c,
                sq_check_c.as_deref(),
                accel_c,
                fs_type_c,
                allow_pre_err,
                &work_dir,
                cand.snapshot.clone(),
                cand.attempts_at_cut.clone(),
                retry_c.as_ref(),
                &cand.label,
            )
            .await;
            (idx, cand, retry_c.map(|e| e.event_id), res)
        });
    }

    type WhSlot = (
        WebhookCrashCandidate,
        Option<String>,
        Vec<Violation>,
        bool,
        crate::properties::PropertyLedger,
    );
    let mut ordered: Vec<Option<WhSlot>> = (0..total_candidates).map(|_| None).collect();
    let mut worker_err = None;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, cand, retry_key, Ok((viols, inconc, rec_props)))) => {
                ordered[idx] = Some((cand, retry_key, viols, inconc, rec_props));
            }
            Ok((_, _, _, Err(e))) => {
                worker_err = Some(e);
                join_set.shutdown().await;
                break;
            }
            Err(e) => {
                worker_err = Some(anyhow::anyhow!("webhook recovery worker panicked: {e}"));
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
    let mut any_inconc = live_inconclusive;
    let mut first_fail: Option<(WebhookCrashCandidate, Option<String>, Vec<Violation>)> = None;

    for (cand, retry_key, viols, inconc, rec_props) in ordered.into_iter().flatten() {
        evaluated += 1;
        any_inconc |= inconc;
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
            &[],
            &cand.attempts_at_cut,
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
            &[],
            &attempts,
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
        if rt.expect_barrier_phase && post_init_barriers.is_empty() {
            explicit_inconclusive = Some(
                "replay captured 0 post-init NBD flush barriers — cannot verify barrier_flush_* fix"
                    .to_string(),
            );
        } else if !rt.verify_fix_mode {
            if let Some(target_f) = rt
                .barrier_flush
                .filter(|_| !replay_target_found && selected_indices.len() < post_init_barriers.len())
            {
                explicit_inconclusive = Some(format!(
                    "replay did not observe recorded barrier flush #{target_f} and subsampled {}/{} barriers — cannot verify fix without full barrier coverage",
                    selected_indices.len(),
                    post_init_barriers.len()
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
        any_inconc,
        explicit_inconclusive,
        &v05_ev,
        replay_target,
        start,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_webhook_recovery_candidate(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    wh: &HttpWebhookWorkloadSpec,
    disks: &ResolvedServiceDisks,
    sqlite_integrity_check: Option<&str>,
    accel: VmAccel,
    fs_type: FsType,
    allow_preexisting_fs_errors: bool,
    work_dir: &Path,
    crashed_snapshot: DurableSnapshot,
    mut cut_attempts: Vec<WebhookAttempt>,
    post_crash_retry_evt: Option<&PlannedWebhookEvent>,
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
    let mut inconclusive = false;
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
        let ids: Vec<String> = cut_attempts
            .iter()
            .map(|a| a.event_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        match query_webhook_observation(&mut vm, &base_url, wh, &svc.headers, &ids).await {
            Ok(obs) => {
                let v = evaluate_webhook_oracle(
                    &cut_attempts,
                    &obs,
                    &wh.check_fields,
                    wh.idempotent,
                    phase,
                );
                inconclusive |= v.inconclusive;
                violations.extend(v.violations);
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("post-crash webhook observation failed at {phase}: {e:#}"),
                });
            }
        }

        // Post-crash reboot redelivery killer (catches in-memory dict/Set/LRU idempotency caches!).
        if violations.is_empty() {
            if let Some(ev) = post_crash_retry_evt {
                let (mut_method, mut_path_tpl) = parse_method_path(&wh.mutate)?;
                let mut_path = render_template(
                    &mut_path_tpl,
                    &[
                        ("event_id", ev.event_id.clone()),
                        ("key", ev.event_id.clone()),
                        ("idempotency_key", ev.event_id.clone()),
                        ("seq", ev.seq.to_string()),
                    ],
                );
                let mut_url = format!("{base_url}{mut_path}");
                let mut headers = svc.headers.clone();
                headers.insert("Content-Type".to_string(), "application/json".to_string());
                if !wh.idempotency_header.trim().is_empty() {
                    headers.insert(wh.idempotency_header.clone(), ev.event_id.clone());
                }
                let (_, r) = send_http_via_vm(
                    &mut vm,
                    &mut_method,
                    &mut_url,
                    &headers,
                    &ev.body,
                    1,
                    5_000,
                )
                .await?;
                let retry_att = r.and_then(|resp| resp.attempts.into_iter().next());
                if let Some(att) = &retry_att {
                    if let Some(code) = att.status {
                        // Exempt transient overload/timeout statuses (408/429/499/5xx) to maintain 0-FP!
                        let is_transient = matches!(code, 408 | 429 | 499 | 500..=599);
                        if !is_transient && !wh.duplicate_statuses.contains(&code) {
                            violations.push(Violation {
                                kind: ViolationKind::IdempotencyViolation,
                                message: format!(
                                    "post-crash redelivery of {:?} returned HTTP {code} (allowed duplicate_statuses={:?}): {}",
                                    ev.event_id,
                                    wh.duplicate_statuses,
                                    att.body.trim()
                                ),
                            });
                        }
                    }
                }
                let out = retry_att
                    .as_ref()
                    .map(|a| classify_webhook_retry_attempt(a, &wh.duplicate_statuses))
                    .unwrap_or(WebhookOutcome::Indeterminate {
                        reason: "post-crash retry failed".to_string(),
                    });
                cut_attempts.push(WebhookAttempt {
                    attempt_id: (cut_attempts.len() as u64) + 1000,
                    event_id: ev.event_id.clone(),
                    seq: ev.seq,
                    expected_fields: ev.expected_fields.clone(),
                    outcome: out,
                });

                match query_webhook_observation(&mut vm, &base_url, wh, &svc.headers, &ids).await {
                    Ok(obs2) => {
                        let v2 = evaluate_webhook_oracle(
                            &cut_attempts,
                            &obs2,
                            &wh.check_fields,
                            wh.idempotent,
                            "post_crash_retry",
                        );
                        inconclusive |= v2.inconclusive;
                        violations.extend(v2.violations);
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("post-crash-retry webhook observation failed: {e:#}"),
                        });
                    }
                }
            }
        }

        // Stop containers cleanly BEFORE sqlite_verify (non-root safe!).
        let _ = vm.service_stop().await;
        if let Some(db_path) = sqlite_integrity_check {
            let db_rel = translate_sqlite_path_for_guest(db_path, svc);
            let has_committed = cut_attempts
                .iter()
                .any(|a| matches!(a.outcome, WebhookOutcome::Committed));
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
    Ok((violations, inconclusive, rec_props))
}

pub(super) fn select_evenly_spaced(len: usize, max_count: usize) -> Vec<usize> {
    if len == 0 || max_count == 0 {
        return Vec::new();
    }
    if len <= max_count {
        return (0..len).collect();
    }
    if max_count == 1 {
        return vec![len - 1];
    }
    let mut out = Vec::with_capacity(max_count);
    for i in 0..max_count {
        let idx = i * (len - 1) / (max_count - 1);
        if out.last().copied() != Some(idx) {
            out.push(idx);
        }
    }
    out
}

