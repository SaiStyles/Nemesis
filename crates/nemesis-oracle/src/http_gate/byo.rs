use super::*;

pub(crate) fn resolve_byo_exec_target(
    exec_in: &str,
    svc: &HttpServiceSpec,
    disks: &ResolvedServiceDisks,
) -> Result<CommandExecTarget> {
    let mode = exec_in.trim();
    if mode.eq_ignore_ascii_case("guest") {
        return Ok(CommandExecTarget::Guest);
    }
    if mode.is_empty() || mode.eq_ignore_ascii_case("auto") {
        if disks.app_slot.is_some() {
            return Ok(CommandExecTarget::Container {
                name: svc.name.clone(),
            });
        }
        return Ok(CommandExecTarget::Guest);
    }
    if disks.app_slot.is_some() && mode == svc.name {
        return Ok(CommandExecTarget::Container {
            name: svc.name.clone(),
        });
    }
    for (idx, sc) in svc.sidecars.iter().enumerate() {
        if sc.name == mode && disks.sidecar_slots.get(idx).and_then(|s| s.as_ref()).is_some() {
            return Ok(CommandExecTarget::Container {
                name: sc.name.clone(),
            });
        }
    }
    bail!(
        "invalid [workload.byo].exec_in={exec_in:?}: expected \"auto\", \"guest\", or a running OCI container name (app={:?}, sidecars={:?})",
        disks.app_slot.as_ref().map(|_| svc.name.as_str()),
        svc.sidecars
            .iter()
            .filter(|s| s.erofs_img.is_some())
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
    )
}

pub(crate) fn format_byo_receipts(receipts: &[ByoReceipt]) -> String {
    let mut out = String::new();
    for r in receipts {
        out.push_str(&r.id);
        if !r.payload.is_empty() {
            out.push(' ');
            out.push_str(&r.payload);
        }
        out.push('\n');
    }
    out
}

/// Generate OS CSPRNG bytes for unguessable per-run phantom canary IDs and positions.
fn csprng_u64() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        if f.read_exact(&mut buf).is_ok() {
            return u64::from_le_bytes(buf);
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    nanos ^ (u64::from(std::process::id()).wrapping_mul(0xbf58_476d_1ce4_e5b9))
}

/// Build an unguessable per-run phantom receipt file by **replacing** one real receipt at a CSPRNG
/// index with a shape-matched phantom ID (keeping `NEMESIS_RECEIPT_COUNT` identical and never
/// revealing a static canary token!).
pub(crate) fn build_phantom_receipt_content(receipts: &[ByoReceipt]) -> String {
    if receipts.is_empty() {
        return format!("r{:016x} p{:016x}\n", csprng_u64(), csprng_u64());
    }
    let replace_idx = (csprng_u64() as usize) % receipts.len();
    let template = &receipts[replace_idx];
    let existing_ids: BTreeSet<&str> = receipts.iter().map(|r| r.id.as_str()).collect();

    let prefix = template
        .id
        .rfind(['_', '-', ':', '/'])
        .map(|i| &template.id[..=i])
        .unwrap_or("");
    let phantom_id = loop {
        let cand = format!("{prefix}{:012x}", csprng_u64() & 0xffff_ffff_ffff);
        if !existing_ids.contains(cand.as_str()) {
            break cand;
        }
    };
    let phantom_payload = if template.payload.is_empty() {
        String::new()
    } else {
        format!("{:012x}", csprng_u64() & 0xffff_ffff_ffff)
    };

    let mut out = String::new();
    for (idx, r) in receipts.iter().enumerate() {
        if idx == replace_idx {
            out.push_str(&phantom_id);
            if !phantom_payload.is_empty() {
                out.push(' ');
                out.push_str(&phantom_payload);
            }
        } else {
            out.push_str(&r.id);
            if !r.payload.is_empty() {
                out.push(' ');
                out.push_str(&r.payload);
            }
        }
        out.push('\n');
    }
    out
}

/// Digest `(disk_sha, receipt IDs, ambiguous IDs, effects_at_cut)` so recovery candidate dedup
/// NEVER collapses two cuts that differ in mock effects or ambiguous/receipt sets!
pub(super) fn candidate_dedup_key(
    disk_sha: &str,
    receipts: &[ByoReceipt],
    ambiguous: &[ByoReceipt],
    effects: &[MockEffectRecord],
) -> String {
    let mut h = Sha256::new();
    h.update(disk_sha.as_bytes());
    h.update(b"\0R:");
    for r in receipts {
        h.update(r.id.as_bytes());
        h.update(b"=");
        h.update(r.payload.as_bytes());
        h.update(b"\n");
    }
    h.update(b"\0A:");
    for a in ambiguous {
        h.update(a.id.as_bytes());
        h.update(b"=");
        h.update(a.payload.as_bytes());
        h.update(b"\n");
    }
    h.update(b"\0E:");
    for e in effects {
        h.update(e.mock.as_bytes());
        h.update(b":");
        h.update(e.seq.to_le_bytes());
        h.update(b":");
        h.update([u8::from(e.committed), u8::from(e.dedup_hit), u8::from(e.fault_fired)]);
        if let Some(eid) = &e.effect_id {
            h.update(eid.as_bytes());
        }
        h.update(b"\n");
    }
    format!("{:x}", h.finalize())
}

pub(crate) fn build_byo_env(
    svc: &HttpServiceSpec,
    byo: &ByoWorkloadSpec,
    disks: &ResolvedServiceDisks,
    seed: u64,
    mock_endpoints: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = byo.env.clone();
    env.insert("NEMESIS_TARGET_HOST".to_string(), "127.0.0.1".to_string());
    if let Some(port) = svc.port {
        env.insert("NEMESIS_TARGET_PORT".to_string(), port.to_string());
    }
    env.insert("NEMESIS_SEED".to_string(), seed.to_string());
    if disks.tools_disk.is_some() {
        env.insert(
            "NEMESIS_SCRIPTS".to_string(),
            "/mnt/tools/scripts".to_string(),
        );
    }
    if svc.oneshot {
        env.insert("NEMESIS_DATA".to_string(), "/mnt/data".to_string());
    }
    for (name, url) in mock_endpoints {
        let key: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        env.insert(format!("NEMESIS_MOCK_{key}_URL"), url.clone());
    }
    env
}

pub(super) fn build_byo_fault_schedule(
    faults: &HttpFaultsSpec,
    min_receipts: usize,
) -> Result<Option<NbdFaultSchedule>> {
    if let Some(sched) = &faults.nbd_fault_schedule {
        sched.validate()?;
        return Ok(Some(sched.clone()));
    }
    let mut rules = Vec::new();
    if faults.disk_eio {
        let (after_marker, before_marker, label) = if let Some(m) = &faults.eio_at_marker {
            (
                m.clone(),
                format!("after_{m}"),
                format!("byo_disk_eio:{m}"),
            )
        } else {
            let k = faults
                .eio_at_op
                .unwrap_or(if min_receipts <= 1 { 0 } else { 1 });
            (
                format!("byo_op:{k}"),
                format!("after_byo_op:{k}"),
                format!("byo_disk_eio:byo_op:{k}"),
            )
        };
        rules.push(NbdFaultRule {
            matcher: NbdFaultMatcher::WriteShape {
                after_marker: Some(after_marker),
                before_marker: Some(before_marker),
                min_len: Some(4096),
                max_len: None,
                inplace: None,
                fua: None,
                nth: 1,
            },
            action: Default::default(),
            error: NbdErrKind::Eio,
            count: 1,
            sticky: false,
            label: Some(label),
        });
    }
    if let Some(ms) = faults.slow_disk_ms.filter(|&m| m > 0) {
        let k = if min_receipts <= 1 { 0 } else { 1 };
        rules.push(NbdFaultRule {
            matcher: NbdFaultMatcher::WriteShape {
                after_marker: Some(format!("byo_op:{k}")),
                before_marker: Some(format!("after_byo_op:{k}")),
                min_len: Some(512),
                max_len: None,
                inplace: None,
                fua: None,
                nth: 1,
            },
            action: nemesis_nbd::NbdFaultAction::Delay {
                min_ms: (ms / 2).max(1),
                max_ms: ms,
            },
            error: NbdErrKind::Eio,
            count: 8,
            sticky: false,
            label: Some(format!("byo_slow_disk:byo_op:{k}:{ms}ms")),
        });
    }
    if !rules.is_empty() {
        return Ok(Some(NbdFaultSchedule {
            fail_write_at: None,
            fail_flush_at: None,
            fail_read_at: None,
            error: NbdErrKind::Eio,
            sticky: false,
            rules,
        }));
    }
    Ok(None)
}

pub(crate) struct ByoRecoveryOutcome {
    pub(crate) violations: Vec<Violation>,
    pub(crate) verify_stderr: Option<String>,
    pub(crate) receipt_opened: bool,
    pub(crate) verify_exit_code: Option<i32>,
    pub(crate) mock_dropped: u64,
    pub(crate) inconclusive_reason: Option<String>,
    pub(crate) phantom_canary_passed: Option<bool>,
    pub(crate) properties: crate::properties::PropertyLedger,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_byo_recovery_candidate(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    byo: &ByoWorkloadSpec,
    disks: &ResolvedServiceDisks,
    sqlite_integrity_check: Option<&str>,
    accel: VmAccel,
    fs_type: FsType,
    allow_eio_mount_errors: bool,
    base_seed: u64,
    work_dir: &Path,
    snapshot: DurableSnapshot,
    receipts: &[ByoReceipt],
    ambiguous: &[ByoReceipt],
    pre_crash_effects: &[MockEffectRecord],
    ops_attempted: usize,
    run_phantom_canary: bool,
    phase: &str,
    active_marker: Option<&str>,
) -> Result<ByoRecoveryOutcome> {
    let target = resolve_byo_exec_target(&byo.exec_in, svc, disks)?;
    let pre_sb_errors = snapshot
        .read_fs_superblock_health()
        .map(|sb| u64::from(sb.error_count))
        .unwrap_or(0);
    let nbd_sock = work_dir.join("nbd.sock");
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::from_durable_snapshot(snapshot),
        NbdServerOptions::default(),
    )
    .await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, work_dir, accel)
        .enable_props_stream(work_dir);
    vm_cfg.fs_type = fs_type.as_str().to_string();
    vm_cfg.memory_mb = svc.memory_mb;
    vm_cfg.vcpus = svc.vcpus.clamp(1, 4);
    vm_cfg.tools_disk = disks.tools_disk.clone();
    vm_cfg.container_disks = disks.container_disks.clone();
    vm_cfg.require_mount_ok = false;

    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).with_context(|| format!("failed booting BYO recovery VM at {phase}"));
        }
    };

    let mut violations = Vec::new();
    let mut verify_stderr: Option<String> = None;
    let mut receipt_opened = false;
    let mut verify_exit_code = None;
    let mut mock_dropped = 0u64;
    let mut inconclusive_reason: Option<String> = None;
    let mut phantom_canary_passed: Option<bool> = None;
    let mut rec_props = crate::properties::PropertyLedger::default();
    let rec_redactor = build_service_redactor(svc);

    let body_res: Result<()> = async {
        let ready = vm.ready_info().clone();
        if !ready.mount_ok {
            violations.push(Violation {
                kind: ViolationKind::MountFailure,
                message: format!(
                    "data filesystem failed to mount at {phase}: {:?}",
                    ready.mount_err
                ),
            });
            return Ok(());
        }
        let allowed_errors = if allow_eio_mount_errors {
            pre_sb_errors.max(ready.fs_health.fs_errors_count)
        } else {
            0
        };
        if let Some(reason) = ready.fs_health.degraded_reason(allowed_errors) {
            violations.push(Violation {
                kind: ViolationKind::IntegrityCorruption,
                message: format!("filesystem degraded on boot at {phase}: {reason}"),
            });
            return Ok(());
        }

        // Start mock servers (re-seeded with Boot-1 `pre_crash_effects`) + service stack.
        let mock_endpoints = match start_service_stack_with_mocks(
            &mut vm,
            svc,
            disks,
            accel,
            false,
            false,
            pre_crash_effects,
        )
        .await
        {
            Ok(eps) => eps,
            Err(e) => {
                if let Ok(h) = vm.fs_health().await {
                    if let Some(reason) = h.degraded_reason(allowed_errors) {
                        violations.push(Violation {
                            kind: ViolationKind::IntegrityCorruption,
                            message: format!("filesystem degraded starting service at {phase}: {reason}"),
                        });
                    }
                }
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("service failed to restart after crash at {phase}: {e:#}"),
                });
                return Ok(());
            }
        };

        // Optional SQLite B-tree/freelist integrity check on the crashed disk.
        if let Some(db_rel_raw) = sqlite_integrity_check {
            let db_rel = translate_sqlite_path_for_guest(db_rel_raw, svc);
            if let Ok(sq) = vm.sqlite_verify_integrity_only(&db_rel).await {
                if !sq.integrity_ok {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!(
                            "SQLite PRAGMA integrity_check failed on {db_rel} at {phase}: {}",
                            sq.integrity_output
                        ),
                    });
                }
            }
        }

        let rcpt_text = format_byo_receipts(receipts);
        let amb_text = format_byo_receipts(ambiguous);
        let env = build_byo_env(svc, byo, disks, base_seed, &mock_endpoints);
        let verify_timeout_ms = if accel.is_tcg() {
            byo.verify_timeout_ms.saturating_mul(3).max(60_000)
        } else {
            byo.verify_timeout_ms
        };
        let out = vm
            .run_command_streaming(
                target.clone(),
                byo.verify_cmd.clone(),
                env.clone(),
                Some(rcpt_text),
                Some(amb_text.clone()),
                true,
                !svc.mocks.is_empty(),
                false,
                byo.scripts_dir.is_some(),
                Vec::new(),
                verify_timeout_ms,
                |_, _| {},
            )
            .await
            .with_context(|| format!("BYO verify_cmd RPC failed at {phase}"))?;

        if out.timed_out {
            bail!("BYO verify_cmd timed out after {verify_timeout_ms}ms at {phase}");
        }
        if let Some(pe) = out.protocol_error {
            bail!("BYO verify_cmd protocol/output error at {phase}: {pe}");
        }
        if matches!(out.exit_code, 126 | 127) {
            bail!(
                "BYO verify_cmd could not execute (exit {}) at {phase}: {}",
                out.exit_code,
                out.stderr.trim()
            );
        }

        receipt_opened = out.receipt_opened;
        verify_exit_code = Some(out.exit_code);
        let effects_json = out.effects_json;

        if out.exit_code != 0 {
            let redactor = build_service_redactor(svc);
            let raw_out = if !out.stderr.trim().is_empty() {
                out.stderr.trim()
            } else if !out.stdout.trim().is_empty() {
                out.stdout.trim()
            } else {
                ""
            };
            let detail = if !raw_out.is_empty() {
                let scrubbed = redactor.scrub_untrusted_output(raw_out);
                verify_stderr = Some(crate::redact::cap_utf8_bytes(&scrubbed, 4096));
                crate::redact::cap_utf8_bytes(&scrubbed, 512)
            } else {
                "no output".to_string()
            };
            let marker_suffix = active_marker
                .map(|m| format!(" [marker={m}]"))
                .unwrap_or_default();
            violations.push(Violation {
                kind: ViolationKind::VerifyCmdFailed,
                message: format!(
                    "BYO verify_cmd exited {} at {phase}{marker_suffix} (expected {} receipts): {detail}",
                    out.exit_code,
                    receipts.len()
                ),
            });
        }

        // Reconcile external side effects (`pre_crash_effects` + Boot-2 retries) vs `$NEMESIS_EFFECTS_OUT`.
        if !svc.mocks.is_empty() && phase != "blank_disk_canary" {
            let (boot2_effects, b2_drop) = vm.mock_drain(false).await.unwrap_or_default();
            mock_dropped = mock_dropped.saturating_add(b2_drop);
            if b2_drop > 0 {
                inconclusive_reason = Some(format!(
                    "MOCK_LOG_OVERFLOW: Boot-2 mock effect log dropped {b2_drop} record(s) at {phase}"
                ));
            } else {
                let mut combined_ext =
                    Vec::with_capacity(pre_crash_effects.len() + boot2_effects.len());
                combined_ext.extend_from_slice(pre_crash_effects);
                combined_ext.extend(boot2_effects);
                let has_side_effect_mock = svc.mocks.iter().any(|m| m.side_effect);
                let db_effects = match effects_json.as_deref() {
                    Some(raw) => Some(parse_db_effects_json(raw)?),
                    None => {
                        if has_side_effect_mock && out.exit_code == 0 {
                            inconclusive_reason = Some(format!(
                                "EFFECTS_OUT_MISSING: side-effect [[service.mocks]] configured, but verify_cmd did not write JSON to $NEMESIS_EFFECTS_OUT at {phase}"
                            ));
                        }
                        None
                    }
                };
                if inconclusive_reason.is_none() {
                    let mock_viols = evaluate_side_effect_divergence(
                        &svc.mocks,
                        &combined_ext,
                        db_effects.as_deref(),
                        ops_attempted,
                        phase,
                    );
                    violations.extend(mock_viols);
                }
            }
        }

        // Recovery-side CSPRNG Phantom-Receipt Canary when Boot-1 faults skipped the live phantom check!
        if run_phantom_canary && out.exit_code == 0 && !receipts.is_empty() {
            let phantom_text = build_phantom_receipt_content(receipts);
            let ph = vm
                .run_command_streaming(
                    target,
                    byo.verify_cmd.clone(),
                    env,
                    Some(phantom_text),
                    Some(amb_text),
                    true,
                    false,
                    false,
                    byo.scripts_dir.is_some(),
                    Vec::new(),
                    verify_timeout_ms,
                    |_, _| {},
                )
                .await
                .with_context(|| format!("BYO recovery phantom canary RPC failed at {phase}"))?;
            if ph.timed_out {
                bail!("BYO recovery phantom canary timed out after {verify_timeout_ms}ms at {phase}");
            }
            if let Some(pe) = ph.protocol_error {
                bail!("BYO recovery phantom canary protocol error at {phase}: {pe}");
            }
            if matches!(ph.exit_code, 126 | 127) {
                bail!(
                    "BYO verify_cmd could not execute during recovery phantom canary (exit {}): {}",
                    ph.exit_code,
                    ph.stderr.trim()
                );
            }
            if !ph.receipt_opened {
                phantom_canary_passed = Some(false);
                inconclusive_reason.get_or_insert_with(|| {
                    "RECEIPT_NOT_READ: verify_cmd never opened $NEMESIS_RECEIPT during recovery phantom canary (inotify IN_OPEN=false)".to_string()
                });
            } else if ph.exit_code == 0 {
                phantom_canary_passed = Some(false);
                inconclusive_reason.get_or_insert_with(|| {
                    "TAUTOLOGICAL_VERIFY_CMD: verify_cmd exited 0 when a real receipt was replaced with a random phantom receipt on recovery".to_string()
                });
            } else {
                phantom_canary_passed = Some(true);
            }
        }

        if let Ok(post_h) = vm.fs_health().await {
            if let Some(reason) = check_post_fs_health(&post_h, allowed_errors) {
                violations.push(Violation {
                    kind: ViolationKind::IntegrityCorruption,
                    message: format!("{reason} at {phase}"),
                });
            }
        }

        let _ = vm.service_stop().await;
        if let Ok((fc, fout)) = vm.fsck().await {
            if fc != 0 {
                violations.push(Violation {
                    kind: ViolationKind::IntegrityCorruption,
                    message: format!("read-only fsck failed (exit {fc}) at {phase}: {}", fout.trim()),
                });
            }
        }

        Ok(())
    }
    .await;

    if body_res.is_ok() && phase != "blank_disk_canary" {
        drain_vm_properties(&mut vm, &mut rec_props, &rec_redactor).await;
        let rec_pe = rec_props.evaluate(false, false);
        violations.extend(rec_pe.violations);
    }

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;
    body_res?;

    Ok(ByoRecoveryOutcome {
        violations,
        verify_stderr,
        receipt_opened,
        verify_exit_code,
        mock_dropped,
        inconclusive_reason,
        phantom_canary_passed,
        properties: rec_props,
    })
}

/// Run the generic, zero-hardcoded `[workload.byo]` crash-consistency gate with the
/// 4-part Anti-Tautology Canary (live intact check, zero-boot phantom-receipt canary,
/// fresh-VM `post_setup_snapshot` blank-disk canary, and `inotify(IN_OPEN)` receipt-read check).
pub(super) async fn run_byo_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
    byo: &ByoWorkloadSpec,
    replay_target: Option<&HttpReplayTarget>,
) -> Result<HttpGateReport> {
    ensure!(
        !byo.workload_cmd.is_empty() && !byo.workload_cmd[0].is_empty(),
        "[workload.byo].workload_cmd must not be empty"
    );
    ensure!(
        !byo.verify_cmd.is_empty() && !byo.verify_cmd[0].is_empty(),
        "[workload.byo].verify_cmd must not be empty"
    );
    ensure!(
        byo.min_receipts >= 1,
        "[workload.byo].min_receipts must be >= 1"
    );
    ensure!(
        byo.min_nbd_writes >= 1,
        "[workload.byo].min_nbd_writes must be >= 1"
    );
    ensure!(
        byo.min_barriers >= 1,
        "[workload.byo].min_barriers must be >= 1"
    );

    assets.validate()?;
    if cfg.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(cache_dir.map(Path::to_path_buf), None);
    let resolved_disks = resolve_and_verify_service_disks(&cfg.service, &resolver, true)?;
    let tools_sha256 = resolved_disks.tools_sha256.clone();
    let exec_target = resolve_byo_exec_target(&byo.exec_in, &cfg.service, &resolved_disks)?;
    if byo.scripts_dir.is_some()
        && matches!(exec_target, CommandExecTarget::Guest)
        && !byo
            .verify_cmd
            .first()
            .is_some_and(|p| p.starts_with("/mnt/tools/scripts/"))
    {
        bail!(
            "when [workload.byo].scripts_dir is set in guest mode, verify_cmd[0] ({:?}) must reside under /mnt/tools/scripts/ so verify-fix locks the verifier",
            byo.verify_cmd.first()
        );
    }
    let effective_fault_schedule = build_byo_fault_schedule(&cfg.faults, byo.min_receipts)?;
    let live_faults_expected = effective_fault_schedule
        .as_ref()
        .is_some_and(schedule_has_error_faults);

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-byo-gate")?;
    let work_root = tmp.path().to_path_buf();

    let srv_dir = work_root.join("boot1");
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

    let mut srv_vm = match RunningVm::boot(srv_vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = srv_nbd.shutdown().await;
            return Err(e).context("failed booting BYO Boot-1 microVM");
        }
    };

    let mount_end_op_seq = srv_nbd.with_store(|st| st.op_seq());
    let mount_end_writes = srv_nbd.writes_seen();
    let mut receipts: Vec<ByoReceipt> = Vec::new();
    let mut ambiguous: Vec<ByoReceipt> = Vec::new();
    let mut marker_order: Vec<String> = Vec::new();
    let mut effect_trace_seqs: BTreeMap<(String, u64), u64> = BTreeMap::new();
    let mut boot1_mock_records: Vec<MockEffectRecord> = Vec::new();
    let mut boot1_mock_dropped: u64 = 0;
    let mut post_setup_trace_seq = 0u64;
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut writes_before_enospc_fill: Option<u64> = None;
    let mut post_setup_snapshot: Option<DurableSnapshot> = None;
    let mut early_inconclusive: Option<String> = None;
    let mut live_canary_receipt_read = false;
    let mut live_phantom_passed = false;
    let mut live_enospc_fired = false;
    let mut live_violations: Vec<Violation> = Vec::new();
    let redactor = build_service_redactor(&cfg.service);
    let mut v05_ev = HttpV05Evidence::new(&cfg.properties);

    let phase1_res: Result<()> = async {
        let mock_endpoints = start_service_stack_with_mocks(
            &mut srv_vm,
            &cfg.service,
            &resolved_disks,
            cfg.accel,
            false,
            true,
            &[],
        )
        .await?;

        // Capture `post_setup_snapshot` (schema/migrations intact, ZERO workload writes) WITHOUT
        // flushing the live Boot-1 BlockStore so we never inject an artificial fsync!
        let _ = srv_vm.trigger_writeback().await;
        let _ = srv_vm
            .op_marker("post_setup", MarkerFence::QuiesceInflight)
            .await;
        marker_order.push("post_setup".to_string());
        post_setup_snapshot = Some(srv_nbd.with_store(|st| {
            apply_crash(
                st.durable_snapshot(),
                st.volatile_ops(),
                &CrashPolicy::KeepAllUnflushed,
                0,
            )
            .snapshot
        }));
        post_setup_trace_seq = srv_nbd.with_store(|st| st.trace_seq());
        writes_before_workload = srv_nbd.writes_seen();

        srv_nbd.set_barrier_recording(true);
        srv_nbd.set_op_marker(Some("byo_start".to_string()), None, true);
        marker_order.push("byo_start".to_string());

        // Arm any v0.5 live non-storage chaos (`clock_step_ms`, `cpu_throttle_pct`,
        // `cpu_freeze_ms` non-blocking auto-thaw, `memory_pressure_pct`, `oom_kill`) BEFORE
        // running `workload_cmd` so the live target service genuinely experiences the fault!
        if cfg.faults.has_live_non_storage_chaos() {
            inject_http_v05_live_chaos(
                &mut srv_vm,
                &cfg.faults,
                !cfg.service.oneshot,
                &mut v05_ev,
            )
            .await?;
        }

        let marker_actions = if cfg.faults.enospc {
            let ord = if byo.min_receipts <= 1 { 0 } else { 1 };
            vec![GuestMarkerAction::FillDiskAtOrdinal {
                ordinal: ord,
                leave_bytes: cfg.faults.enospc_leave_bytes,
            }]
        } else {
            Vec::new()
        };

        let workload_timeout_ms = if cfg.accel.is_tcg() {
            byo.workload_timeout_ms.saturating_mul(3).max(90_000)
        } else {
            byo.workload_timeout_ms
        };
        let wl_env = build_byo_env(
            &cfg.service,
            byo,
            &resolved_disks,
            cfg.faults.base_seed,
            &mock_endpoints,
        );

        let mut marker_ordinal: usize = 0;
        let mut current_op_trace_before = post_setup_trace_seq;
        let mut current_op_ordinal: usize = 0;
        let mut current_marker_id: Option<String> = None;

        let wl_out = srv_vm
            .run_command_streaming(
                exec_target.clone(),
                byo.workload_cmd.clone(),
                wl_env.clone(),
                None,
                None,
                false,
                false,
                true,
                false,
                marker_actions,
                workload_timeout_ms,
                |_seq, event| match event {
                    CmdStreamEventKind::MockEffect { mock, seq } => {
                        let tseq = srv_nbd.with_store(|st| st.trace_seq());
                        effect_trace_seqs.entry((mock, seq)).or_insert(tseq);
                    }
                    CmdStreamEventKind::Marker { marker_id, .. } => {
                        let ord = marker_ordinal;
                        marker_ordinal += 1;
                        current_op_ordinal = ord;
                        current_op_trace_before = srv_nbd.with_store(|st| st.trace_seq());
                        current_marker_id = Some(marker_id.clone());
                        marker_order.push(marker_id.clone());
                        srv_nbd.set_op_marker(Some(marker_id), Some(ord as u64), true);
                        srv_nbd.add_active_marker_alias(format!("byo_op:{ord}"));
                    }
                    CmdStreamEventKind::Receipt {
                        receipt_id,
                        payload,
                    } => {
                        let trace_seq = srv_nbd.with_store(|st| st.trace_seq());
                        let op_ord = current_op_ordinal;
                        let after_m = format!("after_{receipt_id}");
                        marker_order.push(after_m.clone());
                        receipts.push(ByoReceipt {
                            id: receipt_id,
                            payload,
                            trace_before: current_op_trace_before,
                            trace_seq,
                            op_ordinal: op_ord,
                        });
                        srv_nbd.set_op_marker(Some(after_m), Some(op_ord as u64), true);
                        srv_nbd.add_active_marker_alias(format!("after_byo_op:{op_ord}"));
                        if let Some(ref cur_m) = current_marker_id {
                            let after_cur = format!("after_{cur_m}");
                            marker_order.push(after_cur.clone());
                            srv_nbd.add_active_marker_alias(after_cur);
                        }
                    }
                    CmdStreamEventKind::Ambiguous {
                        receipt_id,
                        payload,
                    } => {
                        let trace_seq = srv_nbd.with_store(|st| st.trace_seq());
                        let op_ord = current_op_ordinal;
                        let after_m = format!("after_{receipt_id}");
                        marker_order.push(after_m.clone());
                        ambiguous.push(ByoReceipt {
                            id: receipt_id,
                            payload,
                            trace_before: current_op_trace_before,
                            trace_seq,
                            op_ordinal: op_ord,
                        });
                        srv_nbd.set_op_marker(Some(after_m), Some(op_ord as u64), true);
                        srv_nbd.add_active_marker_alias(format!("after_byo_op:{op_ord}"));
                        if let Some(ref cur_m) = current_marker_id {
                            let after_cur = format!("after_{cur_m}");
                            marker_order.push(after_cur.clone());
                            srv_nbd.add_active_marker_alias(after_cur);
                        }
                    }
                    CmdStreamEventKind::MarkerActionResult { ok, .. } => {
                        if ok {
                            live_enospc_fired = true;
                            if writes_before_enospc_fill.is_none() {
                                writes_before_enospc_fill = Some(srv_nbd.writes_seen());
                            }
                        }
                    }
                },
            )
            .await
            .context("BYO workload_cmd RPC failed")?;

        if wl_out.timed_out {
            bail!("BYO workload_cmd timed out after {workload_timeout_ms}ms");
        }
        if let Some(pe) = wl_out.protocol_error {
            bail!("BYO workload_cmd protocol/output error: {pe}");
        }
        let oom_restart_res = clear_http_v05_live_chaos(
            &mut srv_vm,
            &cfg.service,
            &resolved_disks,
            cfg.accel,
            false,
            &cfg.faults,
            &mock_endpoints,
            &mut v05_ev,
        )
        .await;
        drain_vm_properties(&mut srv_vm, &mut v05_ev.properties, &redactor).await;
        if let Err(e) = oom_restart_res {
            live_violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
            writes_after_workload = srv_nbd.writes_seen();
            return Ok(());
        }

        let faults_now = srv_nbd.faults_injected();
        if wl_out.exit_code != 0
            && faults_now == 0
            && !live_enospc_fired
            && v05_ev.memory_oom_kills == 0
        {
            let redactor = build_service_redactor(&cfg.service);
            let err_tail = redactor.cap_outcome_reason(wl_out.stderr.trim());
            let out_tail = redactor.cap_outcome_reason(wl_out.stdout.trim());
            bail!(
                "BYO workload_cmd exited {} on clean Boot-1 (stdout={out_tail:?}, stderr={err_tail:?})",
                wl_out.exit_code
            );
        }

        if cfg.faults.enospc && cfg.faults.enospc_release_before_crash && live_enospc_fired {
            let _ = srv_vm.release_disk().await;
        }

        // Flush dirty page cache to NBD volatile queue (NO fsync) before checking write counts.
        let _ = srv_vm.trigger_writeback().await;
        let _ = srv_vm
            .op_marker("post_workload", MarkerFence::QuiesceInflight)
            .await;
        marker_order.push("post_workload".to_string());
        writes_after_workload = srv_nbd.writes_seen();

        // Anti-Tautology Part 1 (Live Intact Check) & Part 3 (Zero-Boot Phantom-Receipt Canary).
        // Run ONLY when Boot-1 had zero injected disk/ENOSPC faults and at least 1 real receipt.
        let verify_timeout_ms = if cfg.accel.is_tcg() {
            byo.verify_timeout_ms.saturating_mul(3).max(60_000)
        } else {
            byo.verify_timeout_ms
        };
        if !receipts.is_empty() && faults_now == 0 && !live_enospc_fired {
            let real_text = format_byo_receipts(&receipts);
            let amb_text = format_byo_receipts(&ambiguous);

            if byo.pre_crash_verify || !cfg.faults.power_cut {
                let intact = srv_vm
                    .run_command_streaming(
                        exec_target.clone(),
                        byo.verify_cmd.clone(),
                        wl_env.clone(),
                        Some(real_text.clone()),
                        Some(amb_text.clone()),
                        true,
                        false,
                        false,
                        byo.scripts_dir.is_some(),
                        Vec::new(),
                        verify_timeout_ms,
                        |_, _| {},
                    )
                    .await
                    .context("BYO pre_crash_verify RPC failed")?;
                if intact.timed_out {
                    bail!("BYO pre_crash_verify timed out after {verify_timeout_ms}ms");
                }
                if let Some(pe) = intact.protocol_error {
                    bail!("BYO pre_crash_verify protocol error: {pe}");
                }
                if matches!(intact.exit_code, 126 | 127) {
                    bail!(
                        "BYO verify_cmd could not execute (exit {}): {}",
                        intact.exit_code,
                        intact.stderr.trim()
                    );
                }
                if !intact.receipt_opened {
                    early_inconclusive = Some(
                        "RECEIPT_NOT_READ: verify_cmd never opened $NEMESIS_RECEIPT during live pre_crash_verify (inotify IN_OPEN=false)"
                            .to_string(),
                    );
                } else if intact.exit_code != 0 {
                    let redactor = build_service_redactor(&cfg.service);
                    let detail = redactor.cap_outcome_reason(intact.stderr.trim());
                    if !cfg.faults.power_cut {
                        live_violations.push(Violation {
                            kind: ViolationKind::VerifyCmdFailed,
                            message: format!(
                                "live verify_cmd exited {} after live chaos ({detail})",
                                intact.exit_code
                            ),
                        });
                    } else {
                        early_inconclusive = Some(format!(
                            "PRE_CRASH_VERIFY_FAILED: verify_cmd exited {} on intact pre-crash state ({detail})",
                            intact.exit_code
                        ));
                    }
                } else {
                    live_canary_receipt_read = true;
                }
            }

            if early_inconclusive.is_none() && live_violations.is_empty() {
                // Zero-Boot CSPRNG Phantom-Receipt Canary: replace 1 real receipt at a random index
                // with a shape-matched random ID (same count, never prints ID!) -> MUST exit 1..=125.
                let phantom_text = build_phantom_receipt_content(&receipts);
                let phantom = srv_vm
                    .run_command_streaming(
                        exec_target.clone(),
                        byo.verify_cmd.clone(),
                        wl_env,
                        Some(phantom_text),
                        Some(amb_text),
                        true,
                        false,
                        false,
                        byo.scripts_dir.is_some(),
                        Vec::new(),
                        verify_timeout_ms,
                        |_, _| {},
                    )
                    .await
                    .context("BYO phantom-receipt canary RPC failed")?;
                if phantom.timed_out {
                    bail!("BYO phantom-receipt canary timed out after {verify_timeout_ms}ms");
                }
                if let Some(pe) = phantom.protocol_error {
                    bail!("BYO phantom-receipt canary protocol error: {pe}");
                }
                if matches!(phantom.exit_code, 126 | 127) {
                    bail!(
                        "BYO verify_cmd could not execute (exit {}): {}",
                        phantom.exit_code,
                        phantom.stderr.trim()
                    );
                }
                if !phantom.receipt_opened {
                    early_inconclusive = Some(
                        "RECEIPT_NOT_READ: verify_cmd never opened $NEMESIS_RECEIPT during phantom-receipt canary (inotify IN_OPEN=false)"
                            .to_string(),
                    );
                } else if phantom.exit_code == 0 {
                    early_inconclusive = Some(
                        "TAUTOLOGICAL_VERIFY_CMD: verify_cmd exited 0 when a real receipt was replaced with a random phantom receipt (verify_cmd is ignoring $NEMESIS_RECEIPT IDs)"
                            .to_string(),
                    );
                } else {
                    live_phantom_passed = true;
                    live_canary_receipt_read = true;
                }
            }
        }

        if !cfg.service.mocks.is_empty() {
            if let Ok((recs, dropped)) = srv_vm.mock_drain(false).await {
                boot1_mock_records = recs;
                boot1_mock_dropped = dropped;
            }
        }
        Ok(())
    }
    .await;

    v05_ev.nbd_delays_injected = srv_nbd.delays_injected();
    srv_nbd.freeze();
    let _ = srv_vm.kill_hard().await;
    let srv_store_res = srv_nbd.shutdown().await;
    phase1_res?;
    let srv_store = srv_store_res?;
    let live_faults_injected = srv_store.metrics().faults_injected;
    let first_fault_op_seq = srv_store.first_fault_op_seq();

    let boot1_prop_eval = v05_ev.properties.evaluate(false, false);
    v05_ev.persist_properties_if_any(cfg.out_dir.as_deref());
    live_violations.extend(boot1_prop_eval.violations);

    let nbd_writes_delta = if let Some(pre_fill) = writes_before_enospc_fill {
        pre_fill.saturating_sub(writes_before_workload)
    } else {
        writes_after_workload.saturating_sub(writes_before_workload)
    };
    let total_post_mount_writes = writes_after_workload.saturating_sub(mount_end_writes);
    let live_attempted = receipts.len() + ambiguous.len();
    let live_committed = receipts.len();
    let post_setup_barriers: Vec<_> = srv_store
        .barriers()
        .iter()
        .filter(|b| b.trace_seq_before_flush > post_setup_trace_seq)
        .collect();

    let (mock_req_total, mock_faults_fired, mut total_mock_dropped, require_mock_ex, require_mock_ff) =
        summarize_mock_coverage(&cfg.service.mocks, &boot1_mock_records, boot1_mock_dropped);
    let mock_stats = (
        mock_req_total,
        mock_faults_fired,
        total_mock_dropped,
        require_mock_ex,
        require_mock_ff,
    );

    if !live_violations.is_empty() {
        let phase_tag = if live_violations
            .iter()
            .any(|v| v.kind == ViolationKind::RecoveryHealthViolation)
        {
            "byo_oom_recovery"
        } else if live_violations
            .iter()
            .any(|v| v.kind == ViolationKind::VerifyCmdFailed)
        {
            "byo_live_verify"
        } else {
            "byo_properties"
        };
        return finalize_byo_failure(
            cfg,
            byo,
            base_disk,
            cache_dir,
            &tools_sha256,
            live_violations,
            None,
            srv_store.trace(),
            phase_tag,
            None,
            None,
            false,
            false,
            None,
            &receipts,
            &ambiguous,
            &boot1_mock_records,
            live_attempted,
            live_committed,
            nbd_writes_delta,
            0,
            0,
            1,
            post_setup_barriers.len(),
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            false,
            true,
            live_canary_receipt_read,
            mock_stats,
            None,
            &v05_ev,
            replay_target,
            start,
        );
    }

    if let Some(reason) = early_inconclusive {
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "byo_live_canary",
            live_attempted,
            live_committed,
            nbd_writes_delta,
            post_setup_barriers.len(),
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
            true,
            false,
            live_canary_receipt_read,
            mock_stats,
            Some(reason),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    if live_committed == 0 && !live_faults_expected && !cfg.faults.enospc {
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "byo_workload",
            live_attempted,
            0,
            nbd_writes_delta,
            post_setup_barriers.len(),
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
            true,
            false,
            false,
            mock_stats,
            Some(format!(
                "BYO workload_cmd emitted 0 NEMESIS_RECEIPT lines (minimum required: {})",
                byo.min_receipts
            )),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    // Short-circuit ONLY when the service never wrote a single block to `/mnt/data` since mount
    // (preserving userspace-buffered `sync-off` durability bugs for Phase 2 `post_workload_cut`!).
    if live_committed > 0 && total_post_mount_writes == 0 {
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "byo_workload",
            live_attempted,
            live_committed,
            0,
            post_setup_barriers.len(),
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
            true,
            false,
            live_canary_receipt_read,
            mock_stats,
            Some(format!(
                "MisconfiguredDataMount: BYO workload emitted {live_committed} receipts but wrote 0 sectors to the NBD data disk (ensure target data lives under /mnt/data)"
            )),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    // Anti-Tautology Part 2: Pre-Workload Blank-Disk Canary (`post_setup_snapshot` + Boot-1 real receipts).
    // Runs on EVERY BYO run (including `verify-fix`!) whenever at least 1 real receipt was emitted.
    let canary_expected = !receipts.is_empty();
    let mut canary_passed = !canary_expected;
    let mut receipt_read_verified = live_canary_receipt_read;

    if canary_expected {
        let blank_snap = post_setup_snapshot
            .take()
            .unwrap_or_else(|| DurableSnapshot::from_base(base_disk.as_ref().clone()));
        let canary_dir = work_root.join("blank_disk_canary");
        std::fs::create_dir_all(&canary_dir)?;
        let canary_res = evaluate_byo_recovery_candidate(
            assets,
            &cfg.service,
            byo,
            &resolved_disks,
            None,
            cfg.accel,
            cfg.fs_type,
            false,
            cfg.faults.base_seed,
            &canary_dir,
            blank_snap,
            &receipts,
            &[],
            &[],
            0,
            false,
            "blank_disk_canary",
            None,
        )
        .await?;

        if !canary_res.receipt_opened {
            return Ok(finalize_byo_non_failure(
                cfg,
                byo,
                "blank_disk_canary",
                live_attempted,
                live_committed,
                nbd_writes_delta,
                post_setup_barriers.len(),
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
                true,
                false,
                false,
                mock_stats,
                Some(
                    "RECEIPT_NOT_READ: verify_cmd never opened $NEMESIS_RECEIPT during blank-disk canary (inotify IN_OPEN=false)"
                        .to_string(),
                ),
                &v05_ev,
                replay_target,
                start,
            ));
        }

        if canary_res.verify_exit_code == Some(0) {
            return Ok(finalize_byo_non_failure(
                cfg,
                byo,
                "blank_disk_canary",
                live_attempted,
                live_committed,
                nbd_writes_delta,
                post_setup_barriers.len(),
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
                true,
                false,
                true,
                mock_stats,
                Some(format!(
                    "TAUTOLOGICAL_VERIFY_CMD: verify_cmd exited 0 on pre-workload blank disk (post_setup_snapshot with 0 workload writes) when given {} real receipts",
                    receipts.len()
                )),
                &v05_ev,
                replay_target,
                start,
            ));
        }

        // Blank-disk canary exited 1..=125 AND opened `$NEMESIS_RECEIPT`!
        // When Boot-1 faults skipped the live phantom canary, defer final `canary_passed = true`
        // until the recovery-side phantom canary passes on a recovery candidate!
        let live_ok = if live_faults_injected == 0 && !live_enospc_fired {
            live_phantom_passed
        } else {
            false
        };
        canary_passed = live_ok;
        receipt_read_verified = true;
    }

    // Fail closed immediately on Boot-1 mock log overflow so incomplete logs NEVER produce a false FAIL!
    if boot1_mock_dropped > 0 {
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "mock_log_overflow",
            live_attempted,
            live_committed,
            nbd_writes_delta,
            post_setup_barriers.len(),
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
            canary_expected,
            canary_passed,
            receipt_read_verified,
            mock_stats,
            Some(format!(
                "MOCK_LOG_OVERFLOW: Boot-1 mock effect log dropped {boot1_mock_dropped} record(s) (exceeded 4096-entry cap)"
            )),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    // Phase 2: Build deduplicated post-setup crash candidates from NBD barriers + `post_workload_cut`.
    struct ByoCrashCandidate {
        label: String,
        flush_num: u64,
        is_torn_4k: bool,
        is_keep_all: bool,
        snapshot: DurableSnapshot,
        pre_amnesia_durable: DurableSnapshot,
        receipts_at_cut: Vec<ByoReceipt>,
        ambiguous_at_cut: Vec<ByoReceipt>,
        effects_at_cut: Vec<MockEffectRecord>,
        barrier_anchor: Option<BarrierAnchor>,
    }

    let mut candidates: Vec<ByoCrashCandidate> = Vec::new();
    let mut seen_disks: BTreeSet<String> = BTreeSet::new();
    let mut mock_hb_unsynced = false;

    let is_verify_fix = replay_target.is_some_and(|rt| rt.verify_fix_mode);
    let mut replay_target_found = false;
    let mut window_overflowed = false;
    let mut anchored_window_captured = 0usize;

    let selected_indices = if !cfg.faults.power_cut {
        Vec::new()
    } else if let Some(rt) = replay_target.filter(|r| r.verify_fix_mode) {
        let max_win = if rt.max_window_barriers == 0 {
            MAX_VERIFY_WINDOW_BARRIERS
        } else {
            rt.max_window_barriers
        };
        let (win, over) = match_barrier_window(
            &post_setup_barriers,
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
        let mut sel = select_evenly_spaced(post_setup_barriers.len(), max_barriers);
        if let Some(target_f) = replay_target.and_then(|rt| rt.barrier_flush) {
            for (pos, b) in post_setup_barriers.iter().enumerate() {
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
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "verify_fix_window",
            live_attempted,
            live_committed,
            nbd_writes_delta,
            post_setup_barriers.len(),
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
            canary_expected,
            canary_passed,
            receipt_read_verified,
            mock_stats,
            Some(format!(
                "anchored causal barrier window ({anchored_window_captured}) exceeded --max-window-barriers cap; refusing to silently subsample"
            )),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    let mut total_volatile_ops_torn = 0usize;
    let mut window_multipage_ops = 0usize;
    let mut fua_writes_in_window = 0u64;
    let mut anchored_window_evaluated = 0usize;
    let mut marker_ordinals: BTreeMap<String, u64> = BTreeMap::new();

    if cfg.faults.power_cut {
        for &pos in &selected_indices {
            let bar = post_setup_barriers[pos];
            let bar_feat = analyze_barrier(bar);
            let bar_anchor = Some(BarrierAnchor {
                op_marker_id: bar.op_marker_id.clone(),
                barrier_class: Some(bar_feat.class.as_str().to_string()),
                extent_hash: Some(format!("{:016x}", bar_feat.extent_hash)),
            });
            let multipage_cnt = bar
                .volatile_before_flush
                .iter()
                .filter(|op| op.len > 4096)
                .count();
            window_multipage_ops = window_multipage_ops.saturating_add(multipage_cnt);
            if bar.is_fua {
                fua_writes_in_window = fua_writes_in_window.saturating_add(1);
            }
            if is_verify_fix {
                anchored_window_evaluated += 1;
            }

            // Strictly slice receipts committed BEFORE this barrier vs in-flight/ambiguous at this barrier.
            let mut receipts_at_cut = Vec::new();
            let mut ambiguous_at_cut = Vec::new();
            for r in &receipts {
                if r.trace_seq <= bar.trace_seq_before_flush {
                    receipts_at_cut.push(r.clone());
                } else if r.trace_before < bar.trace_seq_before_flush {
                    ambiguous_at_cut.push(r.clone());
                }
            }
            for a in &ambiguous {
                if a.trace_before < bar.trace_seq_before_flush {
                    ambiguous_at_cut.push(a.clone());
                }
            }

            let effects_at_cut = if boot1_mock_records.is_empty() {
                Vec::new()
            } else {
                let (sliced, unsynced) = slice_effects_at_cut(
                    &boot1_mock_records,
                    &effect_trace_seqs,
                    bar.trace_seq_before_flush,
                    bar.op_marker_id.as_deref(),
                    &marker_order,
                );
                if unsynced {
                    mock_hb_unsynced = true;
                }
                sliced
            };

            let want_torn = cfg.faults.torn_4k && !cfg.accel.is_tcg()
                || replay_target.is_some_and(|rt| rt.require_torn_4k);
            let want_keep = (cfg.faults.branches_per_barrier >= 3 && !cfg.accel.is_tcg())
                || replay_target.is_some_and(|rt| rt.require_keep_all);

            let mut policies = vec![CrashPolicy::DropAllUnflushed];
            if want_torn {
                policies.push(CrashPolicy::TornWrite4K {
                    keep_prob_pct: 100,
                    tear_prob_pct: 100,
                    pattern: Tear4kPattern::HeadOnly,
                });
                policies.push(CrashPolicy::TornWrite4K {
                    keep_prob_pct: 100,
                    tear_prob_pct: 100,
                    pattern: Tear4kPattern::TailOnly,
                });
            }
            if want_keep {
                policies.push(CrashPolicy::KeepAllUnflushed);
            }
            if is_verify_fix {
                let mut expanded = Vec::new();
                for p in policies {
                    for ep in crate::verify_fix::verify_policies(&p, bar) {
                        if !expanded.contains(&ep) {
                            expanded.push(ep);
                        }
                    }
                }
                policies = expanded;
            }

            let m_key = bar
                .op_marker_id
                .clone()
                .unwrap_or_else(|| format!("unmarked_{}", bar.flush_epoch_after));
            let local_ord = *marker_ordinals
                .entry(m_key)
                .and_modify(|c| *c += 1)
                .or_insert(0);

            for (p_idx, policy) in policies.into_iter().enumerate() {
                let is_torn = matches!(policy, CrashPolicy::TornWrite4K { .. });
                let is_keep = matches!(policy, CrashPolicy::KeepAllUnflushed);
                let seed = crate::verify_fix::shift_invariant_policy_seed(
                    cfg.faults.base_seed,
                    bar.op_marker_id.as_deref(),
                    local_ord,
                    p_idx,
                );
                let out = apply_crash(
                    &bar.durable_before_flush,
                    &bar.volatile_before_flush,
                    &policy,
                    seed,
                );
                total_volatile_ops_torn =
                    total_volatile_ops_torn.saturating_add(out.volatile_ops_torn);
                let disk_sha = out.snapshot.disk_sha256();
                let dedup_key = candidate_dedup_key(
                    &disk_sha,
                    &receipts_at_cut,
                    &ambiguous_at_cut,
                    &effects_at_cut,
                );
                if seen_disks.insert(dedup_key) {
                    let tag = if is_torn {
                        format!("torn_{p_idx}")
                    } else if is_keep {
                        "keep".to_string()
                    } else {
                        format!("drop_{p_idx}")
                    };
                    candidates.push(ByoCrashCandidate {
                        label: format!("barrier_flush_{}_{tag}", bar.flush_epoch_after),
                        flush_num: bar.flush_epoch_after,
                        is_torn_4k: is_torn,
                        is_keep_all: is_keep,
                        snapshot: out.snapshot,
                        pre_amnesia_durable: bar.durable_before_flush.clone(),
                        receipts_at_cut: receipts_at_cut.clone(),
                        ambiguous_at_cut: ambiguous_at_cut.clone(),
                        effects_at_cut: effects_at_cut.clone(),
                        barrier_anchor: bar_anchor.clone(),
                    });
                }
            }
        }

        // ALWAYS evaluate `post_workload_cut` (DropAllUnflushed after full workload) — even when
        // 0 barriers were captured — so zero-fsync apps fail cleanly with exit 2 (`VerifyCmdFailed`)!
        let final_out = apply_crash(
            srv_store.durable_snapshot(),
            srv_store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            cfg.faults.base_seed,
        );
        let final_sha = final_out.snapshot.disk_sha256();
        let final_dedup = candidate_dedup_key(
            &final_sha,
            &receipts,
            &ambiguous,
            &boot1_mock_records,
        );
        if seen_disks.insert(final_dedup) {
            candidates.push(ByoCrashCandidate {
                label: "post_workload_cut".to_string(),
                flush_num: srv_store.flush_epoch(),
                is_torn_4k: false,
                is_keep_all: false,
                snapshot: final_out.snapshot,
                pre_amnesia_durable: srv_store.durable_snapshot().clone(),
                receipts_at_cut: receipts.clone(),
                ambiguous_at_cut: ambiguous.clone(),
                effects_at_cut: boot1_mock_records.clone(),
                barrier_anchor: Some(BarrierAnchor {
                    op_marker_id: Some("post_workload".to_string()),
                    barrier_class: None,
                    extent_hash: None,
                }),
            });
        }
    }

    if let Some(rt) = replay_target {
        if rt.expect_barrier_phase && !replay_target_found && candidates.is_empty() {
            return Ok(finalize_byo_non_failure(
                cfg,
                byo,
                "replay_missing_barrier",
                live_attempted,
                live_committed,
                nbd_writes_delta,
                post_setup_barriers.len(),
                0,
                0,
                srv_store.barriers_dropped(),
                srv_store.volatile_bytes_evicted(),
                srv_store.trace_events_dropped(),
                live_faults_expected,
                live_faults_injected,
                rt.require_torn_4k,
                total_volatile_ops_torn,
                Some(window_multipage_ops),
                fua_writes_in_window,
                anchored_window_captured,
                anchored_window_evaluated,
                canary_expected,
                canary_passed,
                receipt_read_verified,
                mock_stats,
                Some(
                    "expected failing barrier anchor was not captured during replay — refusing vacuous PASS"
                        .to_string(),
                ),
                &v05_ev,
                replay_target,
                start,
            ));
        }
    }

    // Execute recovery candidates in parallel KVM pool (or sequential under TCG).
    let jobs = if cfg.accel.is_tcg() {
        1
    } else {
        cap_jobs_for_memory(cfg.jobs.max(1), cfg.service.memory_mb)
    };
    let sem = Arc::new(Semaphore::new(jobs));
    let mut join_set: JoinSet<Result<(usize, DurableSnapshot, ByoRecoveryOutcome)>> = JoinSet::new();
    let mut cand_snapshots: Vec<DurableSnapshot> =
        candidates.iter().map(|c| c.snapshot.clone()).collect();
    let cand_pre_durables: Vec<DurableSnapshot> = candidates
        .iter()
        .map(|c| c.pre_amnesia_durable.clone())
        .collect();
    struct ByoCandidateMeta {
        label: String,
        flush_num: u64,
        is_torn_4k: bool,
        is_keep_all: bool,
        receipts_at_cut: Vec<ByoReceipt>,
        ambiguous_at_cut: Vec<ByoReceipt>,
        effects_at_cut: Vec<MockEffectRecord>,
        barrier_anchor: Option<BarrierAnchor>,
    }
    let cand_meta: Vec<ByoCandidateMeta> = candidates
        .iter()
        .map(|c| ByoCandidateMeta {
            label: c.label.clone(),
            flush_num: c.flush_num,
            is_torn_4k: c.is_torn_4k,
            is_keep_all: c.is_keep_all,
            receipts_at_cut: c.receipts_at_cut.clone(),
            ambiguous_at_cut: c.ambiguous_at_cut.clone(),
            effects_at_cut: c.effects_at_cut.clone(),
            barrier_anchor: c.barrier_anchor.clone(),
        })
        .collect();

    if mock_hb_unsynced {
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "mock_hb_unsynced",
            live_attempted,
            live_committed,
            nbd_writes_delta,
            post_setup_barriers.len(),
            0,
            0,
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            false,
            total_volatile_ops_torn,
            Some(window_multipage_ops),
            fua_writes_in_window,
            anchored_window_captured,
            anchored_window_evaluated,
            canary_expected,
            canary_passed,
            receipt_read_verified,
            mock_stats,
            Some(
                "MOCK_HB_UNSYNCED: committed [[service.mocks]] side effect(s) lacked a host NBD trace_seq happens-before stamp — refusing false-positive or false-negative slice"
                    .to_string(),
            ),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    let resolved_arc = Arc::new(resolved_disks);
    let allow_eio_mount = live_faults_expected || live_faults_injected > 0 || live_enospc_fired;
    let need_recovery_phantom = canary_expected && (live_faults_injected > 0 || live_enospc_fired);
    let do_rec_crash = cfg.faults.recovery_crash;
    let do_rec_torn = cfg.faults.recovery_crash_torn;
    for (idx, cand) in candidates.into_iter().enumerate() {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let assets_c = assets.clone();
        let svc_c = cfg.service.clone();
        let byo_c = byo.clone();
        let disks_c = Arc::clone(&resolved_arc);
        let sq_c = cfg.sqlite_integrity_check.clone();
        let accel_c = cfg.accel;
        let fs_c = cfg.fs_type;
        let seed_c = cfg.faults.base_seed;
        let rec1_dir = work_root.join(format!("rec1_{idx}"));
        let cdir = work_root.join(format!("rec_{idx}"));
        let ops_att = cand.receipts_at_cut.len() + cand.ambiguous_at_cut.len();
        let run_ph = need_recovery_phantom && !cand.receipts_at_cut.is_empty();
        let cand_marker = cand
            .barrier_anchor
            .as_ref()
            .and_then(|a| a.op_marker_id.clone());
        std::fs::create_dir_all(&cdir)?;
        join_set.spawn(async move {
            let _permit = permit;
            let eval_snap = if do_rec_crash {
                apply_http_recovery_crash_stage2(
                    &assets_c,
                    &svc_c,
                    &disks_c,
                    accel_c,
                    fs_c,
                    &rec1_dir,
                    cand.snapshot,
                    seed_c ^ (idx as u64),
                    do_rec_torn,
                )
                .await?
            } else {
                cand.snapshot
            };
            let res = evaluate_byo_recovery_candidate(
                &assets_c,
                &svc_c,
                &byo_c,
                &disks_c,
                sq_c.as_deref(),
                accel_c,
                fs_c,
                allow_eio_mount,
                seed_c,
                &cdir,
                eval_snap.clone(),
                &cand.receipts_at_cut,
                &cand.ambiguous_at_cut,
                &cand.effects_at_cut,
                ops_att,
                run_ph,
                &cand.label,
                cand_marker.as_deref(),
            )
            .await?;
            Ok((idx, eval_snap, res))
        });
    }

    let mut evaluated = 0usize;
    let mut failed = 0usize;
    let mut first_fail: Option<(usize, Vec<Violation>, Option<String>)> = None;
    let mut recovery_inconclusive: Option<String> = None;
    let mut any_rec_phantom_passed = false;
    let mut any_rec_phantom_failed = false;

    while let Some(joined) = join_set.join_next().await {
        let (idx, eval_snap, outcome) = joined??;
        cand_snapshots[idx] = eval_snap;
        evaluated += 1;
        total_mock_dropped = total_mock_dropped.saturating_add(outcome.mock_dropped);
        v05_ev.properties.merge(&outcome.properties);
        if outcome.phantom_canary_passed == Some(true) {
            any_rec_phantom_passed = true;
        } else if outcome.phantom_canary_passed == Some(false) {
            any_rec_phantom_failed = true;
        }
        if let Some(inc) = outcome.inconclusive_reason {
            if recovery_inconclusive.is_none() {
                recovery_inconclusive = Some(inc);
            }
        }
        if !outcome.violations.is_empty() {
            failed += 1;
            if first_fail.is_none() || first_fail.as_ref().is_some_and(|(prev, _, _)| idx < *prev) {
                first_fail = Some((idx, outcome.violations, outcome.verify_stderr));
            }
        } else if !outcome.receipt_opened {
            receipt_read_verified = false;
        }
    }

    if need_recovery_phantom {
        canary_passed = any_rec_phantom_passed && !any_rec_phantom_failed;
    }
    v05_ev.persist_properties_if_any(cfg.out_dir.as_deref());

    let final_mock_stats = (
        mock_req_total,
        mock_faults_fired,
        total_mock_dropped,
        require_mock_ex,
        require_mock_ff,
    );

    if total_mock_dropped > 0 {
        return Ok(finalize_byo_non_failure(
            cfg,
            byo,
            "mock_log_overflow",
            live_attempted,
            live_committed,
            nbd_writes_delta,
            post_setup_barriers.len(),
            selected_indices.len(),
            evaluated,
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            false,
            total_volatile_ops_torn,
            Some(window_multipage_ops),
            fua_writes_in_window,
            anchored_window_captured,
            anchored_window_evaluated,
            canary_expected,
            canary_passed,
            receipt_read_verified,
            final_mock_stats,
            recovery_inconclusive.or_else(|| {
                Some(format!(
                    "MOCK_LOG_OVERFLOW: mock effect log dropped {total_mock_dropped} record(s)"
                ))
            }),
            &v05_ev,
            replay_target,
            start,
        ));
    }

    if let Some((idx, viols, verify_stderr)) = first_fail {
        let meta = &cand_meta[idx];
        let label = &meta.label;
        let flush_num = meta.flush_num;
        let is_torn = meta.is_torn_4k;
        let is_keep = meta.is_keep_all;
        let cut_receipts = &meta.receipts_at_cut;
        let cut_amb = &meta.ambiguous_at_cut;
        let cut_effects = &meta.effects_at_cut;
        let anchor = &meta.barrier_anchor;
        let mount_failed = viols.iter().any(|v| v.kind == ViolationKind::MountFailure);
        let fiemap_attr = if !mount_failed && cfg.fs_type == FsType::Ext4 && live_faults_injected > 0
        {
            run_forensic_fiemap_attribution(
                assets,
                cfg.accel,
                cfg.fs_type,
                &cand_snapshots[idx],
                &cand_pre_durables[idx],
                live_faults_injected,
                first_fault_op_seq,
                mount_end_op_seq,
            )
            .await
        } else {
            None
        };
        let cow_patch = if cand_snapshots[idx].dirty_sector_count() <= 150_000 {
            CowDiskPatch::from_snapshot(&cand_snapshots[idx]).ok()
        } else {
            None
        };
        return finalize_byo_failure(
            cfg,
            byo,
            base_disk,
            cache_dir,
            &tools_sha256,
            viols,
            verify_stderr,
            srv_store.trace(),
            label,
            Some(flush_num),
            anchor.clone(),
            is_torn,
            is_keep,
            cow_patch,
            cut_receipts,
            cut_amb,
            cut_effects,
            live_attempted,
            live_committed,
            nbd_writes_delta,
            selected_indices.len(),
            evaluated,
            failed,
            post_setup_barriers.len(),
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            canary_expected,
            canary_passed,
            receipt_read_verified,
            final_mock_stats,
            fiemap_attr,
            &v05_ev,
            replay_target,
            start,
        );
    }

    let agg_prop_eval = v05_ev.properties.evaluate(true, cfg.strict_properties);
    if !agg_prop_eval.violations.is_empty() {
        return finalize_byo_failure(
            cfg,
            byo,
            base_disk,
            cache_dir,
            &tools_sha256,
            agg_prop_eval.violations,
            None,
            srv_store.trace(),
            "byo_aggregate_properties",
            None,
            None,
            false,
            false,
            None,
            &receipts,
            &ambiguous,
            &boot1_mock_records,
            live_attempted,
            live_committed,
            nbd_writes_delta,
            selected_indices.len(),
            evaluated,
            failed,
            post_setup_barriers.len(),
            srv_store.barriers_dropped(),
            srv_store.volatile_bytes_evicted(),
            srv_store.trace_events_dropped(),
            live_faults_expected,
            live_faults_injected,
            canary_expected,
            canary_passed,
            receipt_read_verified,
            final_mock_stats,
            None,
            &v05_ev,
            replay_target,
            start,
        );
    }

    let per_mock_gap =
        find_mock_anti_vacuity_gap(&cfg.service.mocks, &boot1_mock_records, total_mock_dropped);
    let non_fail_inc = recovery_inconclusive.or(per_mock_gap);
    let require_torn = replay_target.is_some_and(|rt| rt.require_torn_4k);
    Ok(finalize_byo_non_failure(
        cfg,
        byo,
        "byo_sweep",
        live_attempted,
        live_committed,
        nbd_writes_delta,
        post_setup_barriers.len(),
        selected_indices.len(),
        evaluated,
        srv_store.barriers_dropped(),
        srv_store.volatile_bytes_evicted(),
        srv_store.trace_events_dropped(),
        live_faults_expected,
        live_faults_injected,
        require_torn,
        total_volatile_ops_torn,
        Some(window_multipage_ops),
        fua_writes_in_window,
        anchored_window_captured,
        anchored_window_evaluated,
        canary_expected,
        canary_passed,
        receipt_read_verified,
        final_mock_stats,
        non_fail_inc,
        &v05_ev,
        replay_target,
        start,
    ))
}

#[allow(clippy::too_many_arguments)]
fn finalize_byo_non_failure(
    cfg: &HttpGateConfig,
    byo: &ByoWorkloadSpec,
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
    canary_expected: bool,
    canary_passed: bool,
    receipt_read_verified: bool,
    mock_stats: (u64, u64, u64, bool, bool),
    explicit_inconclusive: Option<String>,
    v05_ev: &HttpV05Evidence,
    replay_target: Option<&HttpReplayTarget>,
    start: Instant,
) -> HttpGateReport {
    let (mock_requests_total, mock_faults_fired, mock_log_dropped, require_mock_exercised, require_mock_faults_fired) = mock_stats;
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
        oracle_budget_exceeded: false,
        fiemap_quirk: false,
        partial_coverage_note: partial_note,
        anchored_window_captured,
        anchored_window_evaluated,
        window_multipage_ops,
        fua_writes_in_window,
        artifact_changed: replay_target.and_then(|rt| rt.artifact_changed),
        canary_expected,
        canary_passed,
        receipt_read_verified,
        mock_requests_total,
        mock_faults_fired,
        mock_log_dropped,
        ..Default::default()
    };
    let min_committed = (byo.min_receipts as u64)
        .max(replay_target.and_then(|rt| rt.min_committed_ops).unwrap_or(1));
    let mut reqs = CoverageRequirements {
        min_committed_ops: min_committed,
        require_nbd_writes: true,
        min_nbd_writes: byo.min_nbd_writes,
        min_barriers: byo.min_barriers,
        require_crash_states_evaluated: cfg.faults.power_cut,
        require_faults_fired: faults_expected,
        require_freeze_hit: false,
        require_torn_ops,
        require_exhaustive_window: is_verify_fix,
        require_artifact_changed: is_verify_fix
            && replay_target.is_some_and(|rt| rt.artifact_changed.is_some()),
        require_canary_passed: canary_expected,
        require_receipt_read: canary_expected,
        require_mock_exercised,
        require_mock_faults_fired,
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
        let redactor = build_service_redactor(&cfg.service);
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
fn finalize_byo_failure(
    cfg: &HttpGateConfig,
    byo: &ByoWorkloadSpec,
    base_disk: &Arc<BaseDisk>,
    cache_dir: Option<&Path>,
    tools_sha256: &str,
    violations: Vec<Violation>,
    verify_stderr: Option<String>,
    nbd_trace: &[nemesis_nbd::NbdTraceEvent],
    phase: &str,
    failing_barrier_flush: Option<u64>,
    barrier_anchor: Option<BarrierAnchor>,
    failing_policy_torn_4k: bool,
    failing_policy_keep_all: bool,
    cow_patch: Option<CowDiskPatch>,
    cut_receipts: &[ByoReceipt],
    cut_ambiguous: &[ByoReceipt],
    cut_effects: &[MockEffectRecord],
    live_attempted: usize,
    live_committed: usize,
    nbd_writes_delta: u64,
    barriers_evaluated: usize,
    evaluated: usize,
    failed: usize,
    barriers_captured: usize,
    barriers_dropped: u64,
    volatile_bytes_evicted: u64,
    trace_events_dropped: u64,
    faults_expected: bool,
    faults_injected: u64,
    canary_expected: bool,
    canary_passed: bool,
    receipt_read_verified: bool,
    mock_stats: (u64, u64, u64, bool, bool),
    fiemap_attr: Option<FiemapAttribution>,
    v05_ev: &HttpV05Evidence,
    replay_target: Option<&HttpReplayTarget>,
    start: Instant,
) -> Result<HttpGateReport> {
    let (mock_requests_total, mock_faults_fired, mock_log_dropped, _, _) = mock_stats;
    let redactor = build_service_redactor(&cfg.service);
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
            let redacted_byo = redact_byo_for_seed(byo, &redactor);
            let sanitize_rcpt = |r: &ByoReceipt| ByoReceipt {
                id: redactor.scrub_text(&r.id),
                payload: redactor.scrub_text(&r.payload),
                trace_before: r.trace_before,
                trace_seq: r.trace_seq,
                op_ordinal: r.op_ordinal,
            };
            let exact_disk_byo_receipts: Vec<ByoReceipt> = if patch_name.is_some() {
                cut_receipts.iter().map(sanitize_rcpt).collect()
            } else {
                Vec::new()
            };
            let exact_disk_byo_ambiguous: Vec<ByoReceipt> = if patch_name.is_some() {
                cut_ambiguous.iter().map(sanitize_rcpt).collect()
            } else {
                Vec::new()
            };
            let mut seed = HttpServiceSeed {
                schema_version: SCHEMA_VERSION,
                kind: "http_service_seed".to_string(),
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                service: svc_spec,
                workload: redact_ledger_workload_for_seed(&cfg.workload, &redactor),
                webhook: None,
                byo: Some(redacted_byo),
                fuzz: None,
                byo_scripts_sha256: cfg.byo_scripts_sha256.clone(),
                faults: cfg.faults.clone(),
                properties: (!cfg.properties.is_default()).then(|| cfg.properties.clone()),
                sqlite_integrity_check: cfg.sqlite_integrity_check.clone(),
                accel: cfg.accel,
                base_disk_sha256: base_disk.sha256().to_string(),
                expected_failure: sig.clone(),
                post_crash_replay_key: None,
                exact_disk_patch_file: patch_name.clone(),
                exact_disk_attempts: Vec::new(),
                exact_disk_webhook_attempts: Vec::new(),
                exact_disk_fuzz_history: Vec::new(),
                exact_disk_byo_receipts,
                exact_disk_byo_ambiguous,
                exact_disk_mock_effects: if patch_name.is_some() {
                    cut_effects
                        .iter()
                        .map(|m| MockEffectRecord {
                            mock: m.mock.clone(),
                            effect_id: m
                                .effect_id
                                .as_deref()
                                .map(|id| redactor.scrub_untrusted_output(id)),
                            method: m.method.clone(),
                            path: redactor.scrub_untrusted_output(&m.path),
                            ..m.clone()
                        })
                        .collect()
                } else {
                    Vec::new()
                },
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
            if encoded.len() > 5120 {
                seed.exact_disk_byo_receipts.clear();
                seed.exact_disk_byo_ambiguous.clear();
                seed.exact_disk_mock_effects.clear();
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

        let trace_path = out_dir.join(if is_verify_fix {
            "verify-fix.trace.jsonl"
        } else {
            "trace.jsonl"
        });
        let mut trace_lines = String::new();
        // Emit chronological NBD write/flush/FUA/marker timeline (matching `nemesis inspect --trace`).
        let mut emitted_nbd = 0usize;
        for ev in nbd_trace {
            let is_key = matches!(
                ev.kind,
                nemesis_nbd::NbdEventKind::Flush { .. }
                    | nemesis_nbd::NbdEventKind::Write { fua: true, .. }
                    | nemesis_nbd::NbdEventKind::OpMarker { .. }
                    | nemesis_nbd::NbdEventKind::FaultInjected { .. }
            );
            if emitted_nbd < 2000 || is_key {
                if let Ok(raw_ev) = serde_json::to_string(&crate::TraceRecord::NbdEvent {
                    event: ev.clone(),
                }) {
                    trace_lines.push_str(&raw_ev);
                    trace_lines.push('\n');
                    emitted_nbd += 1;
                }
            }
        }
        for r in cut_receipts {
            let line = serde_json::json!({
                "kind": "byo_receipt",
                "id": redactor.scrub_text(&r.id),
                "op_ordinal": r.op_ordinal,
                "trace_seq": r.trace_seq,
            });
            trace_lines.push_str(&line.to_string());
            trace_lines.push('\n');
        }
        for a in cut_ambiguous {
            let line = serde_json::json!({
                "kind": "byo_ambiguous",
                "id": redactor.scrub_text(&a.id),
                "op_ordinal": a.op_ordinal,
                "trace_seq": a.trace_seq,
            });
            trace_lines.push_str(&line.to_string());
            trace_lines.push('\n');
        }
        for v in &scrubbed_violations {
            let line = serde_json::json!({
                "kind": "violation",
                "violation_kind": v.kind,
                "phase": phase,
                "message": &v.message,
                "stderr": &verify_stderr,
            });
            trace_lines.push_str(&line.to_string());
            trace_lines.push('\n');
        }
        let _ = std::fs::write(&trace_path, trace_lines);
        trace_jsonl_path_str = Some(trace_path.display().to_string());
    }

    let saved_seed_sha = saved_seed
        .as_deref()
        .and_then(|p| compute_file_sha256(Path::new(p)).ok())
        .or_else(|| replay_target.and_then(|rt| rt.seed_sha256.clone()));
    let wall_ms = start.elapsed().as_millis() as u64;
    let repro_cmd = saved_seed.as_ref().map(|p| {
        if has_exact_disk_patch {
            format!("nemesis replay {p} --exact-disk")
        } else {
            format!("nemesis replay {p}")
        }
    });
    let verify_fix_cmd = saved_seed.as_ref().map(|p| {
        let sha_flag = saved_seed_sha
            .as_deref()
            .map(|s| format!(" --expect-seed-sha256 {s}"))
            .unwrap_or_default();
        if cfg.service.erofs_img.is_some() {
            format!("nemesis verify-fix {p} --config nemesis.toml{sha_flag} --image <PATCHED_TAR>")
        } else if cfg.service.program == "bin/app" {
            format!("nemesis verify-fix {p} --config nemesis.toml{sha_flag} --binary <FIXED_BIN>")
        } else {
            format!(
                "nemesis verify-fix {p} --config nemesis.toml{sha_flag} --pack-dir <PATCHED_PACK_DIR>"
            )
        }
    });
    let mut cov_fail = CoverageProof {
        ops_attempted: live_attempted as u64,
        ops_committed: live_committed as u64,
        nbd_writes_workload: nbd_writes_delta,
        barriers_captured,
        barriers_evaluated,
        barriers_dropped,
        volatile_bytes_evicted,
        trace_events_dropped,
        crash_states_evaluated: evaluated,
        crash_states_failed: failed,
        faults_expected,
        faults_injected,
        freeze_expected: false,
        frozen_by_barrier: false,
        torn_required: failing_policy_torn_4k,
        volatile_ops_torn: 0,
        oracle_budget_exceeded: false,
        fiemap_quirk,
        partial_coverage_note: partial_note,
        anchored_window_captured: 0,
        anchored_window_evaluated: 0,
        window_multipage_ops: None,
        fua_writes_in_window: 0,
        artifact_changed: replay_target.and_then(|rt| rt.artifact_changed),
        canary_expected,
        canary_passed,
        receipt_read_verified,
        mock_requests_total,
        mock_faults_fired,
        mock_log_dropped,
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
        ArtifactPaths {
            bug_seed: saved_seed.clone(),
            exact_disk_patch: exact_patch_path_str,
            trace_jsonl: trace_jsonl_path_str,
            repro_cmd,
            verify_fix_cmd,
            seed_sha256: saved_seed_sha,
            config_sha256: cfg.config_sha256.clone(),
        },
        verify_stderr,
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
