use super::*;

/// Replay a saved `http_service_seed` (`nemesis replay bug.seed [--exact-disk]`).
pub async fn replay_http_service_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    exact_disk: bool,
    accel_override: Option<VmAccel>,
    service_override: Option<HttpServiceSpec>,
) -> Result<HttpReplayResult> {
    replay_http_service_seed_with_sidecars(
        assets,
        base_disk,
        seed_path,
        exact_disk,
        accel_override,
        service_override,
        BTreeMap::new(),
    )
    .await
}

/// Replay a saved `http_service_seed` with optional `--sidecar name=path` overrides (`RC-A`).
pub async fn replay_http_service_seed_with_sidecars(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    exact_disk: bool,
    accel_override: Option<VmAccel>,
    service_override: Option<HttpServiceSpec>,
    sidecar_overrides: BTreeMap<String, PathBuf>,
) -> Result<HttpReplayResult> {
    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed to read HTTP service seed {}", seed_path.display()))?;
    let seed: HttpServiceSeed = serde_json::from_str(&raw)?;
    anyhow::ensure!(
        seed.kind == "http_service_seed",
        "expected http_service_seed, got {:?}",
        seed.kind
    );
    anyhow::ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported http_service_seed schema_version {} (supported {}..={})",
        seed.schema_version,
        MIN_SUPPORTED_SCHEMA_VERSION,
        SCHEMA_VERSION
    );

    // Auto-select matching base disk (checks caller disk, 32m base_ext4, 256m base_ext4_256m, and 320m base_xfs).
    let effective_base_disk = if !seed.base_disk_sha256.is_empty() {
        Arc::new(select_base_disk_for_fs(
            assets,
            base_disk.as_ref(),
            seed.fs_type,
            Some(&seed.base_disk_sha256),
        )?)
    } else {
        Arc::clone(base_disk)
    };

    let accel = accel_override.unwrap_or(seed.accel);
    let mut service = service_override.unwrap_or_else(|| seed.service.clone());
    let seed_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        Some(seed_dir.to_path_buf()),
    )
    .with_sidecar_overrides(sidecar_overrides.clone());
    // When a sidecar is explicitly overridden via `--sidecar`, clear its recorded SHA so the override works cleanly.
    for sc in &mut service.sidecars {
        if sidecar_overrides.contains_key(&sc.name) {
            sc.erofs_sha256 = None;
        }
    }
    // Always verify SHA-256 on ALL non-overridden disks!
    let resolved_disks = resolve_and_verify_service_disks(&service, &resolver, true)?;
    if let Some(tp) = &resolved_disks.tools_disk {
        service.tools_img = tp.display().to_string();
    }
    for (idx, slot_opt) in resolved_disks.sidecar_slots.iter().enumerate() {
        if let Some(slot) = slot_opt {
            if let Some(cidx) = slot.strip_prefix('c').and_then(|s| s.parse::<usize>().ok()) {
                if let Some(ep) = resolved_disks.container_disks.get(cidx) {
                    service.sidecars[idx].erofs_img = Some(ep.display().to_string());
                }
            }
        }
    }
    if let Some(slot) = &resolved_disks.app_slot {
        if let Some(cidx) = slot.strip_prefix('c').and_then(|s| s.parse::<usize>().ok()) {
            if let Some(ep) = resolved_disks.container_disks.get(cidx) {
                service.erofs_img = Some(ep.display().to_string());
            }
        }
    }

    let start = Instant::now();
    if exact_disk {
        let patch_rel = seed.exact_disk_patch_file.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "HTTP seed {} has no exact_disk_patch_file (live-only or oversized DB disk); replay without --exact-disk",
                seed_path.display()
            )
        })?;
        let patch_path = resolve_confined_rel_path(seed_dir, patch_rel)?;
        let patch: CowDiskPatch = serde_json::from_str(&std::fs::read_to_string(&patch_path)?)?;
        let snap = patch.apply_to_base(effective_base_disk.as_ref().clone())?;
        let tmp = TempDirGuard::new("nemesis-http-exact")?;
        let (viols, inconclusive) = if let Some(byo) = &seed.byo {
            let ops_att =
                seed.exact_disk_byo_receipts.len() + seed.exact_disk_byo_ambiguous.len();
            let outcome = evaluate_byo_recovery_candidate(
                assets,
                &service,
                byo,
                &resolved_disks,
                seed.sqlite_integrity_check.as_deref(),
                accel,
                seed.fs_type,
                seed.faults.disk_eio || seed.faults.enospc || seed.faults.nbd_fault_schedule.is_some(),
                seed.faults.base_seed,
                tmp.path(),
                snap,
                &seed.exact_disk_byo_receipts,
                &seed.exact_disk_byo_ambiguous,
                &seed.exact_disk_mock_effects,
                ops_att,
                false,
                &seed.expected_failure.phase,
                seed.expected_failure
                    .barrier_anchor
                    .as_ref()
                    .and_then(|a| a.op_marker_id.as_deref()),
            )
            .await?;
            let inc = outcome.inconclusive_reason.is_some()
                || (outcome.violations.is_empty() && !outcome.receipt_opened);
            (outcome.violations, inc)
        } else if let Some(fuzz) = &seed.fuzz {
            let (v, b, _) = evaluate_fuzz_recovery_candidate(
                assets,
                &service,
                fuzz,
                &resolved_disks,
                seed.sqlite_integrity_check.as_deref(),
                accel,
                seed.fs_type,
                seed.faults.disk_eio || seed.faults.enospc || seed.faults.nbd_fault_schedule.is_some(),
                tmp.path(),
                snap,
                seed.exact_disk_fuzz_history.clone(),
                &seed.expected_failure.phase,
            )
            .await?;
            (v, b)
        } else if let Some(wh) = &seed.webhook {
            let retry_evt = seed.post_crash_replay_key.as_deref().and_then(|rk| {
                plan_webhook_events(seed.workload.ops, wh)
                    .into_iter()
                    .find(|e| e.event_id == rk)
            });
            let (v, inc, _) = evaluate_webhook_recovery_candidate(
                assets,
                &service,
                wh,
                &resolved_disks,
                seed.sqlite_integrity_check.as_deref(),
                accel,
                seed.fs_type,
                seed.faults.disk_eio || seed.faults.enospc || seed.faults.nbd_fault_schedule.is_some(),
                tmp.path(),
                snap,
                seed.exact_disk_webhook_attempts.clone(),
                retry_evt.as_ref(),
                &seed.expected_failure.phase,
            )
            .await?;
            (v, inc)
        } else {
            let ledger_spec = LedgerSpec {
                initial_balances: seed
                    .workload
                    .accounts
                    .iter()
                    .map(|a| (a.clone(), seed.workload.initial_balance))
                    .collect(),
                min_balance: seed.workload.min_balance,
            };
            let retry_tx = seed.post_crash_replay_key.as_deref().and_then(|rk| {
                plan_transfers(&seed.workload)
                    .ok()?
                    .into_iter()
                    .find(|t| t.key == rk)
            });
            let (v, b, _) = evaluate_http_recovery_candidate(
                assets,
                &service,
                &seed.workload,
                &ledger_spec,
                &resolved_disks,
                seed.sqlite_integrity_check.as_deref(),
                accel,
                seed.fs_type,
                seed.faults.disk_eio || seed.faults.enospc || seed.faults.nbd_fault_schedule.is_some(),
                tmp.path(),
                snap,
                seed.exact_disk_attempts.clone(),
                retry_tx.as_ref(),
                &seed.expected_failure.phase,
            )
            .await?;
            (v, b)
        };
        let wall_ms = start.elapsed().as_millis() as u64;
        let reproduced = !viols.is_empty();
        let mut kinds: Vec<ViolationKind> = viols.iter().map(|v| v.kind).collect();
        kinds.sort();
        kinds.dedup();
        let kinds_match = reproduced && kinds == seed.expected_failure.violation_kinds;
        let inconclusive_reason = if inconclusive {
            Some("oracle budget or pagination truncation exceeded during exact-disk replay".to_string())
        } else {
            None
        };
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            viols.clone(),
            inconclusive_reason.clone(),
            CoverageProof {
                crash_states_evaluated: 1,
                crash_states_failed: usize::from(reproduced),
                oracle_budget_exceeded: inconclusive,
                ..Default::default()
            },
            &CoverageRequirements::default(),
            ArtifactPaths::default(),
            None,
        );
        return Ok(HttpReplayResult {
            reproduced_failure: reproduced,
            kinds_match,
            inconclusive,
            inconclusive_reason,
            wall_ms,
            violations: viols,
            trial_verdict: Some(tv),
        });
    }

    // Refuse live replay if executable request payloads/URLs/headers still contain `<REDACTED>` placeholders (`RC-1 / O-3`).
    if has_redacted_request_fields(
        &service,
        &seed.workload,
        seed.webhook.as_ref(),
        seed.byo.as_ref(),
        seed.fuzz.as_ref(),
    ) {
        let reason =
            "seed contains <REDACTED> in executable HTTP request path/body/headers; cannot verify live replay cleanly"
                .to_string();
        let wall_ms = start.elapsed().as_millis() as u64;
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            Vec::new(),
            Some(reason.clone()),
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths::default(),
            None,
        );
        return Ok(HttpReplayResult {
            reproduced_failure: false,
            kinds_match: false,
            inconclusive: true,
            inconclusive_reason: Some(reason),
            wall_ms,
            violations: Vec::new(),
            trial_verdict: Some(tv),
        });
    }

    let safe_jobs = cap_jobs_for_memory(2, service.memory_mb);
    let expect_barrier_phase = seed.expected_failure.phase.starts_with("barrier_flush_");
    let expect_hunt_phase = seed.expected_failure.phase.starts_with("hunt_");
    let expect_live_net_chaos =
        seed.expected_failure.phase == "live_network" && seed.faults.network_chaos;
    let require_accel_parity = expect_barrier_phase
        || expect_hunt_phase
        || expect_live_net_chaos
        || (seed.faults.network_chaos && seed.accel == VmAccel::Kvm)
        || seed.faults.has_live_non_storage_chaos()
        || seed.fuzz.is_some()
        || seed.service.vcpus > 1;
    // Refuse silent SMP-to-1-vCPU downgrade under TcgIcount (which forces `-smp 1`).
    if service.vcpus > 1 && accel == VmAccel::TcgIcount {
        let reason = format!(
            "seed requires {} vCPU(s) but TcgIcount forces 1 vCPU; re-run on KVM or TcgFast (or use --exact-disk)",
            service.vcpus
        );
        let wall_ms = start.elapsed().as_millis() as u64;
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            Vec::new(),
            Some(reason.clone()),
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths::default(),
            None,
        );
        return Ok(HttpReplayResult {
            reproduced_failure: false,
            kinds_match: false,
            inconclusive: true,
            inconclusive_reason: Some(reason),
            wall_ms,
            violations: Vec::new(),
            trial_verdict: Some(tv),
        });
    }
    // Refuse cross-accelerator replay when KVM vs TCG changes topology, barrier sampling,
    // concurrent multi-client fuzzing, multi-vCPU scheduling, or live chaos timing!
    if require_accel_parity && seed.accel.is_tcg() != accel.is_tcg() {
        let reason = format!(
            "seed failed at {} under {:?} but replay is running under {:?} (KVM vs TCG topology/sampling mismatch); re-run on matching accelerator or use --exact-disk",
            seed.expected_failure.phase, seed.accel, accel
        );
        let wall_ms = start.elapsed().as_millis() as u64;
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            Vec::new(),
            Some(reason.clone()),
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths::default(),
            None,
        );
        return Ok(HttpReplayResult {
            reproduced_failure: false,
            kinds_match: false,
            inconclusive: true,
            inconclusive_reason: Some(reason),
            wall_ms,
            violations: Vec::new(),
            trial_verdict: Some(tv),
        });
    }
    let replay_target = HttpReplayTarget {
        barrier_flush: if expect_barrier_phase {
            seed.expected_failure.failing_barrier_flush
        } else {
            None
        },
        barrier_anchor: seed.expected_failure.barrier_anchor.clone(),
        expect_barrier_phase,
        require_torn_4k: seed.expected_failure.failing_policy_torn_4k
            || seed.expected_failure.phase.contains("torn"),
        require_keep_all: seed.expected_failure.failing_policy_keep_all,
        verify_fix_mode: false,
        max_window_barriers: MAX_VERIFY_WINDOW_BARRIERS,
        min_committed_ops: None,
        artifact_changed: None,
        seed_sha256: None,
        config_sha256: seed.config_sha256.clone(),
        partial_coverage_note_extra: None,
        live_verify_attempts: 0,
        min_live_verify_attempts: 0,
    };
    let cfg = HttpGateConfig {
        service,
        workload: seed.workload,
        webhook: seed.webhook,
        byo: seed.byo,
        fuzz: seed.fuzz,
        byo_scripts_sha256: seed.byo_scripts_sha256,
        faults: seed.faults,
        properties: seed.properties.unwrap_or_default(),
        strict_properties: false,
        sqlite_integrity_check: seed.sqlite_integrity_check,
        accel,
        fs_type: seed.fs_type,
        jobs: safe_jobs,
        config_sha256: seed.config_sha256,
        out_dir: None,
    };
    let report = run_http_service_gate_inner(
        assets,
        &effective_base_disk,
        &cfg,
        Some(&replay_target),
    )
    .await?;
    let actual_kinds = report
        .failure_signature
        .as_ref()
        .map(|s| s.violation_kinds.clone())
        .unwrap_or_default();
    let reproduced = !report.violations.is_empty();
    let kinds_match = reproduced && actual_kinds == seed.expected_failure.violation_kinds;
    let mut inconclusive = report.budget_exceeded;
    let mut inconclusive_reason = report.inconclusive_reason;
    if !reproduced && !inconclusive && report.live_transfers_committed == 0 {
        inconclusive = true;
        inconclusive_reason = Some(format!(
            "0 live operations committed during replay (needs_env={:?}) — refusing vacuous FIX VERIFIED",
            seed.needs_env
        ));
    }
    Ok(HttpReplayResult {
        reproduced_failure: reproduced,
        kinds_match,
        inconclusive,
        inconclusive_reason,
        wall_ms: start.elapsed().as_millis() as u64,
        violations: report.violations,
        trial_verdict: report.trial_verdict,
    })
}

/// First-class `nemesis verify-fix` for `HttpServiceSeed` (ledger + webhook, binary + OCI container pods).
/// Enforces workload hash integrity, optional canonical `nemesis.toml` config hash lock,
/// identical-artifact flaky-PASS refusal, zero subsampling over the `±1` op causal window,
/// accelerator parity, and sealed `TrialVerdict`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_fix_http_service_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    cfg: &VerifyFixConfig,
    service_override: Option<HttpServiceSpec>,
    sidecar_overrides: BTreeMap<String, PathBuf>,
) -> Result<VerifyFixReport> {
    let start = Instant::now();
    let seed_sha256 = compute_file_sha256(seed_path)?;
    if let Some(exp) = &cfg.expect_seed_sha256 {
        ensure!(
            seed_sha256.eq_ignore_ascii_case(exp.trim()),
            "SEED_SHA_MISMATCH: http_service_seed SHA-256 ({seed_sha256}) does not match --expect-seed-sha256 ({exp})"
        );
    }
    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed to read HTTP service seed {}", seed_path.display()))?;
    let seed: HttpServiceSeed = serde_json::from_str(&raw)?;
    ensure!(
        seed.kind == "http_service_seed",
        "expected http_service_seed, got {:?}",
        seed.kind
    );
    ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported http_service_seed schema_version {} (supported {}..={})",
        seed.schema_version,
        MIN_SUPPORTED_SCHEMA_VERSION,
        SCHEMA_VERSION
    );
    seed.validate_workload_hash()?;

    // Fail closed if seed pins `config_sha256` OR if `--config` expects a hash that was stripped from the seed!
    match (&seed.config_sha256, cfg.expected_config_sha256.as_deref()) {
        (Some(seed_cfg_sha), Some(actual_cfg_sha)) => {
            ensure!(
                seed_cfg_sha == actual_cfg_sha,
                "CONFIG_HASH_MISMATCH: nemesis.toml invariant fields changed since failing http_service_seed was captured (seed={seed_cfg_sha}, current={actual_cfg_sha})"
            );
        }
        (Some(seed_cfg_sha), None) => {
            bail!(
                "CONFIG_HASH_MISSING: http_service_seed pins config_sha256={seed_cfg_sha} — pass --config <nemesis.toml> to verify-fix"
            );
        }
        (None, Some(actual_cfg_sha)) => {
            bail!(
                "CONFIG_HASH_MISSING: --config pins config_sha256={actual_cfg_sha}, but seed lacks config_sha256 (refusing stripped or unpinned seed)"
            );
        }
        (None, None) => {}
    }

    // Fail closed if BYO seed pins `byo_scripts_sha256` OR `--config` expects scripts lock stripped from seed!
    match (
        &seed.byo_scripts_sha256,
        cfg.expected_byo_scripts_sha256.as_deref(),
    ) {
        (Some(seed_scripts_sha), Some(actual_scripts_sha)) => {
            ensure!(
                seed_scripts_sha == actual_scripts_sha,
                "BYO_SCRIPTS_HASH_MISMATCH: [workload.byo].scripts_dir changed since failing seed was captured (seed={seed_scripts_sha}, current={actual_scripts_sha})"
            );
        }
        (Some(seed_scripts_sha), None) => {
            if service_override
                .as_ref()
                .is_some_and(|s| s.tools_sha256 != seed.service.tools_sha256)
            {
                bail!(
                    "BYO_SCRIPTS_HASH_MISSING: seed pins byo_scripts_sha256={seed_scripts_sha} — pass --config <nemesis.toml> when overriding a BYO binary/pack"
                );
            }
        }
        (None, Some(actual_scripts_sha)) => {
            bail!(
                "BYO_SCRIPTS_HASH_MISSING: --config pins [workload.byo].scripts_dir ({actual_scripts_sha}), but seed lacks byo_scripts_sha256 (refusing stripped seed)"
            );
        }
        (None, None) => {}
    }

    // Reject unknown `--sidecar NAME=...` overrides so bogus sidecar flags cannot fake `artifact_changed`!
    for name in sidecar_overrides.keys() {
        ensure!(
            seed.service.sidecars.iter().any(|sc| sc.name == *name),
            "unknown --sidecar {name:?}: seed defines sidecars {:?}",
            seed.service
                .sidecars
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
        );
    }

    let effective_base_disk = if !seed.base_disk_sha256.is_empty() {
        Arc::new(select_base_disk_for_fs(
            assets,
            base_disk.as_ref(),
            seed.fs_type,
            Some(&seed.base_disk_sha256),
        )?)
    } else {
        Arc::clone(base_disk)
    };

    let accel = cfg.accel_override.unwrap_or(seed.accel);
    let mut service = service_override.unwrap_or_else(|| seed.service.clone());
    let seed_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        Some(seed_dir.to_path_buf()),
    )
    .with_sidecar_overrides(sidecar_overrides.clone());
    for sc in &mut service.sidecars {
        if sidecar_overrides.contains_key(&sc.name) {
            sc.erofs_sha256 = None;
        }
    }
    let resolved_disks = resolve_and_verify_service_disks(&service, &resolver, true)?;
    if let Some(tp) = &resolved_disks.tools_disk {
        service.tools_img = tp.display().to_string();
    }
    for (idx, slot_opt) in resolved_disks.sidecar_slots.iter().enumerate() {
        if let Some(slot) = slot_opt {
            if let Some(cidx) = slot.strip_prefix('c').and_then(|s| s.parse::<usize>().ok()) {
                if let Some(ep) = resolved_disks.container_disks.get(cidx) {
                    service.sidecars[idx].erofs_img = Some(ep.display().to_string());
                }
            }
        }
    }
    if let Some(slot) = &resolved_disks.app_slot {
        if let Some(cidx) = slot.strip_prefix('c').and_then(|s| s.parse::<usize>().ok()) {
            if let Some(ep) = resolved_disks.container_disks.get(cidx) {
                service.erofs_img = Some(ep.display().to_string());
            }
        }
    }

    // Detect real candidate artifact/sidecar/env change vs failing seed (anti-flake & anti-cheat guard).
    let mut sidecar_actually_changed = false;
    for (idx, sc) in service.sidecars.iter().enumerate() {
        if sidecar_overrides.contains_key(&sc.name) {
            if let Some(ep) = sc.erofs_img.as_deref() {
                if let Ok(cand_sc_sha) = compute_file_sha256(Path::new(ep)) {
                    let orig_sc_sha = seed
                        .service
                        .sidecars
                        .get(idx)
                        .and_then(|s| s.erofs_sha256.as_deref());
                    if orig_sc_sha.is_none_or(|o| o != cand_sc_sha) {
                        sidecar_actually_changed = true;
                    }
                }
            }
        }
    }
    let env_actually_changed = cfg.allow_env_fix && service.env != seed.service.env;
    let (candidate_artifact_sha256, primary_changed) = if let Some(slot) = &resolved_disks.app_slot
    {
        let cand_sha = slot
            .strip_prefix('c')
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|cidx| resolved_disks.container_disks.get(cidx))
            .and_then(|p| compute_file_sha256(p).ok());
        let changed = match (&cand_sha, &seed.service.erofs_sha256) {
            (Some(c), Some(orig)) => Some(c != orig),
            _ => None,
        };
        (cand_sha, changed)
    } else if !resolved_disks.tools_sha256.is_empty() {
        let cand_sha = Some(resolved_disks.tools_sha256.clone());
        let changed = match (&cand_sha, &seed.service.tools_sha256) {
            (Some(c), Some(orig)) => Some(c != orig),
            _ => None,
        };
        (cand_sha, changed)
    } else {
        (None, None)
    };
    let artifact_changed = match primary_changed {
        Some(p) => Some(p || sidecar_actually_changed || env_actually_changed),
        None if sidecar_actually_changed || env_actually_changed => Some(true),
        None => None,
    };
    if artifact_changed.is_none() {
        anyhow::bail!(
            "verify-fix requires a verifiable candidate artifact (--binary, --image, --pack-dir, --sidecar, or --allow-env-fix with changed --env)"
        );
    }

    let effective_cfg_sha = cfg
        .expected_config_sha256
        .clone()
        .or_else(|| seed.config_sha256.clone());

    // Refuse verify-fix if executable HTTP request fields still contain `<REDACTED>`.
    if has_redacted_request_fields(
        &service,
        &seed.workload,
        seed.webhook.as_ref(),
        seed.byo.as_ref(),
        seed.fuzz.as_ref(),
    ) {
        let reason =
            "seed contains <REDACTED> in executable HTTP request path/body/headers; cannot verify fix cleanly"
                .to_string();
        let wall_ms = start.elapsed().as_millis() as u64;
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            Vec::new(),
            Some(reason),
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths {
                bug_seed: Some(seed_path.display().to_string()),
                seed_sha256: Some(seed_sha256.clone()),
                config_sha256: effective_cfg_sha.clone(),
                ..Default::default()
            },
            None,
        );
        return Ok(VerifyFixReport {
            schema_version: SCHEMA_VERSION,
            seed_kind: "http_service_seed".to_string(),
            seed_sha256,
            config_sha256: effective_cfg_sha,
            candidate_artifact_sha256,
            artifact_changed,
            fix_verified: false,
            original_kinds_match: false,
            anchored_window_captured: 0,
            anchored_window_evaluated: 0,
            wall_ms,
            expected_kinds: seed.expected_failure.violation_kinds,
            observed_kinds: Vec::new(),
            violations: Vec::new(),
            trial_verdict: tv,
        });
    }

    let expect_barrier_phase = seed.expected_failure.phase.starts_with("barrier_flush_");
    let expect_hunt_phase = seed.expected_failure.phase.starts_with("hunt_");
    let expect_live_net_chaos =
        seed.expected_failure.phase == "live_network" && seed.faults.network_chaos;
    let require_accel_parity = expect_barrier_phase
        || expect_hunt_phase
        || expect_live_net_chaos
        || (seed.faults.network_chaos && seed.accel == VmAccel::Kvm)
        || seed.faults.has_live_non_storage_chaos()
        || seed.fuzz.is_some()
        || seed.service.vcpus > 1;
    if service.vcpus > 1 && accel == VmAccel::TcgIcount {
        let reason = format!(
            "seed requires {} vCPU(s) but TcgIcount forces 1 vCPU; re-run verify-fix on KVM or TcgFast",
            service.vcpus
        );
        let wall_ms = start.elapsed().as_millis() as u64;
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            Vec::new(),
            Some(reason),
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths {
                bug_seed: Some(seed_path.display().to_string()),
                seed_sha256: Some(seed_sha256.clone()),
                config_sha256: effective_cfg_sha.clone(),
                ..Default::default()
            },
            None,
        );
        return Ok(VerifyFixReport {
            schema_version: SCHEMA_VERSION,
            seed_kind: "http_service_seed".to_string(),
            seed_sha256,
            config_sha256: effective_cfg_sha,
            candidate_artifact_sha256,
            artifact_changed,
            fix_verified: false,
            original_kinds_match: false,
            anchored_window_captured: 0,
            anchored_window_evaluated: 0,
            wall_ms,
            expected_kinds: seed.expected_failure.violation_kinds,
            observed_kinds: Vec::new(),
            violations: Vec::new(),
            trial_verdict: tv,
        });
    }
    if require_accel_parity && seed.accel.is_tcg() != accel.is_tcg() {
        let reason = format!(
            "seed failed at {} under {:?} but verify-fix is running under {:?} (KVM vs TCG topology/sampling mismatch); re-run on matching accelerator",
            seed.expected_failure.phase, seed.accel, accel
        );
        let wall_ms = start.elapsed().as_millis() as u64;
        let (tv, _) = TrialVerdict::finalize(
            service.name.clone(),
            accel,
            seed.fs_type,
            wall_ms,
            Some(seed.expected_failure.phase.clone()),
            Vec::new(),
            Some(reason),
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths {
                bug_seed: Some(seed_path.display().to_string()),
                seed_sha256: Some(seed_sha256.clone()),
                config_sha256: effective_cfg_sha.clone(),
                ..Default::default()
            },
            None,
        );
        return Ok(VerifyFixReport {
            schema_version: SCHEMA_VERSION,
            seed_kind: "http_service_seed".to_string(),
            seed_sha256,
            config_sha256: effective_cfg_sha,
            candidate_artifact_sha256,
            artifact_changed,
            fix_verified: false,
            original_kinds_match: false,
            anchored_window_captured: 0,
            anchored_window_evaluated: 0,
            wall_ms,
            expected_kinds: seed.expected_failure.violation_kinds,
            observed_kinds: Vec::new(),
            violations: Vec::new(),
            trial_verdict: tv,
        });
    }

    let safe_jobs = cap_jobs_for_memory(cfg.jobs.max(1), service.memory_mb);
    let is_ledger_seed =
        seed.webhook.is_none() && seed.byo.is_none() && seed.fuzz.is_none();
    let raw_min_committed = seed.live_committed_count.unwrap_or(1).max(1);
    let min_committed_ops = if is_ledger_seed && seed.workload.ops > 0 {
        raw_min_committed.min(seed.workload.ops as u64).max(1)
    } else {
        raw_min_committed
    };
    let replay_target = HttpReplayTarget {
        barrier_flush: if expect_barrier_phase {
            seed.expected_failure.failing_barrier_flush
        } else {
            None
        },
        barrier_anchor: seed.expected_failure.barrier_anchor.clone(),
        expect_barrier_phase,
        require_torn_4k: seed.expected_failure.failing_policy_torn_4k
            || seed.expected_failure.phase.contains("torn"),
        require_keep_all: seed.expected_failure.failing_policy_keep_all,
        verify_fix_mode: true,
        max_window_barriers: cfg.max_window_barriers.max(1),
        min_committed_ops: Some(min_committed_ops),
        artifact_changed,
        seed_sha256: Some(seed_sha256.clone()),
        config_sha256: effective_cfg_sha.clone(),
        partial_coverage_note_extra: if cfg.allow_env_fix {
            Some("env_override_fix_enabled".to_string())
        } else {
            None
        },
        live_verify_attempts: 0,
        min_live_verify_attempts: 0,
    };
    let min_live_verify_attempts =
        if seed.faults.has_live_non_storage_chaos() || expect_live_net_chaos {
            3usize
        } else {
            0usize
        };
    let total_attempts = min_live_verify_attempts.max(1);
    let gate_cfg = HttpGateConfig {
        service,
        workload: seed.workload,
        webhook: seed.webhook,
        byo: seed.byo,
        fuzz: seed.fuzz,
        byo_scripts_sha256: seed.byo_scripts_sha256,
        faults: seed.faults,
        properties: seed.properties.unwrap_or_default(),
        strict_properties: false,
        sqlite_integrity_check: seed.sqlite_integrity_check,
        accel,
        fs_type: seed.fs_type,
        jobs: safe_jobs,
        config_sha256: effective_cfg_sha.clone(),
        out_dir: cfg.out_dir.clone(),
    };

    let mut last_report: Option<HttpGateReport> = None;
    for attempt in 1..=total_attempts {
        let mut rt = replay_target.clone();
        rt.live_verify_attempts = attempt;
        // Enforce `min_live_verify_attempts` on the final attempt so real intermediate
        // inconclusive causes (e.g. MisconfiguredDataMount, 0 ops, unfired chaos) still short-circuit immediately.
        rt.min_live_verify_attempts = if attempt == total_attempts {
            min_live_verify_attempts
        } else {
            0
        };
        let rep = run_http_service_gate_inner(
            assets,
            &effective_base_disk,
            &gate_cfg,
            Some(&rt),
        )
        .await?;
        let should_stop = !rep.violations.is_empty()
            || attempt == total_attempts
            || rep.trial_verdict.as_ref().is_some_and(|tv| tv.is_inconclusive());
        last_report = Some(rep);
        if should_stop {
            break;
        }
    }
    let report = last_report.expect("total_attempts >= 1");

    let wall_ms = start.elapsed().as_millis() as u64;
    let observed_kinds = report
        .failure_signature
        .as_ref()
        .map(|s| s.violation_kinds.clone())
        .unwrap_or_default();
    let original_kinds_match =
        !report.violations.is_empty() && observed_kinds == seed.expected_failure.violation_kinds;
    let mut tv = report.trial_verdict.unwrap_or_else(|| {
        TrialVerdict::harness_error(
            report.service_name.clone(),
            accel,
            wall_ms,
            "missing TrialVerdict from HTTP gate",
        )
    });
    tv.artifacts.bug_seed = Some(seed_path.display().to_string());
    tv.artifacts.seed_sha256 = Some(seed_sha256.clone());
    tv.artifacts.config_sha256 = effective_cfg_sha.clone();
    let anchored_captured = tv.coverage.anchored_window_captured;
    let anchored_evaluated = tv.coverage.anchored_window_evaluated;

    Ok(VerifyFixReport {
        schema_version: SCHEMA_VERSION,
        seed_kind: "http_service_seed".to_string(),
        seed_sha256,
        config_sha256: effective_cfg_sha,
        candidate_artifact_sha256,
        artifact_changed,
        fix_verified: tv.is_pass(),
        original_kinds_match,
        anchored_window_captured: anchored_captured,
        anchored_window_evaluated: anchored_evaluated,
        wall_ms,
        expected_kinds: seed.expected_failure.violation_kinds,
        observed_kinds,
        violations: report.violations,
        trial_verdict: tv,
    })
}

