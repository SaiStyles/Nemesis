use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMode {
    /// Re-run full workload -> SIGKILL -> crash-amnesia -> recovery -> verify.
    FullEndToEnd,
    /// Boot fresh microVM directly on base_disk + exact CowDiskPatch sidecar (<1s, 100% bit-exact).
    ExactDisk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayResult {
    pub mode: String,
    pub reproduced_failure: bool,
    pub exact_violation_kinds_match: bool,
    pub exact_digest_match: bool,
    #[serde(default)]
    pub inconclusive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inconclusive_reason: Option<String>,
    pub wall_ms: u64,
    pub expected_kinds: Vec<crate::oracle::ViolationKind>,
    pub observed_kinds: Vec<crate::oracle::ViolationKind>,
    pub verdict: OracleVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

pub async fn replay_seed(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed_path: &Path,
    mode: ReplayMode,
    accel_override: Option<VmAccel>,
) -> Result<ReplayResult> {
    replay_seed_with_overrides(assets, base_disk, seed_path, mode, accel_override, None).await
}

/// Replay a `bug.seed` with optional accelerator override (enabling KVM->TCG replay on free CI runners)
/// and optional target override (enabling `nemesis gate` to rebind regression seeds to a PR's newly packed `tools.img`).
pub async fn replay_seed_with_overrides(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed_path: &Path,
    mode: ReplayMode,
    accel_override: Option<VmAccel>,
    target_override: Option<TargetSpec>,
) -> Result<ReplayResult> {
    let raw = fs::read_to_string(seed_path)
        .with_context(|| format!("failed reading bug seed {}", seed_path.display()))?;
    let seed: BugSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid bug seed JSON in {}", seed_path.display()))?;

    seed.validate()?;
    validate_workload_spec(&seed.workload)?;

    let effective_base_disk = select_base_disk_for_fs(
        assets,
        base_disk,
        seed.crash.fs_type,
        Some(&seed.nbd_summary.base_disk_sha256),
    )?;
    let base_disk = &effective_base_disk;

    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let mut effective_target = target_override.unwrap_or_else(|| seed.target.clone());
    if let TargetSpec::GenericPack {
        tools_img,
        tools_sha256,
        ..
    } = &mut effective_target
    {
        let seed_dir = seed_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let resolved = resolve_tools_img_path(
            tools_img,
            tools_sha256.as_deref(),
            Some(seed_dir),
            cache_dir,
        );
        *tools_img = resolved.display().to_string();
    }
    validate_target_assets(assets, &effective_target)?;

    let mut effective_crash = seed.crash.clone();
    if let Some(accel) = accel_override {
        effective_crash.accel = accel;
    }

    let start = Instant::now();
    match mode {
        ReplayMode::FullEndToEnd => {
            let trial = run_trial(
                assets,
                base_disk,
                effective_target,
                seed.workload.clone(),
                effective_crash,
            )
            .await?;
            if matches!(seed.crash.policy, CrashPolicy::ExplicitMask { .. })
                && trial.crash_outcome.unmatched_explicit_ops > 0
            {
                bail!(
                    "ExplicitMask replay had {} unmatched explicit op(s) (live op_seq/offset shifted; re-run with --exact-disk or refresh bug.seed)",
                    trial.crash_outcome.unmatched_explicit_ops
                );
            }
            let wall_ms = start.elapsed().as_millis() as u64;
            let obs_sig = trial.report.verdict.failure_signature.as_ref();
            let reproduced_failure = !trial.report.verdict.passed;
            let exact_violation_kinds_match = obs_sig
                .map(|s| s.violation_kinds == seed.expected_failure.violation_kinds)
                .unwrap_or(false);
            let exact_digest_match = obs_sig
                .map(|s| s.digest_sha256 == seed.expected_failure.digest_sha256)
                .unwrap_or(false);
            let inconclusive = trial
                .report
                .trial_verdict
                .as_ref()
                .is_some_and(|tv| tv.is_inconclusive());
            let inconclusive_reason = trial
                .report
                .trial_verdict
                .as_ref()
                .and_then(|tv| tv.inconclusive_reason.clone());
            Ok(ReplayResult {
                mode: "full_end_to_end".to_string(),
                reproduced_failure,
                exact_violation_kinds_match,
                exact_digest_match,
                inconclusive,
                inconclusive_reason,
                wall_ms,
                expected_kinds: seed.expected_failure.violation_kinds,
                observed_kinds: obs_sig.map(|s| s.violation_kinds.clone()).unwrap_or_default(),
                verdict: trial.report.verdict,
                trial_verdict: trial.report.trial_verdict,
            })
        }
        ReplayMode::ExactDisk => {
            let Some(patch_rel) = &seed.exact_disk_patch_file else {
                bail!("bug.seed has no `exact_disk_patch_file` sidecar — re-run without --exact-disk");
            };
            let seed_dir = seed_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let patch_path = resolve_confined_rel_path(seed_dir, patch_rel)?;
            let patch_raw = fs::read_to_string(&patch_path).with_context(|| {
                format!("failed reading exact-disk patch {}", patch_path.display())
            })?;
            let patch: CowDiskPatch = serde_json::from_str(&patch_raw)?;
            if patch.post_crash_sha256 != seed.nbd_summary.post_crash_disk_sha256 {
                bail!(
                    "stale or mismatched CowDiskPatch sidecar: patch post_crash_sha256={} != bug.seed post_crash_disk_sha256={}",
                    patch.post_crash_sha256,
                    seed.nbd_summary.post_crash_disk_sha256
                );
            }
            let crashed_snap = patch.apply_to_base(base_disk.clone())?;

            let acked_ops = if seed.acked_op_count > 0 || seed.bootstrap_completed {
                seed.acked_op_count
            } else {
                seed.acknowledged_count as u64
            };
            let (acknowledged, deleted, ambiguous_txs) = reconstruct_expected_state_with_ambiguous(
                &effective_target,
                &seed.workload,
                acked_ops,
                seed.bootstrap_completed,
                &seed.ambiguous_op_indices,
            );
            let in_flight =
                reconstruct_in_flight(&effective_target, &seed.workload, seed.in_flight_op);
            let expected_db_exists = seed.bootstrap_completed || acked_ops > 0;
            let allow_preexisting_ext4_errors = seed.nbd_summary.faults_injected > 0;

            let (verdict, _rec, _boot_ms) = verify_snapshot_recovery_with_ambiguous(
                assets,
                &effective_target,
                effective_crash.accel,
                effective_crash.fs_type,
                crashed_snap,
                &acknowledged,
                &deleted,
                in_flight.as_ref(),
                &ambiguous_txs,
                expected_db_exists,
                allow_preexisting_ext4_errors,
            )
            .await?;

            let wall_ms = start.elapsed().as_millis() as u64;
            let obs_sig = verdict.failure_signature.as_ref();
            let reproduced_failure = !verdict.passed;
            let exact_violation_kinds_match = obs_sig
                .map(|s| s.violation_kinds == seed.expected_failure.violation_kinds)
                .unwrap_or(false);
            let exact_digest_match = obs_sig
                .map(|s| s.digest_sha256 == seed.expected_failure.digest_sha256)
                .unwrap_or(false);

            let (tv, _) = TrialVerdict::finalize(
                effective_target.short_name(),
                effective_crash.accel,
                effective_crash.fs_type,
                wall_ms,
                Some("exact_disk".to_string()),
                verdict.violations.clone(),
                None,
                CoverageProof {
                    ops_attempted: seed.workload.crash_after_op,
                    ops_committed: acked_ops + u64::from(seed.bootstrap_completed),
                    crash_states_evaluated: 1,
                    crash_states_failed: usize::from(reproduced_failure),
                    ..Default::default()
                },
                &CoverageRequirements::default(),
                ArtifactPaths::default(),
                None,
            );
            Ok(ReplayResult {
                mode: "exact_disk".to_string(),
                reproduced_failure,
                exact_violation_kinds_match,
                exact_digest_match,
                inconclusive: false,
                inconclusive_reason: None,
                wall_ms,
                expected_kinds: seed.expected_failure.violation_kinds,
                observed_kinds: obs_sig.map(|s| s.violation_kinds.clone()).unwrap_or_default(),
                verdict,
                trial_verdict: Some(tv),
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct CampaignConfig {
    pub target: TargetSpec,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub num_seeds: usize,
    pub base_seed: u64,
    pub ops_per_trial: u64,
    pub value_bytes: usize,
    pub trigger_writeback: bool,
    /// Number of crash-amnesia CoW branches per live workload execution when volatile_ops is non-empty.
    pub cow_branches_per_run: usize,
    pub stop_on_first_failure: bool,
    pub output_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignSummary {
    pub schema_version: u32,
    pub target: TargetSpec,
    pub total_seeds_tested: usize,
    pub live_power_cuts: usize,
    pub pre_flush_barrier_cuts: usize,
    pub zero_ack_trials: usize,
    pub total_acknowledged_ops: u64,
    pub passed_seeds: usize,
    pub failed_seeds: usize,
    pub policy_counts: BTreeMap<String, usize>,
    pub total_flushes_observed: u64,
    pub total_volatile_ops_tortured: usize,
    pub total_volatile_ops_dropped: usize,
    pub total_volatile_ops_torn: usize,
    pub total_wall_ms: u64,
    pub first_bug_seed_path: Option<String>,
}

pub(super) fn pick_randomized_policy(rng: &mut ChaCha8Rng, idx: usize) -> (String, CrashPolicy) {
    match idx % 4 {
        0 => ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed),
        1 => {
            let p = rng.gen_range(15..=85);
            (
                "reorder_subset".to_string(),
                CrashPolicy::ReorderSubset { keep_prob_pct: p },
            )
        }
        2 => {
            let kp = rng.gen_range(30..=90);
            let tp = rng.gen_range(25..=85);
            (
                "torn_write".to_string(),
                CrashPolicy::TornWrite {
                    keep_prob_pct: kp,
                    tear_prob_pct: tp,
                },
            )
        }
        _ => {
            let frac = rng.gen_range(10..=90);
            (
                "prefix_cut".to_string(),
                CrashPolicy::PrefixCut {
                    keep_fraction_pct: frac,
                },
            )
        }
    }
}

/// Extract the flush epoch right after target init/bootstrap (so barrier cuts primarily target real workload ops).
pub(super) fn infer_init_flushes(trace: &[TraceRecord]) -> u64 {
    for rec in trace {
        if let TraceRecord::TargetReady {
            nbd_flush_epoch, ..
        } = rec
        {
            return *nbd_flush_epoch;
        }
    }
    1
}

/// Run a flush-calibrated multi-seed randomized crash campaign across all 4 crash-amnesia policies.
pub async fn run_campaign(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    cfg: CampaignConfig,
) -> Result<(CampaignSummary, Option<TrialArtifacts>)> {
    let start = Instant::now();
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.base_seed);

    let mut total_tested = 0usize;
    let mut live_power_cuts = 0usize;
    let mut pre_flush_barrier_cuts = 0usize;
    let mut zero_ack_trials = 0usize;
    let mut total_acknowledged_ops = 0u64;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut policy_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_flushes_observed = 0u64;
    let mut total_volatile_ops_tortured = 0usize;
    let mut total_volatile_ops_dropped = 0usize;
    let mut total_volatile_ops_torn = 0usize;
    let mut init_flushes = 1u64;
    let mut full_workload_flushes = 0u64;
    let mut first_failure: Option<TrialArtifacts> = None;
    let mut first_bug_seed_path: Option<String> = None;

    let branches = cfg.cow_branches_per_run.max(1);

    while total_tested < cfg.num_seeds {
        let workload_seed = cfg.base_seed.wrapping_add((live_power_cuts as u64) * 7919 + 1);
        let use_barrier_cut =
            full_workload_flushes > init_flushes + 1 && !live_power_cuts.is_multiple_of(4);

        // On calibration run #0 and barrier-cut runs, use full ops_per_trial so target_flush is always reachable.
        let crash_after_op = if live_power_cuts == 0 || use_barrier_cut || cfg.ops_per_trial <= 2 {
            cfg.ops_per_trial.max(1)
        } else {
            rng.gen_range(2..=cfg.ops_per_trial)
        };

        let freeze_before_flush = if use_barrier_cut {
            // 90% target active workload flushes (after init/bootstrap), 10% target early init flushes
            let low = if rng.gen_range(0..10) == 0 {
                2
            } else {
                (init_flushes + 1).min(full_workload_flushes)
            };
            Some(rng.gen_range(low..=full_workload_flushes))
        } else {
            None
        };

        let workload = WorkloadSpec {
            workload_seed,
            total_ops: cfg.ops_per_trial,
            crash_after_op,
            value_bytes: cfg.value_bytes,
            trigger_writeback: cfg.trigger_writeback,
        };

        let (pname, policy) = pick_randomized_policy(&mut rng, total_tested);
        let crash_seed = cfg.base_seed.wrapping_add((total_tested as u64) * 104729 + 17);
        let crash = CrashSpec {
            seed: crash_seed,
            policy,
            accel: cfg.accel,
            freeze_before_flush,
            fault_schedule: None,
            nested_crash: None,
            fill_disk_after_op: None,
            fill_disk_leave_bytes: None,
            release_disk_before_crash: false,
            fs_type: cfg.fs_type,
            continue_after_fault: false,
            clock_step_ms: None,
            vm_pause_ms: None,
        };

        let trial = run_trial(assets, base_disk, cfg.target.clone(), workload.clone(), crash).await?;
        live_power_cuts += 1;
        total_tested += 1;
        if trial.frozen_by_barrier {
            pre_flush_barrier_cuts += 1;
        }
        if trial.acknowledged.is_empty() {
            zero_ack_trials += 1;
        }
        total_acknowledged_ops += trial.acked_op_count;
        *policy_counts.entry(pname).or_default() += 1;

        if freeze_before_flush.is_none() && crash_after_op == cfg.ops_per_trial.max(1) {
            init_flushes = infer_init_flushes(&trial.trace_records).max(1);
            if trial.report.nbd_metrics.flushes > full_workload_flushes {
                full_workload_flushes = trial.report.nbd_metrics.flushes;
            }
        }
        total_flushes_observed += trial.report.nbd_metrics.flushes;
        total_volatile_ops_tortured += trial.volatile_ops.len();
        total_volatile_ops_dropped += trial.crash_outcome.volatile_ops_dropped;
        total_volatile_ops_torn += trial.crash_outcome.volatile_ops_torn;

        // Snapshot shared read-only state before potentially moving `trial` into `first_failure`
        let pre_dur = trial.pre_crash_durable.clone();
        let vol = trial.volatile_ops.clone();
        let ack = trial.acknowledged.clone();
        let del = trial.deleted.clone();
        let inflight = trial.in_flight.clone();
        let inflight_op = trial.in_flight_op;
        let acked_ops = trial.acked_op_count;
        let boot_done = trial.bootstrap_completed;
        let frozen_barrier = trial.frozen_by_barrier;
        let boot1_ms = trial.report.boot1_ms;
        let guest_wc = trial.report.guest_write_cache.clone();
        let guest_sv = trial.report.guest_sqlite_version.clone();
        let guest_dv = trial.report.guest_duckdb_version.clone();
        let nbd_metrics = trial.report.nbd_metrics.clone();
        let base_trace = trial.trace_records.clone();
        let mut seen_post_shas = BTreeSet::new();
        seen_post_shas.insert(trial.crash_outcome.post_crash_disk_sha256.clone());

        if trial.report.passed {
            passed += 1;
        } else {
            failed += 1;
            if first_failure.is_none() {
                if let Some(out_dir) = &cfg.output_dir {
                    fs::create_dir_all(out_dir)?;
                    let sp = out_dir.join("bug.seed");
                    trial.write_bug_seed(&sp, true)?;
                    trial.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                    first_bug_seed_path = Some(sp.display().to_string());
                }
                first_failure = Some(trial);
                if cfg.stop_on_first_failure {
                    break;
                }
            }
        }

        // Honest CoW crash branching: ONLY branch when volatile_ops is non-empty (no fake coverage on empty buffers!)
        // and deduplicate identical post-crash disk SHA-256s.
        if branches > 1 && !vol.is_empty() && total_tested < cfg.num_seeds {
            let expected_db_exists = boot_done || acked_ops > 0;
            for _ in 1..branches {
                if total_tested >= cfg.num_seeds {
                    break;
                }
                let (b_pname, b_policy) = pick_randomized_policy(&mut rng, total_tested);
                let b_seed = cfg.base_seed.wrapping_add((total_tested as u64) * 104729 + 17);
                let b_outcome = apply_crash(&pre_dur, &vol, &b_policy, b_seed);
                if !seen_post_shas.insert(b_outcome.post_crash_disk_sha256.clone()) {
                    continue;
                }

                let b_start = Instant::now();
                let (verdict, recovered, boot2_ms) = verify_snapshot_recovery(
                    assets,
                    &cfg.target,
                    cfg.accel,
                    cfg.fs_type,
                    b_outcome.snapshot.clone(),
                    &ack,
                    &del,
                    inflight.as_ref(),
                    expected_db_exists,
                )
                .await?;

                total_tested += 1;
                *policy_counts.entry(b_pname).or_default() += 1;
                total_volatile_ops_tortured += vol.len();
                total_volatile_ops_dropped += b_outcome.volatile_ops_dropped;
                total_volatile_ops_torn += b_outcome.volatile_ops_torn;

                if verdict.passed {
                    passed += 1;
                } else {
                    failed += 1;
                    if first_failure.is_none() {
                        // Assemble exact failing branch artifact directly — never re-run live trial and risk KVM divergence!
                        let b_crash = CrashSpec {
                            seed: b_seed,
                            policy: b_policy,
                            accel: cfg.accel,
                            freeze_before_flush,
                            fault_schedule: None,
                            nested_crash: None,
                            fill_disk_after_op: None,
                            fill_disk_leave_bytes: None,
                            release_disk_before_crash: false,
                            fs_type: cfg.fs_type,
                            continue_after_fault: false,
                            clock_step_ms: None,
                            vm_pause_ms: None,
                        };
                        let branch_art = TrialArtifacts::assemble_from_outcome(
                            cfg.target.clone(),
                            workload.clone(),
                            b_crash,
                            boot1_ms,
                            boot2_ms,
                            b_start.elapsed().as_millis() as u64,
                            guest_wc.clone(),
                            guest_sv.clone(),
                            guest_dv.clone(),
                            nbd_metrics.clone(),
                            pre_dur.clone(),
                            vol.clone(),
                            b_outcome,
                            None,
                            ack.clone(),
                            del.clone(),
                            inflight.clone(),
                            inflight_op,
                            acked_ops,
                            boot_done,
                            frozen_barrier,
                            verdict,
                            recovered,
                            base_trace.clone(),
                            None,
                            None,
                            None,
                        )?;
                        if let Some(out_dir) = &cfg.output_dir {
                            fs::create_dir_all(out_dir)?;
                            let sp = out_dir.join("bug.seed");
                            branch_art.write_bug_seed(&sp, true)?;
                            branch_art.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                            first_bug_seed_path = Some(sp.display().to_string());
                        }
                        first_failure = Some(branch_art);
                        if cfg.stop_on_first_failure {
                            break;
                        }
                    }
                }
            }
            if cfg.stop_on_first_failure && first_failure.is_some() {
                break;
            }
        }
    }

    let summary = CampaignSummary {
        schema_version: SCHEMA_VERSION,
        target: cfg.target,
        total_seeds_tested: total_tested,
        live_power_cuts,
        pre_flush_barrier_cuts,
        zero_ack_trials,
        total_acknowledged_ops,
        passed_seeds: passed,
        failed_seeds: failed,
        policy_counts,
        total_flushes_observed,
        total_volatile_ops_tortured,
        total_volatile_ops_dropped,
        total_volatile_ops_torn,
        total_wall_ms: start.elapsed().as_millis() as u64,
        first_bug_seed_path,
    };

    Ok((summary, first_failure))
}

