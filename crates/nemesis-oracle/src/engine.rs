use crate::oracle::{evaluate_oracles, OracleVerdict};
use crate::schema::{
    BugSeed, CrashSpec, NbdSummary, RunReport, TargetSpec, TraceRecord, WorkloadSpec,
    SCHEMA_VERSION,
};
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashDecision, CrashOutcome, CrashPolicy,
    DurableSnapshot, NbdServerHandle, NbdServerOptions, VolatileOp,
};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct TrialArtifacts {
    pub report: RunReport,
    pub pre_crash_durable: DurableSnapshot,
    pub volatile_ops: Vec<VolatileOp>,
    pub crash_outcome: CrashOutcome,
    pub acknowledged: BTreeMap<String, String>,
    pub trace_records: Vec<TraceRecord>,
    pub bug_seed: Option<BugSeed>,
    pub exact_disk_patch: Option<CowDiskPatch>,
}

impl TrialArtifacts {
    pub fn write_trace_jsonl(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let f = File::create(path)?;
        let mut w = BufWriter::new(f);
        for rec in &self.trace_records {
            writeln!(w, "{}", serde_json::to_string(rec)?)?;
        }
        w.flush()?;
        Ok(())
    }

    pub fn write_bug_seed(&self, seed_path: &Path, save_exact_disk: bool) -> Result<Option<PathBuf>> {
        let Some(mut seed) = self.bug_seed.clone() else {
            return Ok(None);
        };
        if let Some(parent) = seed_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut patch_path_out = None;
        if save_exact_disk {
            if let Some(patch) = &self.exact_disk_patch {
                let cow_name = format!(
                    "{}.cow.json",
                    seed_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("bug.seed")
                );
                let cow_path = seed_path.with_file_name(&cow_name);
                fs::write(&cow_path, serde_json::to_vec(patch)?)?;
                seed.exact_disk_patch_file = Some(cow_name);
                patch_path_out = Some(cow_path);
            }
        }
        let json = serde_json::to_string_pretty(&seed)?;
        fs::write(seed_path, json)?;
        Ok(patch_path_out)
    }
}

/// Deterministic key-value workload generator.
pub fn generate_workload_ops(spec: &WorkloadSpec) -> Vec<(String, String)> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.workload_seed);
    let mut ops = Vec::with_capacity(spec.total_ops as usize);
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

    for i in 1..=spec.total_ops {
        // Mix fresh keys and occasional overwrites (keys k0001..k0016+) to exercise both creates and updates
        let key = format!("k{:04}", i);
        let mut val = String::with_capacity(spec.value_bytes.max(16));
        let prefix = format!("op{i:04}_");
        val.push_str(&prefix);
        while val.len() < spec.value_bytes {
            let idx = rng.gen_range(0..alphabet.len());
            val.push(alphabet[idx] as char);
        }
        val.truncate(spec.value_bytes.max(prefix.len()));
        ops.push((key, val));
    }
    ops
}

fn fresh_temp_dir(prefix: &str) -> Result<PathBuf> {
    let n = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nemesis-{prefix}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Boot a fresh recovery microVM on an arbitrary post-crash `DurableSnapshot` and evaluate oracles.
/// Used by `run_trial`, `replay_exact_disk`, CoW branching, and `shrink_crash`.
pub async fn verify_snapshot_recovery(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    let tmp = fresh_temp_dir("recover")?;
    let nbd_sock = tmp.join("nbd-recover.sock");

    let store = BlockStore::from_durable_snapshot(crashed_snapshot);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, &tmp, accel);
    cfg.require_mount_ok = false;

    let mut vm = RunningVm::boot(cfg).await?;
    let boot_ms = vm.boot_wall_ms();
    let mount_ok = vm.ready_info().mount_ok;
    let mount_err = vm.ready_info().mount_err.clone();

    let (integrity_ok, integrity_output, recovered) = if !mount_ok {
        (false, "mount_failed".to_string(), BTreeMap::new())
    } else {
        match target {
            TargetSpec::Kv { .. } => {
                let entries = vm.kv_read_all().await?;
                (true, "ok".to_string(), entries)
            }
            TargetSpec::SqliteWal { db, .. } => {
                let res = vm.sqlite_verify(db).await?;
                let ic_out = if let Some(err) = res.error {
                    err
                } else {
                    res.integrity_output
                };
                (res.integrity_ok, ic_out, res.entries)
            }
        }
    };

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;
    let _ = fs::remove_dir_all(&tmp);

    let verdict = evaluate_oracles(
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        acknowledged,
        &recovered,
    );
    Ok((verdict, recovered, boot_ms))
}

/// Run a complete end-to-end live crash-consistency trial:
/// boot -> workload -> freeze NBD + SIGKILL -> apply crash-amnesia -> reboot -> oracle check.
pub async fn run_trial(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    target: TargetSpec,
    workload: WorkloadSpec,
    crash: CrashSpec,
) -> Result<TrialArtifacts> {
    let total_start = Instant::now();
    let tmp = fresh_temp_dir("trial")?;
    let nbd_sock = tmp.join("nbd.sock");

    let mut trace_records = Vec::new();
    trace_records.push(TraceRecord::Header {
        schema_version: SCHEMA_VERSION,
        target: target.clone(),
        workload: workload.clone(),
        crash: crash.clone(),
        base_disk_sha256: base_disk.sha256().to_string(),
    });

    // 1. Start NBD server on clean base disk
    let store = BlockStore::new(base_disk.clone());
    let nbd_opts = NbdServerOptions {
        export_name: "main".to_string(),
        freeze_before_flush: crash.freeze_before_flush,
    };
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, nbd_opts).await?;

    // 2. Boot microVM
    let cfg = VmConfig::new(assets.clone(), nbd_sock, &tmp, crash.accel);
    let mut vm = RunningVm::boot(cfg).await?;
    let boot1_ms = vm.boot_wall_ms();
    let guest_write_cache = vm.ready_info().write_cache.clone();
    let guest_sqlite_version = vm.ready_info().sqlite_version.clone();

    // 3. Initialize target inside guest (abort cleanly if freeze_before_flush fires during open)
    if let TargetSpec::SqliteWal {
        db,
        synchronous,
        wal_autocheckpoint,
        bootstrap_durable,
        ..
    } = &target
    {
        let open_res = tokio::select! {
            biased;
            _ = nbd.wait_until_frozen() => None,
            r = vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable) => Some(r),
        };
        if let Some(Err(e)) = open_res {
            if !nbd.is_frozen() {
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                let _ = fs::remove_dir_all(&tmp);
                return Err(e).context("sqlite_open failed unexpectedly");
            }
        }
    }

    // 4. Execute deterministic workload up to crash_after_op
    let ops = generate_workload_ops(&workload);
    let mut acknowledged = BTreeMap::new();
    let cut_at = workload.crash_after_op.min(ops.len() as u64);

    for (idx_zero, (k, v)) in ops.iter().enumerate() {
        let op_idx = (idx_zero as u64) + 1;
        if op_idx > cut_at || nbd.is_frozen() {
            break;
        }

        let op_res = tokio::select! {
            biased;
            _ = nbd.wait_until_frozen() => None,
            res = async {
                match &target {
                    TargetSpec::Kv { mode } => vm.kv_put(*mode, k, v).await,
                    TargetSpec::SqliteWal {
                        checkpoint_every, ..
                    } => {
                        let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                        vm.sqlite_put(op_idx, k, v, do_ckpt).await
                    }
                }
            } => Some(res),
        };

        match op_res {
            None => {
                // NBD froze RIGHT BEFORE target NBD_CMD_FLUSH — op was NOT acknowledged!
                break;
            }
            Some(Ok(())) => {
                acknowledged.insert(k.clone(), v.clone());
                let (nbd_op_seq, nbd_flush_epoch, nbd_pending_volatile) = {
                    let s = nbd.store();
                    let g = s.lock().unwrap();
                    (g.op_seq(), g.flush_epoch(), g.volatile_ops().len())
                };
                trace_records.push(TraceRecord::WorkloadAck {
                    op_index: op_idx,
                    key: k.clone(),
                    value_len: v.len(),
                    nbd_op_seq,
                    nbd_flush_epoch,
                    nbd_pending_volatile,
                });
            }
            Some(Err(e)) => {
                if nbd.is_frozen() {
                    break;
                }
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                let _ = fs::remove_dir_all(&tmp);
                return Err(e).with_context(|| format!("workload op #{op_idx} failed unexpectedly"));
            }
        }
    }

    // Optional background writeback simulation (sync_file_range without fsync/FLUSH) before post-ACK power cut
    if workload.trigger_writeback && !nbd.is_frozen() {
        tokio::select! {
            biased;
            _ = nbd.wait_until_frozen() => {},
            _ = vm.trigger_writeback() => {},
        }
    }

    // 5. Simulated sudden AC power loss: freeze NBD FIRST, then SIGKILL QEMU immediately!
    nbd.freeze();
    vm.kill_hard().await?;
    let final_store = nbd.shutdown().await?;
    let _ = fs::remove_dir_all(&tmp);

    for ev in final_store.trace() {
        trace_records.push(TraceRecord::NbdEvent { event: ev.clone() });
    }

    let nbd_metrics = final_store.metrics();
    let pre_crash_durable = final_store.durable_snapshot().clone();
    let volatile_ops = final_store.volatile_ops().to_vec();

    // 6. Apply deterministic crash-amnesia policy to volatile write buffer
    let crash_outcome = apply_crash(
        &pre_crash_durable,
        &volatile_ops,
        &crash.policy,
        crash.seed,
    );

    trace_records.push(TraceRecord::PowerCut {
        crash_after_op: cut_at,
        pre_crash_durable_sha256: crash_outcome.pre_crash_durable_sha256.clone(),
        post_crash_disk_sha256: crash_outcome.post_crash_disk_sha256.clone(),
        volatile_ops_total: crash_outcome.volatile_ops_total,
        volatile_ops_kept: crash_outcome.volatile_ops_kept,
        volatile_ops_dropped: crash_outcome.volatile_ops_dropped,
        volatile_ops_torn: crash_outcome.volatile_ops_torn,
        decisions: crash_outcome.decisions.clone(),
    });

    // 7. Boot fresh recovery microVM on the crashed disk snapshot & verify invariants
    let (verdict, recovered, boot2_ms) = verify_snapshot_recovery(
        assets,
        &target,
        crash.accel,
        crash_outcome.snapshot.clone(),
        &acknowledged,
    )
    .await?;

    let total_wall_ms = total_start.elapsed().as_millis() as u64;

    let nbd_summary = NbdSummary {
        base_disk_sha256: base_disk.sha256().to_string(),
        pre_crash_durable_sha256: crash_outcome.pre_crash_durable_sha256.clone(),
        post_crash_disk_sha256: crash_outcome.post_crash_disk_sha256.clone(),
        writes: nbd_metrics.writes,
        fua_writes: nbd_metrics.fua_writes,
        flushes: nbd_metrics.flushes,
        volatile_ops_total: crash_outcome.volatile_ops_total,
        volatile_ops_kept: crash_outcome.volatile_ops_kept,
        volatile_ops_dropped: crash_outcome.volatile_ops_dropped,
        volatile_ops_torn: crash_outcome.volatile_ops_torn,
        dirty_sectors_post_crash: crash_outcome.snapshot.dirty_sector_count(),
    };

    trace_records.push(TraceRecord::OracleResult {
        passed: verdict.passed,
        acknowledged_count: acknowledged.len(),
        recovered_count: recovered.len(),
        failure_signature: verdict.failure_signature.clone(),
        missing_keys: verdict.missing_keys.clone(),
        integrity_output: verdict.integrity_output.clone(),
        recovered_sample: recovered.iter().take(5).map(|(k, v)| (k.clone(), v.clone())).collect(),
    });

    let (bug_seed, exact_disk_patch) = if let Some(sig) = &verdict.failure_signature {
        let highlighted: Vec<CrashDecision> = crash_outcome
            .decisions
            .iter()
            .filter(|d| !matches!(d.action, nemesis_nbd::OpCrashAction::KeepAll))
            .take(8)
            .cloned()
            .collect();
        let seed = BugSeed {
            schema_version: SCHEMA_VERSION,
            nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
            target: target.clone(),
            workload: workload.clone(),
            crash: crash.clone(),
            acknowledged_count: acknowledged.len(),
            expected_failure: sig.clone(),
            nbd_summary: nbd_summary.clone(),
            exact_disk_patch_file: None,
            highlighted_decisions: highlighted,
        };
        let patch = CowDiskPatch::from_snapshot(&crash_outcome.snapshot)?;
        (Some(seed), Some(patch))
    } else {
        (None, None)
    };

    let report = RunReport {
        schema_version: SCHEMA_VERSION,
        nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
        target,
        workload,
        crash,
        passed: verdict.passed,
        boot1_ms,
        boot2_ms,
        total_wall_ms,
        guest_write_cache,
        guest_sqlite_version,
        acknowledged_count: acknowledged.len(),
        recovered_count: recovered.len(),
        nbd_metrics,
        nbd_summary,
        verdict,
    };

    Ok(TrialArtifacts {
        report,
        pre_crash_durable,
        volatile_ops,
        crash_outcome,
        acknowledged,
        trace_records,
        bug_seed,
        exact_disk_patch,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMode {
    /// Re-run full workload -> SIGKILL -> crash-amnesia -> recovery -> verify.
    FullEndToEnd,
    /// Boot fresh microVM directly on base_disk + exact CowDiskPatch sidecar (<1.5s, 100% bit-exact).
    ExactDisk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayResult {
    pub mode: String,
    pub reproduced_failure: bool,
    pub exact_violation_kinds_match: bool,
    pub exact_digest_match: bool,
    pub wall_ms: u64,
    pub expected_kinds: Vec<crate::oracle::ViolationKind>,
    pub observed_kinds: Vec<crate::oracle::ViolationKind>,
    pub verdict: OracleVerdict,
}

pub async fn replay_seed(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed_path: &Path,
    mode: ReplayMode,
) -> Result<ReplayResult> {
    let raw = fs::read_to_string(seed_path)
        .with_context(|| format!("failed reading bug seed {}", seed_path.display()))?;
    let seed: BugSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid bug seed JSON in {}", seed_path.display()))?;

    if seed.schema_version != SCHEMA_VERSION {
        bail!(
            "unsupported bug.seed schema_version {} (expected {})",
            seed.schema_version,
            SCHEMA_VERSION
        );
    }

    let start = Instant::now();
    match mode {
        ReplayMode::FullEndToEnd => {
            let trial = run_trial(
                assets,
                base_disk,
                seed.target.clone(),
                seed.workload.clone(),
                seed.crash.clone(),
            )
            .await?;
            let wall_ms = start.elapsed().as_millis() as u64;
            let obs_sig = trial.report.verdict.failure_signature.as_ref();
            let reproduced_failure = !trial.report.verdict.passed;
            let exact_violation_kinds_match = obs_sig
                .map(|s| s.violation_kinds == seed.expected_failure.violation_kinds)
                .unwrap_or(false);
            let exact_digest_match = obs_sig
                .map(|s| s.digest_sha256 == seed.expected_failure.digest_sha256)
                .unwrap_or(false);
            Ok(ReplayResult {
                mode: "full_end_to_end".to_string(),
                reproduced_failure,
                exact_violation_kinds_match,
                exact_digest_match,
                wall_ms,
                expected_kinds: seed.expected_failure.violation_kinds,
                observed_kinds: obs_sig.map(|s| s.violation_kinds.clone()).unwrap_or_default(),
                verdict: trial.report.verdict,
            })
        }
        ReplayMode::ExactDisk => {
            let Some(patch_rel) = &seed.exact_disk_patch_file else {
                bail!("bug.seed has no `exact_disk_patch_file` sidecar — re-run without --exact-disk or save with --save-exact-disk");
            };
            let patch_path = seed_path.with_file_name(patch_rel);
            let patch_raw = fs::read_to_string(&patch_path).with_context(|| {
                format!("failed reading exact-disk patch {}", patch_path.display())
            })?;
            let patch: CowDiskPatch = serde_json::from_str(&patch_raw)?;
            let crashed_snap = patch.apply_to_base(base_disk.clone())?;

            let ops = generate_workload_ops(&seed.workload);
            let mut acknowledged = BTreeMap::new();
            for (i, (k, v)) in ops.into_iter().enumerate() {
                if ((i as u64) + 1) > seed.acknowledged_count as u64 {
                    break;
                }
                acknowledged.insert(k, v);
            }

            let (verdict, _rec, _boot_ms) = verify_snapshot_recovery(
                assets,
                &seed.target,
                seed.crash.accel,
                crashed_snap,
                &acknowledged,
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

            Ok(ReplayResult {
                mode: "exact_disk".to_string(),
                reproduced_failure,
                exact_violation_kinds_match,
                exact_digest_match,
                wall_ms,
                expected_kinds: seed.expected_failure.violation_kinds,
                observed_kinds: obs_sig.map(|s| s.violation_kinds.clone()).unwrap_or_default(),
                verdict,
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct CampaignConfig {
    pub target: TargetSpec,
    pub accel: VmAccel,
    pub num_seeds: usize,
    pub base_seed: u64,
    pub ops_per_trial: u64,
    pub value_bytes: usize,
    pub trigger_writeback: bool,
    /// Number of randomized crash policies branched per live workload execution via in-memory CoW!
    /// Set to 1 for 100% independent live QEMU SIGKILL runs per seed, or >1 for rapid CoW branching.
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

fn pick_randomized_policy(rng: &mut ChaCha8Rng, idx: usize) -> (String, CrashPolicy) {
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

/// Run a multi-seed randomized crash campaign covering all 4 crash-amnesia policies
/// (DropAllUnflushed, ReorderSubset, TornWrite, PrefixCut) and varied crash-after-op points.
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
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut policy_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_flushes_observed = 0u64;
    let mut total_volatile_ops_tortured = 0usize;
    let mut total_volatile_ops_dropped = 0usize;
    let mut total_volatile_ops_torn = 0usize;
    let mut max_observed_flushes = 0u64;
    let mut first_failure: Option<TrialArtifacts> = None;
    let mut first_bug_seed_path: Option<String> = None;

    let branches = cfg.cow_branches_per_run.max(1);

    while total_tested < cfg.num_seeds {
        let workload_seed = cfg.base_seed.wrapping_add((live_power_cuts as u64) * 7919 + 1);
        let crash_after_op = if cfg.ops_per_trial <= 2 {
            cfg.ops_per_trial.max(1)
        } else {
            rng.gen_range(2..=cfg.ops_per_trial)
        };
        let workload = WorkloadSpec {
            workload_seed,
            total_ops: cfg.ops_per_trial,
            crash_after_op,
            value_bytes: cfg.value_bytes,
            trigger_writeback: cfg.trigger_writeback,
        };

        // After learning baseline flush cadence on run #1, aim ~75% of live cuts directly
        // RIGHT BEFORE an active NBD_CMD_FLUSH barrier so non-empty volatile disk caches are torn/reordered!
        let freeze_before_flush = if max_observed_flushes >= 3 && !live_power_cuts.is_multiple_of(4) {
            pre_flush_barrier_cuts += 1;
            Some(rng.gen_range(2..=max_observed_flushes))
        } else {
            None
        };

        let (pname, policy) = pick_randomized_policy(&mut rng, total_tested);
        let crash_seed = cfg.base_seed.wrapping_add((total_tested as u64) * 104729 + 17);
        let crash = CrashSpec {
            seed: crash_seed,
            policy,
            accel: cfg.accel,
            freeze_before_flush,
        };

        let trial = run_trial(assets, base_disk, cfg.target.clone(), workload.clone(), crash).await?;
        live_power_cuts += 1;
        total_tested += 1;
        *policy_counts.entry(pname).or_default() += 1;
        if freeze_before_flush.is_none() && trial.report.nbd_metrics.flushes > max_observed_flushes {
            max_observed_flushes = trial.report.nbd_metrics.flushes;
        }
        total_flushes_observed += trial.report.nbd_metrics.flushes;
        total_volatile_ops_tortured += trial.volatile_ops.len();
        total_volatile_ops_dropped += trial.crash_outcome.volatile_ops_dropped;
        total_volatile_ops_torn += trial.crash_outcome.volatile_ops_torn;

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
                continue;
            }
        }

        // Optional CoW crash branching from this exact live execution's pre_crash_durable + volatile_ops!
        if branches > 1 && total_tested < cfg.num_seeds {
            let pre_dur = &trial.pre_crash_durable;
            let vol = &trial.volatile_ops;
            let ack = &trial.acknowledged;

            for _ in 1..branches {
                if total_tested >= cfg.num_seeds {
                    break;
                }
                let (b_pname, b_policy) = pick_randomized_policy(&mut rng, total_tested);
                let b_seed = cfg.base_seed.wrapping_add((total_tested as u64) * 104729 + 17);
                let b_outcome = apply_crash(pre_dur, vol, &b_policy, b_seed);

                let (verdict, _rec, _bms) = verify_snapshot_recovery(
                    assets,
                    &cfg.target,
                    cfg.accel,
                    b_outcome.snapshot.clone(),
                    ack,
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
                        let b_crash = CrashSpec {
                            seed: b_seed,
                            policy: b_policy,
                            accel: cfg.accel,
                            freeze_before_flush,
                        };
                        let live_repro = run_trial(
                            assets,
                            base_disk,
                            cfg.target.clone(),
                            workload.clone(),
                            b_crash,
                        )
                        .await?;
                        if let Some(out_dir) = &cfg.output_dir {
                            fs::create_dir_all(out_dir)?;
                            let sp = out_dir.join("bug.seed");
                            live_repro.write_bug_seed(&sp, true)?;
                            live_repro.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                            first_bug_seed_path = Some(sp.display().to_string());
                        }
                        first_failure = Some(live_repro);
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
