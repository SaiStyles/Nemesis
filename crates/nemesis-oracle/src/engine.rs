pub use crate::artifacts::compute_file_sha256;
use crate::artifacts::ArtifactResolver;
use crate::oracle::{evaluate_oracles_full, InFlightTx, OracleVerdict};
use crate::schema::{
    BugSeed, CrashSpec, FsType, NbdSummary, NestedCrashSpec, NestedCrashSummary, RunReport,
    SweepSummary, TargetSpec, TraceRecord, WorkloadSpec, SCHEMA_VERSION,
};
use crate::shrink::ShrinkReport;
use crate::verdict::{ArtifactPaths, CoverageProof, CoverageRequirements, TrialVerdict};
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashDecision, CrashOutcome, CrashPolicy,
    DurableSnapshot, NbdServerHandle, NbdServerOptions, OpCrashAction, PreFlushBarrier,
    StoreMetrics, Tear4kPattern, VolatileOp,
};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File};
use std::io::{BufWriter, ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);
const MAX_WORKLOAD_OPS: u64 = 100_000;
const MAX_WORKLOAD_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// Resolve a relative path strictly confined within `base_dir` (rejecting absolute paths,
/// `..` traversal, NUL bytes, and symlinks that escape `base_dir`).
pub fn resolve_confined_rel_path(base_dir: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        bail!("invalid empty or NUL-containing relative path: {rel:?}");
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        bail!("expected relative path inside {}, got absolute path {rel:?}", base_dir.display());
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "path traversal rejected for {rel:?} (must stay inside {})",
                    base_dir.display()
                );
            }
        }
    }
    let canon_base = fs::canonicalize(base_dir)
        .with_context(|| format!("failed to canonicalize base directory {}", base_dir.display()))?;
    let joined = canon_base.join(p);
    if joined.exists() {
        let canon_target = fs::canonicalize(&joined)
            .with_context(|| format!("failed to canonicalize {}", joined.display()))?;
        if !canon_target.starts_with(&canon_base) {
            bail!(
                "symlink path {rel:?} resolves to {} which escapes {}",
                canon_target.display(),
                canon_base.display()
            );
        }
        return Ok(canon_target);
    }
    // Validate nearest existing ancestor stays inside `canon_base`.
    let mut anc = joined.parent();
    while let Some(a) = anc {
        if a.exists() {
            let canon_anc = fs::canonicalize(a)?;
            if !canon_anc.starts_with(&canon_base) {
                bail!(
                    "path {rel:?} ancestor {} escapes {}",
                    canon_anc.display(),
                    canon_base.display()
                );
            }
            break;
        }
        anc = a.parent();
    }
    Ok(joined)
}

fn validate_workload_spec(workload: &WorkloadSpec) -> Result<()> {
    anyhow::ensure!(
        workload.total_ops <= MAX_WORKLOAD_OPS,
        "workload total_ops {} exceeds maximum allowed ({MAX_WORKLOAD_OPS})",
        workload.total_ops
    );
    anyhow::ensure!(
        workload.value_bytes <= MAX_WORKLOAD_VALUE_BYTES,
        "workload value_bytes {} exceeds maximum allowed ({MAX_WORKLOAD_VALUE_BYTES})",
        workload.value_bytes
    );
    Ok(())
}

/// RAII temporary directory guard guaranteeing atomic `0o700` creation and zero leaked `/tmp/nemesis-*` dirs.
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let n = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
            let rnd = OsRng.next_u64();
            let dir = base.join(format!(
                "nemesis-{prefix}-{}-{n}-{rnd:08x}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        bail!("failed to create unique 0o700 temp directory for prefix {prefix:?}")
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic bootstrap rows seeded by `nemesis-guest-agent` when `bootstrap_durable == true`.
pub fn bootstrap_durable_rows() -> BTreeMap<String, String> {
    let pad = "B".repeat(1500);
    let mut rows = BTreeMap::new();
    for i in 1..=16 {
        rows.insert(format!("k{i:04}"), format!("boot_{i:04}_{pad}"));
    }
    rows
}

/// Deterministic paired delete key for targets that enable `mix_deletes` (DuckDB).
/// Every 3rd op (`op_idx >= 3`) deletes `k{op_idx - 2}` inside the SAME SQL transaction as `INSERT k{op_idx}`.
pub fn delete_target_for_op(op_idx: u64, target: &TargetSpec) -> Option<String> {
    if matches!(
        target,
        TargetSpec::DuckdbWal {
            mix_deletes: true,
            ..
        } | TargetSpec::GenericPack {
            mix_deletes: true,
            ..
        }
    ) && op_idx >= 3
        && op_idx.is_multiple_of(3)
    {
        Some(format!("k{:04}", op_idx - 2))
    } else {
        None
    }
}

/// Reconstruct the exact expected durable KV state AND durably-deleted key set
/// for a given workload + acked_op_count + bootstrap state.
pub fn reconstruct_expected_state(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    acked_op_count: u64,
    bootstrap_completed: bool,
) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let mut expected = if bootstrap_completed && target.has_bootstrap_durable() {
        bootstrap_durable_rows()
    } else {
        BTreeMap::new()
    };
    let mut deleted = BTreeSet::new();

    let ops = generate_workload_ops(workload);
    for (idx, (k, v)) in ops.into_iter().enumerate() {
        let op_idx = (idx as u64) + 1;
        if op_idx > acked_op_count {
            break;
        }
        deleted.remove(&k);
        expected.insert(k, v);
        if let Some(dk) = delete_target_for_op(op_idx, target) {
            expected.remove(&dk);
            deleted.insert(dk);
        }
    }
    (expected, deleted)
}

/// Reconstruct the exact expected durable KV state for a given workload + acked_op_count + bootstrap state.
pub fn reconstruct_acknowledged(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    acked_op_count: u64,
    bootstrap_completed: bool,
) -> BTreeMap<String, String> {
    reconstruct_expected_state(target, workload, acked_op_count, bootstrap_completed).0
}

pub fn reconstruct_in_flight(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    in_flight_op: Option<u64>,
) -> Option<InFlightTx> {
    let op_idx = in_flight_op?;
    let ops = generate_workload_ops(workload);
    let put = ops.into_iter().nth((op_idx as usize).saturating_sub(1))?;
    let delete_key = delete_target_for_op(op_idx, target);
    Some(InFlightTx { put, delete_key })
}

/// Resolve a `GenericPack.tools_img` path via the shared content-addressed `ArtifactResolver` (`RC-A`).
fn resolve_tools_img_path(
    raw: &str,
    tools_sha256: Option<&str>,
    seed_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> PathBuf {
    ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        seed_dir.map(Path::to_path_buf),
    )
    .resolve_path(raw, tools_sha256, None)
}

/// Validate all guest + target assets (including streaming `tools_sha256` verification for `GenericPack`!).
pub fn validate_target_assets(assets: &GuestAssets, target: &TargetSpec) -> Result<()> {
    if target.is_duckdb() {
        assets.validate_duckdb()?;
    } else {
        assets.validate()?;
    }
    if let TargetSpec::GenericPack {
        name,
        tools_img,
        tools_sha256,
        ..
    } = target
    {
        let p = Path::new(tools_img);
        if !p.is_file() {
            bail!(
                "missing GenericPack `{name}` tools_img at {} — rebuild with `nemesis pack` or `./scripts/build-packs.sh`",
                p.display()
            );
        }
        if let Some(expected) = tools_sha256 {
            let actual = compute_file_sha256(p)?;
            if actual != *expected {
                bail!(
                    "GenericPack `{name}` tools_img SHA-256 mismatch for {}: expected {expected}, got {actual}",
                    p.display()
                );
            }
        }
    }
    Ok(())
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_ok = abs + wlen == bytes.len() || !bytes[abs + wlen].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn looks_like_corruption_error(msg: &str) -> bool {
    msg.contains("checksum")
        || msg.contains("corrupt")
        || msg.contains("malformed")
        || msg.contains("invalid page")
        || msg.contains("bad magic")
        || msg.contains("crc")
}

/// True Linux VFS `-ENOSPC` error matcher (used when `FillDisk` is active without NBD `EIO`).
fn is_enospc_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if looks_like_corruption_error(&msg) {
        return false;
    }
    msg.contains("no space")
        || msg.contains("space left")
        || msg.contains("disk full")
        || msg.contains("disk is full")
        || msg.contains("out of space")
        || msg.contains("enospc")
        || msg.contains("sqlite_full")
        || msg.contains("mdb_map_full")
        || msg.contains("nospace")
        || msg.contains("errno=28")
        || msg.contains("errno 28")
        || msg.contains("os error 28")
}

/// Heuristic for errors induced downstream of a prior live NBD `EIO` fault
/// (e.g., ext4 remounted read-only on an earlier write so the next RPC gets `-EROFS` without hitting NBD).
fn is_eio_or_ro_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if looks_like_corruption_error(&msg) {
        return false;
    }
    msg.contains("read-only")
        || msg.contains("readonly")
        || msg.contains("erofs")
        || msg.contains("i/o error")
        || msg.contains("input/output")
        || msg.contains("os error 5")
        || msg.contains("errno=5")
        || contains_ascii_word(&msg, "eio")
        || is_enospc_error(err)
}

fn is_expected_fault_error(err: &anyhow::Error, faults_now: u64, disk_filled: bool) -> bool {
    if faults_now > 0 {
        is_eio_or_ro_error(err)
    } else if disk_filled {
        is_enospc_error(err)
    } else {
        false
    }
}

fn make_vm_config(
    assets: &GuestAssets,
    target: &TargetSpec,
    nbd_sock: PathBuf,
    work_dir: &Path,
    accel: VmAccel,
    require_mount_ok: bool,
) -> VmConfig {
    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, work_dir, accel);
    cfg.require_mount_ok = require_mount_ok;
    match target {
        TargetSpec::DuckdbWal { .. } => {
            cfg.tools_disk = Some(assets.tools_duckdb.clone());
            cfg.memory_mb = 384;
        }
        TargetSpec::GenericPack {
            tools_img,
            memory_mb,
            ..
        } => {
            cfg.tools_disk = Some(PathBuf::from(tools_img));
            cfg.memory_mb = (*memory_mb).max(192);
        }
        _ => {}
    }
    cfg
}

/// Build compact `highlighted_decisions` that keep `BugSeed` strictly `<5 KB` and avoid duplicating `ExplicitMask`.
pub(crate) fn build_highlighted_decisions(
    policy: &CrashPolicy,
    decisions: &[CrashDecision],
) -> Vec<CrashDecision> {
    if matches!(policy, CrashPolicy::ExplicitMask { .. }) {
        return Vec::new();
    }
    decisions
        .iter()
        .filter(|d| !matches!(d.action, OpCrashAction::KeepAll))
        .take(4)
        .map(|d| {
            let mut copy = d.clone();
            if let OpCrashAction::KeepSectors { indices } = &mut copy.action {
                if indices.len() > 12 {
                    indices.truncate(12);
                }
            }
            copy
        })
        .collect()
}

pub fn write_bug_seed_with_patch(
    seed: &BugSeed,
    patch: Option<&CowDiskPatch>,
    seed_path: &Path,
) -> Result<Option<PathBuf>> {
    if let Some(parent) = seed_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut to_write = seed.clone();
    if let TargetSpec::GenericPack {
        ref mut config_json,
        ..
    } = to_write.target
    {
        if !config_json.trim().is_empty() {
            *config_json = crate::redact::redact_json_string_secrets(config_json);
        }
    }
    let mut patch_path_out = None;
    if let Some(p) = patch {
        let cow_name = format!(
            "{}.cow.json",
            seed_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("bug.seed")
        );
        let cow_path = seed_path.with_file_name(&cow_name);
        fs::write(&cow_path, serde_json::to_vec(p)?)?;
        to_write.exact_disk_patch_file = Some(cow_name);
        patch_path_out = Some(cow_path);
    }
    let json = serde_json::to_string_pretty(&to_write)?;
    fs::write(seed_path, json)?;
    Ok(patch_path_out)
}

pub struct TrialArtifacts {
    pub report: RunReport,
    pub pre_crash_durable: DurableSnapshot,
    pub volatile_ops: Vec<VolatileOp>,
    pub crash_outcome: CrashOutcome,
    pub acknowledged: BTreeMap<String, String>,
    pub deleted: BTreeSet<String>,
    pub recovered: BTreeMap<String, String>,
    pub in_flight: Option<InFlightTx>,
    pub in_flight_op: Option<u64>,
    pub acked_op_count: u64,
    pub bootstrap_completed: bool,
    pub frozen_by_barrier: bool,
    pub trace_records: Vec<TraceRecord>,
    pub bug_seed: Option<BugSeed>,
    pub exact_disk_patch: Option<CowDiskPatch>,
}

impl TrialArtifacts {
    /// Canonical single builder shared by `run_trial`, CoW branch failures in `run_campaign`,
    /// `run_barrier_sweep` (single & nested crashes), and `apply_shrink`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assemble_from_outcome(
        target: TargetSpec,
        workload: WorkloadSpec,
        crash: CrashSpec,
        boot1_ms: u64,
        boot2_ms: u64,
        total_wall_ms: u64,
        guest_write_cache: String,
        guest_sqlite_version: Option<String>,
        guest_duckdb_version: Option<String>,
        nbd_metrics: StoreMetrics,
        pre_crash_durable: DurableSnapshot,
        volatile_ops: Vec<VolatileOp>,
        crash_outcome: CrashOutcome,
        nested: Option<(CrashOutcome, NestedCrashSummary)>,
        acknowledged: BTreeMap<String, String>,
        deleted: BTreeSet<String>,
        in_flight: Option<InFlightTx>,
        in_flight_op: Option<u64>,
        acked_op_count: u64,
        bootstrap_completed: bool,
        frozen_by_barrier: bool,
        verdict: OracleVerdict,
        recovered: BTreeMap<String, String>,
        mut trace_records: Vec<TraceRecord>,
        shrink: Option<ShrinkReport>,
    ) -> Result<Self> {
        let base_sha = pre_crash_durable.base().sha256().to_string();
        let final_snapshot = nested
            .as_ref()
            .map(|(n_out, _)| &n_out.snapshot)
            .unwrap_or(&crash_outcome.snapshot);
        let final_post_sha = nested
            .as_ref()
            .map(|(n_out, _)| n_out.post_crash_disk_sha256.clone())
            .unwrap_or_else(|| crash_outcome.post_crash_disk_sha256.clone());

        let nbd_summary = NbdSummary {
            base_disk_sha256: base_sha,
            pre_crash_durable_sha256: crash_outcome.pre_crash_durable_sha256.clone(),
            post_crash_disk_sha256: final_post_sha,
            writes: nbd_metrics.writes,
            fua_writes: nbd_metrics.fua_writes,
            flushes: nbd_metrics.flushes,
            volatile_ops_total: crash_outcome.volatile_ops_total,
            volatile_ops_kept: crash_outcome.volatile_ops_kept,
            volatile_ops_dropped: crash_outcome.volatile_ops_dropped,
            volatile_ops_torn: crash_outcome.volatile_ops_torn,
            dirty_sectors_post_crash: final_snapshot.dirty_sector_count(),
            faults_injected: nbd_metrics.faults_injected,
        };

        // Ensure trace_records ends with the exact PowerCut (+ optional NestedPowerCut) + OracleResult
        while matches!(
            trace_records.last(),
            Some(
                TraceRecord::PowerCut { .. }
                    | TraceRecord::NestedPowerCut { .. }
                    | TraceRecord::OracleResult { .. }
            )
        ) {
            trace_records.pop();
        }
        trace_records.push(TraceRecord::PowerCut {
            acked_ops: acked_op_count,
            frozen_by_barrier,
            policy: crash.policy.clone(),
            pre_crash_durable_sha256: crash_outcome.pre_crash_durable_sha256.clone(),
            post_crash_disk_sha256: crash_outcome.post_crash_disk_sha256.clone(),
            volatile_ops_total: crash_outcome.volatile_ops_total,
            volatile_ops_kept: crash_outcome.volatile_ops_kept,
            volatile_ops_dropped: crash_outcome.volatile_ops_dropped,
            volatile_ops_torn: crash_outcome.volatile_ops_torn,
            decisions: crash_outcome.decisions.clone(),
        });
        if let (Some((n_out, n_sum)), Some(n_spec)) = (&nested, &crash.nested_crash) {
            trace_records.push(TraceRecord::NestedPowerCut {
                recovery_flush_target: n_sum.recovery_flush_target,
                frozen_by_barrier: n_sum.frozen_by_barrier,
                policy: n_spec.policy.clone(),
                pre_nested_durable_sha256: n_out.pre_crash_durable_sha256.clone(),
                post_nested_disk_sha256: n_out.post_crash_disk_sha256.clone(),
                volatile_ops_total: n_out.volatile_ops_total,
                volatile_ops_kept: n_out.volatile_ops_kept,
                volatile_ops_dropped: n_out.volatile_ops_dropped,
                volatile_ops_torn: n_out.volatile_ops_torn,
            });
        }
        trace_records.push(TraceRecord::OracleResult {
            passed: verdict.passed,
            acknowledged_count: acknowledged.len(),
            recovered_count: recovered.len(),
            failure_signature: verdict.failure_signature.clone(),
            missing_keys: verdict.missing_keys.clone(),
            integrity_output: verdict.integrity_output.clone(),
            recovered_sample: recovered
                .iter()
                .take(5)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        });

        let (bug_seed, exact_disk_patch) = if let Some(sig) = &verdict.failure_signature {
            let highlighted = build_highlighted_decisions(&crash.policy, &crash_outcome.decisions);
            let seed = BugSeed {
                schema_version: SCHEMA_VERSION,
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                target: target.clone(),
                workload: workload.clone(),
                crash: crash.clone(),
                acked_op_count,
                in_flight_op,
                bootstrap_completed,
                acknowledged_count: acknowledged.len(),
                expected_failure: sig.clone(),
                nbd_summary: nbd_summary.clone(),
                exact_disk_patch_file: None,
                highlighted_decisions: highlighted,
            };
            let patch = CowDiskPatch::from_snapshot(final_snapshot)?;
            (Some(seed), Some(patch))
        } else {
            (None, None)
        };

        let nested_summary = nested.map(|(_, s)| s);

        let nested_unhit = nested_summary
            .as_ref()
            .is_some_and(|ns| !ns.frozen_by_barrier);
        let explicit_inconclusive = if nested_unhit {
            Some("armed nested_crash recovery_flush barrier never fired during recovery".to_string())
        } else {
            None
        };
        let cov = CoverageProof {
            ops_attempted: workload.crash_after_op,
            ops_committed: acked_op_count + u64::from(bootstrap_completed),
            nbd_writes_workload: nbd_metrics.writes,
            barriers_captured: 0,
            barriers_evaluated: 1,
            barriers_dropped: nbd_metrics.barriers_dropped,
            volatile_bytes_evicted: nbd_metrics.volatile_bytes_evicted,
            trace_events_dropped: nbd_metrics.trace_events_dropped,
            crash_states_evaluated: 1,
            crash_states_failed: usize::from(!verdict.passed),
            faults_expected: crash.fault_schedule.is_some(),
            faults_injected: nbd_metrics.faults_injected,
            freeze_expected: crash.freeze_before_flush.is_some(),
            frozen_by_barrier,
            torn_required: false,
            volatile_ops_torn: crash_outcome.volatile_ops_torn,
            oracle_budget_exceeded: false,
            fiemap_quirk: false,
            partial_coverage_note: None,
        };
        let reqs = CoverageRequirements {
            min_committed_ops: if verdict.passed { 1 } else { 0 },
            require_nbd_writes: false,
            require_crash_states_evaluated: true,
            require_faults_fired: crash.fault_schedule.is_some(),
            require_freeze_hit: crash.freeze_before_flush.is_some(),
            require_torn_ops: false,
            accel_parity: None,
        };
        let (trial_verdict, _) = TrialVerdict::finalize(
            target.short_name(),
            crash.accel,
            crash.fs_type,
            total_wall_ms,
            Some("recovery".to_string()),
            verdict.violations.clone(),
            explicit_inconclusive,
            cov,
            &reqs,
            ArtifactPaths::default(),
            None,
        );

        let report = RunReport {
            schema_version: SCHEMA_VERSION,
            nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
            target,
            workload,
            crash,
            passed: trial_verdict.is_pass(),
            frozen_by_barrier,
            boot1_ms,
            boot2_ms,
            total_wall_ms,
            guest_write_cache,
            guest_sqlite_version,
            guest_duckdb_version,
            acked_op_count,
            acknowledged_count: acknowledged.len(),
            recovered_count: recovered.len(),
            nbd_metrics,
            nbd_summary,
            nested_summary,
            verdict,
            shrink,
            trial_verdict: Some(trial_verdict),
        };

        Ok(Self {
            report,
            pre_crash_durable,
            volatile_ops,
            crash_outcome,
            acknowledged,
            deleted,
            recovered,
            in_flight,
            in_flight_op,
            acked_op_count,
            bootstrap_completed,
            frozen_by_barrier,
            trace_records,
            bug_seed,
            exact_disk_patch,
        })
    }

    /// Replace crash outcome/verdict/seed/trace atomically after shrinking so CLI stdout, JSON,
    /// `trace.jsonl`, and `bug.seed` are 100% consistent.
    pub fn apply_shrunk(
        self,
        new_policy: CrashPolicy,
        new_outcome: CrashOutcome,
        new_verdict: OracleVerdict,
        new_recovered: BTreeMap<String, String>,
        shrink_report: ShrinkReport,
    ) -> Result<Self> {
        let mut new_crash = self.report.crash.clone();
        new_crash.policy = new_policy;
        Self::assemble_from_outcome(
            self.report.target,
            self.report.workload,
            new_crash,
            self.report.boot1_ms,
            self.report.boot2_ms,
            self.report.total_wall_ms + shrink_report.wall_ms,
            self.report.guest_write_cache,
            self.report.guest_sqlite_version,
            self.report.guest_duckdb_version,
            self.report.nbd_metrics,
            self.pre_crash_durable,
            self.volatile_ops,
            new_outcome,
            None,
            self.acknowledged,
            self.deleted,
            self.in_flight,
            self.in_flight_op,
            self.acked_op_count,
            self.bootstrap_completed,
            self.frozen_by_barrier,
            new_verdict,
            new_recovered,
            self.trace_records,
            Some(shrink_report),
        )
    }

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
        let Some(seed) = &self.bug_seed else {
            return Ok(None);
        };
        let patch = if save_exact_disk {
            self.exact_disk_patch.as_ref()
        } else {
            None
        };
        write_bug_seed_with_patch(seed, patch, seed_path)
    }
}

/// Deterministic key-value workload generator.
pub fn generate_workload_ops(spec: &WorkloadSpec) -> Vec<(String, String)> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.workload_seed);
    let mut ops = Vec::with_capacity(spec.total_ops as usize);
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

    for i in 1..=spec.total_ops {
        let key = format!("k{:04}", i);
        let prefix = format!("op{i:04}_");
        let target_len = spec.value_bytes.max(prefix.len());
        let mut val = String::with_capacity(target_len);
        val.push_str(&prefix);
        while val.len() < target_len {
            let idx = rng.gen_range(0..alphabet.len());
            val.push(alphabet[idx] as char);
        }
        val.truncate(target_len);
        ops.push((key, val));
    }
    ops
}

fn drain_nbd_trace(
    nbd: &NbdServerHandle,
    last_len: &mut usize,
    out: &mut Vec<TraceRecord>,
) -> (u64, u64, u64, usize) {
    nbd.with_store(|st| {
        let trace = st.trace();
        if trace.len() > *last_len {
            for ev in &trace[*last_len..] {
                out.push(TraceRecord::NbdEvent { event: ev.clone() });
            }
            *last_len = trace.len();
        }
        (
            st.trace_seq(),
            st.op_seq(),
            st.flush_epoch(),
            st.volatile_ops().len(),
        )
    })
}

/// Boot a fresh recovery microVM on an arbitrary post-crash `DurableSnapshot` and evaluate oracles.
/// Snapshot sectors are normalized to `seq = 0` so rebooted ext4 journal replay writes always supersede crashed blocks.
#[allow(clippy::too_many_arguments)]
pub async fn verify_snapshot_recovery(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    expected_db_exists: bool,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    verify_snapshot_recovery_with_fault_mode(
        assets,
        target,
        accel,
        crashed_snapshot,
        acknowledged,
        deleted,
        in_flight,
        expected_db_exists,
        false,
    )
    .await
}

/// Same as `verify_snapshot_recovery`, but allows pre-existing ext4 superblock `s_error_count`
/// persisted during a live NBD `EIO`/`ENOSPC` trial (while still failing on `remounted_ro` or ANY
/// *new* ext4 error count increase during recovery!).
#[allow(clippy::too_many_arguments)]
pub async fn verify_snapshot_recovery_with_fault_mode(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    expected_db_exists: bool,
    allow_preexisting_ext4_errors: bool,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    let (verdict, recovered, boot_ms, _barriers, _metrics) = verify_snapshot_recovery_inner(
        assets,
        target,
        accel,
        crashed_snapshot,
        acknowledged,
        deleted,
        in_flight,
        expected_db_exists,
        false,
        false,
        false,
        allow_preexisting_ext4_errors,
    )
    .await?;
    Ok((verdict, recovered, boot_ms))
}

#[allow(clippy::too_many_arguments)]
async fn verify_snapshot_recovery_inner(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    expected_db_exists: bool,
    record_barriers: bool,
    include_mount_barriers: bool,
    force_recovery_checkpoint: bool,
    allow_preexisting_ext4_errors: bool,
) -> Result<(
    OracleVerdict,
    BTreeMap<String, String>,
    u64,
    Vec<PreFlushBarrier>,
    StoreMetrics,
)> {
    let tmp = TempDirGuard::new("recover")?;
    let nbd_sock = tmp.path().join("nbd-recover.sock");

    // Read ext4 superblock `s_error_count` directly from crashed disk BEFORE Recovery VM-2 mounts,
    // catching mount/journal-replay corruption even on live-EIO trials!
    let pre_mount_ext4_errors = crashed_snapshot
        .read_ext4_superblock_error_count()
        .unwrap_or(0) as u64;

    let store = BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot())
        .with_barrier_recording(record_barriers);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let cfg = make_vm_config(assets, target, nbd_sock, tmp.path(), accel, false);

    let mut vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };
    let boot_ms = vm.boot_wall_ms();
    let rec_mount_end_epoch = nbd.with_store(|st| st.flush_epoch());
    let ready = vm.ready_info().clone();
    let mount_ok = ready.mount_ok;
    let mount_err = ready.mount_err.clone();
    let boot_ext4_errors = ready.ext4_errors_count;

    // Single authoritative ext4 health policy:
    // - Normal trials require `remounted_ro == false && ext4_errors_count == 0`.
    // - Live NBD EIO/ENOSPC trials allow pre-existing superblock `s_error_count` recorded BEFORE mount
    //   (`pre_mount_ext4_errors`), but STILL fail on `remounted_ro` OR ANY increase during mount or verify!
    let allowed_baseline = if allow_preexisting_ext4_errors {
        pre_mount_ext4_errors
    } else {
        0
    };
    let check_post_ext4 = |post_ro: bool, post_errs: u64| -> Option<String> {
        if post_ro {
            Some("ext4 remounted read-only".to_string())
        } else if post_errs > allowed_baseline {
            Some(format!(
                "ext4 errors_count increased beyond baseline ({allowed_baseline} -> {post_errs})"
            ))
        } else {
            None
        }
    };

    let boot_ext4_degraded = ready.remounted_ro || boot_ext4_errors > allowed_baseline;

    let verify_res: Result<(bool, String, BTreeMap<String, String>)> = if !mount_ok {
        Ok((false, "mount_failed".to_string(), BTreeMap::new()))
    } else if boot_ext4_degraded {
        let msg = format!(
            "ext4 degraded on boot: remounted_ro={} errors_count={} (pre_mount_baseline={})",
            ready.remounted_ro, boot_ext4_errors, allowed_baseline
        );
        Ok((false, msg, BTreeMap::new()))
    } else {
        async {
            match target {
                TargetSpec::Kv { .. } => {
                    let state = vm.kv_read_all().await?;
                    let mut diag = Vec::new();
                    if let Some(e) = &state.error {
                        diag.push(e.clone());
                    }
                    for cf in &state.corrupt_files {
                        diag.push(format!("{}: {}", cf.name, cf.reason));
                    }
                    if let Some(ext4_msg) =
                        check_post_ext4(state.remounted_ro, state.ext4_errors_count)
                    {
                        diag.push(ext4_msg);
                    }
                    let ok = state.integrity_ok && diag.is_empty();
                    let out = if ok {
                        "ok".to_string()
                    } else {
                        diag.join("; ")
                    };
                    Ok((ok, out, state.entries))
                }
                TargetSpec::SqliteWal { db, .. } => {
                    let res = vm.sqlite_verify(db).await?;
                    let mut ok = res.integrity_ok && res.error.is_none();
                    let mut out = if let Some(err) = res.error {
                        err
                    } else {
                        res.integrity_output
                    };
                    if let Some(ext4_msg) = check_post_ext4(res.remounted_ro, res.ext4_errors_count)
                    {
                        ok = false;
                        out = if out == "ok" || out.is_empty() {
                            ext4_msg
                        } else {
                            format!("{out}; {ext4_msg}")
                        };
                    }
                    if !res.db_exists && expected_db_exists {
                        ok = false;
                        out = format!("durable database `{db}` disappeared after power cut ({out})");
                    }
                    Ok((ok, out, res.entries))
                }
                TargetSpec::DuckdbWal {
                    db,
                    fsync_mode,
                    verify_checkpoint,
                    ..
                } => {
                    let run_ckpt = *verify_checkpoint || force_recovery_checkpoint;
                    let res = vm.duckdb_verify(db, run_ckpt, Some(fsync_mode)).await?;
                    let mut ok = res.integrity_ok && res.error.is_none();
                    let mut out = if let Some(err) = res.error {
                        err
                    } else {
                        res.integrity_output
                    };
                    if let Some(ext4_msg) = check_post_ext4(res.remounted_ro, res.ext4_errors_count)
                    {
                        ok = false;
                        out = if out == "ok" || out.is_empty() {
                            ext4_msg
                        } else {
                            format!("{out}; {ext4_msg}")
                        };
                    }
                    if !res.db_exists && expected_db_exists {
                        ok = false;
                        out = format!(
                            "durable DuckDB database `{db}` disappeared after power cut ({out})"
                        );
                    }
                    Ok((ok, out, res.entries))
                }
                TargetSpec::GenericPack {
                    adapter,
                    config_json,
                    ..
                } => {
                    let res = vm.pack_verify(adapter, config_json).await?;
                    let mut ok = res.integrity_ok && res.error.is_none();
                    let mut out = if let Some(err) = res.error {
                        err
                    } else {
                        res.integrity_output
                    };
                    if let Some(ext4_msg) = check_post_ext4(res.remounted_ro, res.ext4_errors_count)
                    {
                        ok = false;
                        out = if out == "ok" || out.is_empty() {
                            ext4_msg
                        } else {
                            format!("{out}; {ext4_msg}")
                        };
                    }
                    Ok((ok, out, res.entries))
                }
            }
        }
        .await
    };

    let (integrity_ok, integrity_output, recovered) = match verify_res {
        Ok(v) => v,
        Err(e) => {
            let _ = vm.kill_hard().await;
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };

    // Capture recovery barriers BEFORE clean shutdown/umount!
    // Exclude ext4 mount() barriers (<= rec_mount_end_epoch) unless `include_mount_barriers` is set,
    // because tearing ext4's unjournaled 1024B primary superblock (sectors 2..3) triggers EBADMSG
    // on metadata_csum regardless of the database under test.
    let (recorded_barriers, metrics) = nbd.with_store(|st| {
        let b = if record_barriers {
            st.barriers()
                .iter()
                .filter(|b| include_mount_barriers || b.flush_epoch_after > rec_mount_end_epoch)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        (b, st.metrics())
    });

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    let verdict = evaluate_oracles_full(
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        acknowledged,
        deleted,
        in_flight,
        &recovered,
    );
    Ok((verdict, recovered, boot_ms, recorded_barriers, metrics))
}

/// Boot Recovery VM #1 on `snap1`, yank power (SIGKILL #2) right before `nested.recovery_flush`
/// (mid-ext4-replay, mid-WAL-replay, or mid-recovery-CHECKPOINT), and apply Crash #2 amnesia -> `snap2`.
async fn apply_nested_recovery_crash(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    snap1: DurableSnapshot,
    nested: &NestedCrashSpec,
    allow_preexisting_ext4_errors: bool,
) -> Result<(CrashOutcome, NestedCrashSummary)> {
    let tmp = TempDirGuard::new("nested")?;
    let nbd_sock = tmp.path().join("nbd-nested.sock");

    let store = BlockStore::from_durable_snapshot(snap1.normalize_for_reboot());
    let nbd_opts = NbdServerOptions {
        export_name: "main".to_string(),
        freeze_before_flush: Some(nested.recovery_flush),
        fault_schedule: None,
    };
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, nbd_opts).await?;

    let cfg = make_vm_config(assets, target, nbd_sock, tmp.path(), accel, false);
    let boot_start = Instant::now();
    let mut vm_opt = RunningVm::boot_cancellable(cfg, nbd.wait_until_frozen()).await?;
    let recovery_boot_ms = boot_start.elapsed().as_millis() as u64;

    if let Some(mut vm) = vm_opt.take() {
        let ready = vm.ready_info().clone();
        if ready.mount_ok
            && !ready.remounted_ro
            && (allow_preexisting_ext4_errors || ready.ext4_errors_count == 0)
            && !nbd.is_frozen()
        {
            let rec_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = async {
                    match target {
                        TargetSpec::Kv { .. } => vm.kv_read_all().await.map(|_| ()),
                        TargetSpec::SqliteWal { db, .. } => vm.sqlite_verify(db).await.map(|_| ()),
                        TargetSpec::DuckdbWal {
                            db,
                            fsync_mode,
                            verify_checkpoint,
                            ..
                        } => {
                            let run_ckpt = *verify_checkpoint || nested.run_recovery_checkpoint;
                            vm.duckdb_verify(db, run_ckpt, Some(fsync_mode))
                                .await
                                .map(|_| ())
                        }
                        TargetSpec::GenericPack {
                            adapter,
                            config_json,
                            ..
                        } => vm.pack_verify(adapter, config_json).await.map(|_| ()),
                    }
                } => Some(r),
            };
            if let Some(Err(e)) = rec_res {
                if !nbd.is_frozen() {
                    nbd.freeze();
                    let _ = vm.kill_hard().await;
                    let _ = nbd.shutdown().await;
                    return Err(e).context("nested recovery RPC failed unexpectedly");
                }
            }
        }
        vm_opt = Some(vm);
    }

    // Freeze NBD & capture barrier flag BEFORE SIGKILL so no trailing I/O races into the store!
    let frozen_by_barrier = nbd.was_frozen_by_barrier();
    nbd.freeze();
    if let Some(vm) = vm_opt {
        let _ = vm.kill_hard().await;
    }
    let final_store = nbd.shutdown().await?;
    let metrics = final_store.metrics();

    let nested_outcome = apply_crash(
        final_store.durable_snapshot(),
        final_store.volatile_ops(),
        &nested.policy,
        nested.seed,
    );

    let summary = NestedCrashSummary {
        recovery_flush_target: nested.recovery_flush,
        frozen_by_barrier,
        recovery_boot_ms,
        flushes_observed: metrics.flushes,
        volatile_ops_total: nested_outcome.volatile_ops_total,
        volatile_ops_kept: nested_outcome.volatile_ops_kept,
        volatile_ops_dropped: nested_outcome.volatile_ops_dropped,
        volatile_ops_torn: nested_outcome.volatile_ops_torn,
        post_nested_disk_sha256: nested_outcome.post_crash_disk_sha256.clone(),
    };

    Ok((nested_outcome, summary))
}

/// Run a complete end-to-end live crash-consistency trial:
/// boot -> workload -> freeze NBD + SIGKILL -> apply crash-amnesia -> [optional nested crash] -> reboot -> oracle check.
pub async fn run_trial(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    target: TargetSpec,
    workload: WorkloadSpec,
    crash: CrashSpec,
) -> Result<TrialArtifacts> {
    validate_target_assets(assets, &target)?;
    validate_workload_spec(&workload)?;

    let total_start = Instant::now();
    let tmp = TempDirGuard::new("trial")?;
    let nbd_sock = tmp.path().join("nbd.sock");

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
        fault_schedule: crash.fault_schedule.clone(),
    };
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, nbd_opts).await?;
    let mut last_trace_len = 0usize;

    // 2. Boot microVM (cancellable if freeze_before_flush fires during mount;
    //    if live fault_schedule is active, allow mount error ONLY if an NBD fault actually fired!)
    let require_clean_mount = crash.fault_schedule.is_none();
    let cfg = make_vm_config(
        assets,
        &target,
        nbd_sock,
        tmp.path(),
        crash.accel,
        require_clean_mount,
    );
    let boot_start = Instant::now();
    let mut vm_opt = RunningVm::boot_cancellable(cfg, nbd.wait_until_frozen()).await?;
    let boot1_ms = boot_start.elapsed().as_millis() as u64;

    let mut guest_write_cache = "unknown".to_string();
    let mut guest_sqlite_version = None;
    let mut guest_duckdb_version = None;
    let mut bootstrap_completed = false;
    let mut acknowledged = BTreeMap::new();
    let mut deleted = BTreeSet::new();
    let mut acked_op_count = 0u64;
    let mut in_flight: Option<InFlightTx> = None;
    let mut in_flight_op: Option<u64> = None;

    if let Some(mut vm) = vm_opt.take() {
        let ready = vm.ready_info().clone();
        guest_write_cache = ready.write_cache.clone();
        guest_sqlite_version = ready.sqlite_version.clone();
        guest_duckdb_version = ready.duckdb_version.clone();

        let mut fault_aborted = false;
        if !ready.mount_ok || ready.remounted_ro {
            if nbd.faults_injected() > 0 || nbd.is_frozen() {
                // Live NBD fault injected during mount! Proceed cleanly to power-cut + recovery check.
                fault_aborted = true;
            } else {
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                bail!(
                    "guest failed clean rw mount of /dev/vda before any NBD fault: mount_ok={} remounted_ro={} err={:?}",
                    ready.mount_ok,
                    ready.remounted_ro,
                    ready.mount_err
                );
            }
        }

        // 3. Initialize target inside guest (abort cleanly if freeze_before_flush or live NBD fault fires)
        if !fault_aborted {
            let faults_before_open = nbd.faults_injected();
            match &target {
                TargetSpec::Kv { .. } => {
                    let (trace_seq, _, flush_epoch, _) =
                        drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                    trace_records.push(TraceRecord::TargetReady {
                        bootstrap_completed: false,
                        nbd_trace_seq: trace_seq,
                        nbd_flush_epoch: flush_epoch,
                    });
                }
                TargetSpec::SqliteWal {
                    db,
                    synchronous,
                    wal_autocheckpoint,
                    bootstrap_durable,
                    ..
                } => {
                    let open_res = tokio::select! {
                        biased;
                        _ = nbd.wait_until_frozen() => None,
                        r = vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable) => Some(r),
                    };
                    match open_res {
                        None => {}
                        Some(Ok(())) => {
                            if *bootstrap_durable {
                                bootstrap_completed = true;
                                acknowledged = bootstrap_durable_rows();
                            }
                            let (trace_seq, _, flush_epoch, _) =
                                drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                            trace_records.push(TraceRecord::TargetReady {
                                bootstrap_completed,
                                nbd_trace_seq: trace_seq,
                                nbd_flush_epoch: flush_epoch,
                            });
                        }
                        Some(Err(e)) => {
                            let faults_now = nbd.faults_injected();
                            if nbd.is_frozen()
                                || faults_now > faults_before_open
                                || (faults_now > 0 && is_eio_or_ro_error(&e))
                            {
                                fault_aborted = true;
                            } else {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("sqlite_open failed unexpectedly");
                            }
                        }
                    }
                }
                TargetSpec::DuckdbWal {
                    db,
                    fsync_mode,
                    wal_autocheckpoint_entries,
                    bootstrap_durable,
                    ..
                } => {
                    let open_res = tokio::select! {
                        biased;
                        _ = nbd.wait_until_frozen() => None,
                        r = vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable) => Some(r),
                    };
                    match open_res {
                        None => {}
                        Some(Ok(())) => {
                            if *bootstrap_durable {
                                bootstrap_completed = true;
                                acknowledged = bootstrap_durable_rows();
                            }
                            let (trace_seq, _, flush_epoch, _) =
                                drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                            trace_records.push(TraceRecord::TargetReady {
                                bootstrap_completed,
                                nbd_trace_seq: trace_seq,
                                nbd_flush_epoch: flush_epoch,
                            });
                        }
                        Some(Err(e)) => {
                            let faults_now = nbd.faults_injected();
                            if nbd.is_frozen()
                                || faults_now > faults_before_open
                                || (faults_now > 0 && is_eio_or_ro_error(&e))
                            {
                                fault_aborted = true;
                            } else {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("duckdb_open failed unexpectedly");
                            }
                        }
                    }
                }
                TargetSpec::GenericPack {
                    adapter,
                    config_json,
                    ..
                } => {
                    let open_res = tokio::select! {
                        biased;
                        _ = nbd.wait_until_frozen() => None,
                        r = vm.pack_open(adapter, config_json) => Some(r),
                    };
                    match open_res {
                        None => {}
                        Some(Ok(_info)) => {
                            let (trace_seq, _, flush_epoch, _) =
                                drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                            trace_records.push(TraceRecord::TargetReady {
                                bootstrap_completed: false,
                                nbd_trace_seq: trace_seq,
                                nbd_flush_epoch: flush_epoch,
                            });
                        }
                        Some(Err(e)) => {
                            let faults_now = nbd.faults_injected();
                            if nbd.is_frozen()
                                || faults_now > faults_before_open
                                || (faults_now > 0 && is_eio_or_ro_error(&e))
                            {
                                fault_aborted = true;
                            } else {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("pack_open failed unexpectedly");
                            }
                        }
                    }
                }
            }
        }

        // 4. Execute deterministic workload up to crash_after_op
        let ops = generate_workload_ops(&workload);
        let cut_at = workload.crash_after_op.min(ops.len() as u64);
        let fill_leave_bytes = crash.fill_disk_leave_bytes.unwrap_or(4096);
        let mut disk_filled = false;

        if !fault_aborted && !nbd.is_frozen() && crash.fill_disk_after_op == Some(0) {
            let faults_before_fill = nbd.faults_injected();
            let fill_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = vm.fill_disk(fill_leave_bytes) => Some(r),
            };
            match fill_res {
                None => {}
                Some(Ok((allocated_bytes, avail_bytes))) => {
                    disk_filled = true;
                    let (nbd_trace_seq, _, _, _) =
                        drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                    trace_records.push(TraceRecord::FillDisk {
                        after_op: 0,
                        leave_bytes: fill_leave_bytes,
                        allocated_bytes,
                        avail_bytes,
                        nbd_trace_seq,
                    });
                }
                Some(Err(e)) => {
                    let faults_now = nbd.faults_injected();
                    if nbd.is_frozen()
                        || faults_now > faults_before_fill
                        || (faults_now > 0 && is_eio_or_ro_error(&e))
                    {
                        fault_aborted = true;
                    } else {
                        let _ = vm.kill_hard().await;
                        let _ = nbd.shutdown().await;
                        return Err(e).context("fill_disk(after_op=0) failed");
                    }
                }
            }
        }

        if !fault_aborted {
            for (idx_zero, (k, v)) in ops.iter().enumerate() {
                let op_idx = (idx_zero as u64) + 1;
                if op_idx > cut_at || nbd.is_frozen() {
                    break;
                }
                let delete_key = delete_target_for_op(op_idx, &target);
                let faults_before_op = nbd.faults_injected();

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
                            TargetSpec::DuckdbWal {
                                checkpoint_every, ..
                            } => {
                                let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                                vm.duckdb_put(op_idx, k, v, delete_key.clone(), do_ckpt).await
                            }
                            TargetSpec::GenericPack { .. } => {
                                vm.pack_step(op_idx, k, v, delete_key.clone()).await
                            }
                        }
                    } => Some(res),
                };

                match op_res {
                    None => {
                        // NBD froze RIGHT BEFORE target NBD_CMD_FLUSH — this op was dispatched in-flight!
                        in_flight = Some(InFlightTx {
                            put: (k.clone(), v.clone()),
                            delete_key,
                        });
                        in_flight_op = Some(op_idx);
                        break;
                    }
                    Some(Ok(())) => {
                        acked_op_count = op_idx;
                        deleted.remove(k);
                        acknowledged.insert(k.clone(), v.clone());
                        if let Some(dk) = delete_key {
                            acknowledged.remove(&dk);
                            deleted.insert(dk);
                        }
                        let (nbd_trace_seq, nbd_op_seq, nbd_flush_epoch, nbd_pending_volatile) =
                            drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                        trace_records.push(TraceRecord::WorkloadAck {
                            op_index: op_idx,
                            key: k.clone(),
                            value_len: v.len(),
                            nbd_trace_seq,
                            nbd_op_seq,
                            nbd_flush_epoch,
                            nbd_pending_volatile,
                        });
                        if crash.fill_disk_after_op == Some(op_idx) && !nbd.is_frozen() {
                            let faults_before_fill = nbd.faults_injected();
                            let fill_res = tokio::select! {
                                biased;
                                _ = nbd.wait_until_frozen() => None,
                                r = vm.fill_disk(fill_leave_bytes) => Some(r),
                            };
                            match fill_res {
                                None => break,
                                Some(Ok((allocated_bytes, avail_bytes))) => {
                                    disk_filled = true;
                                    let (nbd_trace_seq, _, _, _) = drain_nbd_trace(
                                        &nbd,
                                        &mut last_trace_len,
                                        &mut trace_records,
                                    );
                                    trace_records.push(TraceRecord::FillDisk {
                                        after_op: op_idx,
                                        leave_bytes: fill_leave_bytes,
                                        allocated_bytes,
                                        avail_bytes,
                                        nbd_trace_seq,
                                    });
                                }
                                Some(Err(e)) => {
                                    let faults_now = nbd.faults_injected();
                                    if nbd.is_frozen()
                                        || faults_now > faults_before_fill
                                        || (faults_now > 0 && is_eio_or_ro_error(&e))
                                    {
                                        fault_aborted = true;
                                        break;
                                    }
                                    let _ = vm.kill_hard().await;
                                    let _ = nbd.shutdown().await;
                                    return Err(e)
                                        .with_context(|| format!("fill_disk(after_op={op_idx}) failed"));
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        let faults_now = nbd.faults_injected();
                        if nbd.is_frozen()
                            || faults_now > faults_before_op
                            || is_expected_fault_error(&e, faults_now, disk_filled)
                        {
                            in_flight = Some(InFlightTx {
                                put: (k.clone(), v.clone()),
                                delete_key,
                            });
                            in_flight_op = Some(op_idx);
                            fault_aborted = true;
                            break;
                        }
                        let _ = vm.kill_hard().await;
                        let _ = nbd.shutdown().await;
                        return Err(e)
                            .with_context(|| format!("workload op #{op_idx} failed unexpectedly"));
                    }
                }
            }
        }

        // Optional release of ENOSPC filler before power-cut (uses RunningVm's accel-scaled rpc_timeout
        // without outer cancellation so virtio-serial cannot be poisoned, and never calls fsync).
        if disk_filled && crash.release_disk_before_crash && !nbd.is_frozen() {
            let rel_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = vm.release_disk() => Some(r),
            };
            if let Some(Ok(avail_bytes)) = rel_res {
                let (nbd_trace_seq, _, _, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                trace_records.push(TraceRecord::ReleaseDisk {
                    avail_bytes,
                    nbd_trace_seq,
                });
            }
        }

        // Optional background writeback simulation (sync_file_range without fsync/FLUSH) before post-ACK power cut
        if workload.trigger_writeback && !fault_aborted && !nbd.is_frozen() {
            let faults_before_wb = nbd.faults_injected();
            let wb_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = vm.trigger_writeback() => Some(r),
            };
            if let Some(Ok((files_flushed, errors))) = wb_res {
                let (nbd_trace_seq, _, _, nbd_pending_volatile) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                trace_records.push(TraceRecord::Writeback {
                    files_flushed,
                    errors,
                    nbd_trace_seq,
                    nbd_pending_volatile,
                });
            } else if let Some(Err(e)) = wb_res {
                let faults_now = nbd.faults_injected();
                if !nbd.is_frozen()
                    && faults_now == faults_before_wb
                    && !is_expected_fault_error(&e, faults_now, disk_filled)
                {
                    let _ = vm.kill_hard().await;
                    let _ = nbd.shutdown().await;
                    return Err(e).context("trigger_writeback failed unexpectedly");
                }
            }
        }
        vm_opt = Some(vm);
    }

    // 5. Simulated sudden AC power loss: freeze NBD FIRST, then SIGKILL QEMU immediately!
    let frozen_by_barrier = nbd.was_frozen_by_barrier();
    nbd.freeze();
    if let Some(vm) = vm_opt {
        vm.kill_hard().await?;
    }
    let final_store = nbd.shutdown().await?;

    // Drain any final trailing NBD events chronologically
    let final_trace = final_store.trace();
    if final_trace.len() > last_trace_len {
        for ev in &final_trace[last_trace_len..] {
            trace_records.push(TraceRecord::NbdEvent { event: ev.clone() });
        }
    }

    let nbd_metrics = final_store.metrics();
    let allow_preexisting_ext4_errors = nbd_metrics.faults_injected > 0;
    let pre_crash_durable = final_store.durable_snapshot().clone();
    let volatile_ops = final_store.volatile_ops().to_vec();

    // 6. Apply deterministic crash-amnesia policy to volatile write buffer (Crash #1)
    let crash_outcome = apply_crash(
        &pre_crash_durable,
        &volatile_ops,
        &crash.policy,
        crash.seed,
    );

    // 6b. Optional Nested Crash During Recovery (Crash #2)
    let nested = if let Some(nested_spec) = &crash.nested_crash {
        Some(
            apply_nested_recovery_crash(
                assets,
                &target,
                crash.accel,
                crash_outcome.snapshot.clone(),
                nested_spec,
                allow_preexisting_ext4_errors,
            )
            .await?,
        )
    } else {
        None
    };

    let snap_to_verify = nested
        .as_ref()
        .map(|(n_out, _)| n_out.snapshot.clone())
        .unwrap_or_else(|| crash_outcome.snapshot.clone());

    // 7. Boot fresh final verification microVM on the crashed disk snapshot & verify invariants
    let expected_db_exists = bootstrap_completed || acked_op_count > 0;
    let (verdict, recovered, boot2_ms) = verify_snapshot_recovery_with_fault_mode(
        assets,
        &target,
        crash.accel,
        snap_to_verify,
        &acknowledged,
        &deleted,
        in_flight.as_ref(),
        expected_db_exists,
        allow_preexisting_ext4_errors,
    )
    .await?;

    let total_wall_ms = total_start.elapsed().as_millis() as u64;

    TrialArtifacts::assemble_from_outcome(
        target,
        workload,
        crash,
        boot1_ms,
        boot2_ms,
        total_wall_ms,
        guest_write_cache,
        guest_sqlite_version,
        guest_duckdb_version,
        nbd_metrics,
        pre_crash_durable,
        volatile_ops,
        crash_outcome,
        nested,
        acknowledged,
        deleted,
        in_flight,
        in_flight_op,
        acked_op_count,
        bootstrap_completed,
        frozen_by_barrier,
        verdict,
        recovered,
        trace_records,
        None,
    )
}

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

    if base_disk.sha256() != seed.nbd_summary.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: bug.seed expects {}, local base disk is {} (run `./scripts/build-guest.sh`)",
            seed.nbd_summary.base_disk_sha256,
            base_disk.sha256()
        );
    }

    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let mut effective_target = target_override.unwrap_or_else(|| seed.target.clone());
    if let TargetSpec::GenericPack {
        tools_img,
        tools_sha256,
        ..
    } = &mut effective_target
    {
        let resolved = resolve_tools_img_path(
            tools_img,
            tools_sha256.as_deref(),
            seed_path.parent(),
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
            let seed_dir = seed_path.parent().unwrap_or_else(|| Path::new("."));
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
            let (acknowledged, deleted) = reconstruct_expected_state(
                &effective_target,
                &seed.workload,
                acked_ops,
                seed.bootstrap_completed,
            );
            let in_flight =
                reconstruct_in_flight(&effective_target, &seed.workload, seed.in_flight_op);
            let expected_db_exists = seed.bootstrap_completed || acked_ops > 0;
            let allow_preexisting_ext4_errors = seed.nbd_summary.faults_injected > 0;

            let (verdict, _rec, _boot_ms) = verify_snapshot_recovery_with_fault_mode(
                assets,
                &effective_target,
                effective_crash.accel,
                crashed_snap,
                &acknowledged,
                &deleted,
                in_flight.as_ref(),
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

/// Extract the flush epoch right after target init/bootstrap (so barrier cuts primarily target real workload ops).
fn infer_init_flushes(trace: &[TraceRecord]) -> u64 {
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
            fs_type: FsType::Ext4,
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
            fs_type: FsType::Ext4,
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

#[derive(Debug, Clone)]
pub struct SweepConfig {
    pub target: TargetSpec,
    pub accel: VmAccel,
    pub workload: WorkloadSpec,
    pub base_seed: u64,
    /// Number of crash policies branched per captured NBD_CMD_FLUSH barrier (default 3).
    pub branches_per_barrier: usize,
    /// Also test flush barriers during init/bootstrap (before workload op #1).
    pub include_init_barriers: bool,
    /// Enable recursive NBD-Barrier CoW branching for Nested Crashes During Recovery (Crash #2).
    pub nested_crash: bool,
    /// Maximum recovery barriers branched per single-crash snapshot when `nested_crash` is true.
    pub max_nested_barriers_per_cut: usize,
    /// Run CHECKPOINT inside Recovery VM #1 (DuckDB) so nested crashes torture post-recovery checkpointing too.
    pub nested_recovery_checkpoint: bool,
    /// When true, restrict torn-write policies to strictly 4 KiB-page-atomic `TornWrite4K` (zero 512B sector tearing).
    pub torn_4k_only: bool,
    /// Bounded parallel KVM recovery worker pool size (1 = sequential; 4..=6 recommended on 12-thread hosts).
    pub jobs: usize,
    pub stop_on_first_failure: bool,
    pub output_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpEpochSpan {
    op_idx: u64,
    start_epoch: u64,
    end_epoch: u64,
}

/// Pure, provably-sound mapping from a captured `PreFlushBarrier` (`flush_epoch_after = E`)
/// to `(acked_op_count, in_flight_op, bootstrap_completed)`.
fn map_barrier_to_workload_state(
    flush_epoch_after: u64,
    ready_flush_epoch: u64,
    has_bootstrap_durable: bool,
    spans: &[OpEpochSpan],
) -> (u64, Option<u64>, bool) {
    if flush_epoch_after <= ready_flush_epoch {
        return (0, None, false);
    }
    let acked = spans
        .iter()
        .filter(|s| s.end_epoch < flush_epoch_after)
        .map(|s| s.op_idx)
        .max()
        .unwrap_or(0);
    let in_flight = spans
        .iter()
        .find(|s| s.start_epoch < flush_epoch_after && flush_epoch_after <= s.end_epoch)
        .map(|s| s.op_idx);
    (acked, in_flight, has_bootstrap_durable)
}

fn select_evenly_spaced_indices(len: usize, max_count: usize) -> Vec<usize> {
    if max_count == 0 || len == 0 {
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

fn pick_sweep_policy(
    rng: &mut ChaCha8Rng,
    branch_idx: usize,
    torn_4k_only: bool,
) -> (String, CrashPolicy) {
    if torn_4k_only {
        match branch_idx % 4 {
            0 => ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed),
            1 => {
                let kp = rng.gen_range(50..=100);
                let tp = rng.gen_range(50..=100);
                (
                    "torn_write_4k".to_string(),
                    CrashPolicy::TornWrite4K {
                        keep_prob_pct: kp,
                        tear_prob_pct: tp,
                        pattern: Tear4kPattern::Random,
                    },
                )
            }
            2 => {
                let p = rng.gen_range(20..=80);
                (
                    "reorder_subset".to_string(),
                    CrashPolicy::ReorderSubset { keep_prob_pct: p },
                )
            }
            _ => {
                let frac = rng.gen_range(15..=85);
                (
                    "prefix_cut".to_string(),
                    CrashPolicy::PrefixCut {
                        keep_fraction_pct: frac,
                    },
                )
            }
        }
    } else {
        match branch_idx % 5 {
            0 => ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed),
            1 => {
                let kp = rng.gen_range(50..=100);
                let tp = rng.gen_range(50..=100);
                (
                    "torn_write_4k".to_string(),
                    CrashPolicy::TornWrite4K {
                        keep_prob_pct: kp,
                        tear_prob_pct: tp,
                        pattern: Tear4kPattern::Random,
                    },
                )
            }
            2 => {
                let kp = rng.gen_range(35..=85);
                let tp = rng.gen_range(35..=85);
                (
                    "torn_write".to_string(),
                    CrashPolicy::TornWrite {
                        keep_prob_pct: kp,
                        tear_prob_pct: tp,
                    },
                )
            }
            3 => {
                let p = rng.gen_range(20..=80);
                (
                    "reorder_subset".to_string(),
                    CrashPolicy::ReorderSubset { keep_prob_pct: p },
                )
            }
            _ => {
                let frac = rng.gen_range(15..=85);
                (
                    "prefix_cut".to_string(),
                    CrashPolicy::PrefixCut {
                        keep_fraction_pct: frac,
                    },
                )
            }
        }
    }
}

struct BarrierCutPoint {
    freeze_before_flush: Option<u64>,
    frozen_by_barrier: bool,
    durable: DurableSnapshot,
    volatile: Vec<VolatileOp>,
    metrics: StoreMetrics,
    trace_seq_cut: u64,
    acked_op_count: u64,
    in_flight_op: Option<u64>,
    bootstrap_completed: bool,
}

fn truncate_trace_at_seq(base_trace: &[TraceRecord], max_seq: u64) -> Vec<TraceRecord> {
    base_trace
        .iter()
        .filter(|rec| match rec {
            TraceRecord::Header { .. } => true,
            TraceRecord::TargetReady { nbd_trace_seq, .. }
            | TraceRecord::WorkloadAck { nbd_trace_seq, .. }
            | TraceRecord::Writeback { nbd_trace_seq, .. }
            | TraceRecord::FillDisk { nbd_trace_seq, .. }
            | TraceRecord::ReleaseDisk { nbd_trace_seq, .. } => *nbd_trace_seq <= max_seq,
            TraceRecord::NbdEvent { event } => event.seq <= max_seq,
            TraceRecord::PowerCut { .. }
            | TraceRecord::NestedPowerCut { .. }
            | TraceRecord::OracleResult { .. } => false,
        })
        .cloned()
        .collect()
}

/// Week-2 Flagship Engine: **NBD-Barrier CoW Branching + Recursive Nested Recovery Crash Sweep**.
///
/// 1. Executes ONE clean live workload VM with `BlockStore::with_barrier_recording(true)`,
///    capturing exact pre-flush durable+volatile snapshots right before EVERY `NBD_CMD_FLUSH`
///    (plus any trailing unflushed writes right after workload + writeback).
/// 2. Branches multiple crash-amnesia policies (`DropAllUnflushed`, `TornWrite`, `ReorderSubset`,
///    `PrefixCut`) in 0 ms via in-memory CoW, deduplicating by `post_crash_disk_sha256`.
/// 3. When `cfg.nested_crash` is enabled, records EVERY `NBD_CMD_FLUSH` emitted during Recovery VM #1
///    (ext4 journal replay, WAL replay, post-recovery CHECKPOINT) and CoW-branches Crash #2 right
///    before those recovery barriers, verifying Final VM #2 against the original invariant!
pub async fn run_barrier_sweep(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    cfg: SweepConfig,
) -> Result<(SweepSummary, Option<TrialArtifacts>)> {
    validate_target_assets(assets, &cfg.target)?;
    validate_workload_spec(&cfg.workload)?;

    let sweep_start = Instant::now();
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.base_seed);
    let tmp = TempDirGuard::new("sweep")?;
    let nbd_sock = tmp.path().join("nbd-sweep.sock");

    let mut base_trace = Vec::new();
    base_trace.push(TraceRecord::Header {
        schema_version: SCHEMA_VERSION,
        target: cfg.target.clone(),
        workload: cfg.workload.clone(),
        crash: CrashSpec {
            seed: cfg.base_seed,
            policy: CrashPolicy::DropAllUnflushed,
            accel: cfg.accel,
            freeze_before_flush: None,
            fault_schedule: None,
            nested_crash: None,
            fill_disk_after_op: None,
            fill_disk_leave_bytes: None,
            release_disk_before_crash: false,
            fs_type: FsType::Ext4,
        },
        base_disk_sha256: base_disk.sha256().to_string(),
    });

    // Stage 1: Single recording run with NBD pre-flush barrier recording enabled
    // Defer barrier snapshot cloning until after TargetReady unless init barriers are requested
    // (avoids cloning multi-MB durable snapshots during initdb/bootstrap flushes).
    let store = BlockStore::new(base_disk.clone()).with_barrier_recording(cfg.include_init_barriers);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;
    let mut last_trace_len = 0usize;

    let vm_cfg = make_vm_config(assets, &cfg.target, nbd_sock, tmp.path(), cfg.accel, true);
    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };
    let recording_boot_ms = vm.boot_wall_ms();
    let guest_wc = vm.ready_info().write_cache.clone();
    let guest_sv = vm.ready_info().sqlite_version.clone();
    let guest_dv = vm.ready_info().duckdb_version.clone();

    let mount_end_flush_epoch = nbd.with_store(|st| st.flush_epoch());
    let ops = generate_workload_ops(&cfg.workload);
    let cut_at = cfg.workload.crash_after_op.min(ops.len() as u64);
    let mut bootstrap_completed = false;
    let mut ready_flush_epoch = 0u64;
    let mut spans = Vec::with_capacity(cut_at as usize);

    let record_res: Result<()> = async {
        match &cfg.target {
            TargetSpec::Kv { .. } => {
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::SqliteWal {
                db,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
                ..
            } => {
                vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable)
                    .await
                    .context("sweep sqlite_open failed")?;
                bootstrap_completed = *bootstrap_durable;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::DuckdbWal {
                db,
                fsync_mode,
                wal_autocheckpoint_entries,
                bootstrap_durable,
                ..
            } => {
                vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable)
                    .await
                    .context("sweep duckdb_open failed")?;
                bootstrap_completed = *bootstrap_durable;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::GenericPack {
                adapter,
                config_json,
                ..
            } => {
                vm.pack_open(adapter, config_json)
                    .await
                    .context("sweep pack_open failed")?;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
        }

        ready_flush_epoch = nbd.with_store_mut(|st| {
            st.set_barrier_recording(true);
            st.flush_epoch()
        });

        for (idx_zero, (k, v)) in ops.iter().enumerate() {
            let op_idx = (idx_zero as u64) + 1;
            if op_idx > cut_at {
                break;
            }
            let start_epoch = nbd.with_store(|st| st.flush_epoch());
            let delete_key = delete_target_for_op(op_idx, &cfg.target);

            match &cfg.target {
                TargetSpec::Kv { mode } => vm.kv_put(*mode, k, v).await?,
                TargetSpec::SqliteWal {
                    checkpoint_every, ..
                } => {
                    let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.sqlite_put(op_idx, k, v, do_ckpt).await?;
                }
                TargetSpec::DuckdbWal {
                    checkpoint_every, ..
                } => {
                    let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.duckdb_put(op_idx, k, v, delete_key, do_ckpt)
                        .await?;
                }
                TargetSpec::GenericPack { .. } => {
                    vm.pack_step(op_idx, k, v, delete_key).await?;
                }
            }

            let (nbd_trace_seq, nbd_op_seq, end_epoch, nbd_pending_volatile) =
                drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
            spans.push(OpEpochSpan {
                op_idx,
                start_epoch,
                end_epoch,
            });
            base_trace.push(TraceRecord::WorkloadAck {
                op_index: op_idx,
                key: k.clone(),
                value_len: v.len(),
                nbd_trace_seq,
                nbd_op_seq,
                nbd_flush_epoch: end_epoch,
                nbd_pending_volatile,
            });
        }

        if cfg.workload.trigger_writeback {
            let (files_flushed, errors) = vm.trigger_writeback().await?;
            let (nbd_trace_seq, _, _, nbd_pending_volatile) =
                drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
            base_trace.push(TraceRecord::Writeback {
                files_flushed,
                errors,
                nbd_trace_seq,
                nbd_pending_volatile,
            });
        }
        Ok(())
    }
    .await;

    if let Err(e) = record_res {
        let _ = vm.kill_hard().await;
        let _ = nbd.shutdown().await;
        return Err(e);
    }

    // Snapshot barriers & trailing unflushed writes BEFORE clean shutdown/umount!
    let (
        recorded_barriers,
        trailing_durable,
        trailing_volatile,
        recording_metrics,
        trailing_trace_seq,
    ) = nbd.with_store_mut(|st| {
        (
            st.take_barriers(),
            st.durable_snapshot().clone(),
            st.volatile_ops().to_vec(),
            st.metrics(),
            st.trace_seq(),
        )
    });
    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    let barriers_captured = recorded_barriers.len();
    let recording_flushes = recording_metrics.flushes;

    // Stage 2: Assemble deterministic barrier cut points + trailing volatile cut
    let mut cuts: Vec<BarrierCutPoint> = Vec::new();
    for b in recorded_barriers {
        if b.volatile_before_flush.is_empty() {
            continue;
        }
        if b.flush_epoch_after <= mount_end_flush_epoch {
            continue;
        }
        if !cfg.include_init_barriers && b.flush_epoch_after <= ready_flush_epoch {
            continue;
        }
        let (acked_op_count, in_flight_op, boot_done) = map_barrier_to_workload_state(
            b.flush_epoch_after,
            ready_flush_epoch,
            bootstrap_completed,
            &spans,
        );
        cuts.push(BarrierCutPoint {
            freeze_before_flush: Some(b.flush_epoch_after),
            frozen_by_barrier: true,
            durable: b.durable_before_flush,
            volatile: b.volatile_before_flush,
            metrics: b.metrics_before_flush,
            trace_seq_cut: b.trace_seq_before_flush,
            acked_op_count,
            in_flight_op,
            bootstrap_completed: boot_done,
        });
    }

    // ALWAYS include the post-workload cut whenever any ops were acknowledged (or bootstrap ran),
    // even if `trailing_volatile` is empty (e.g., `--no-writeback` or target wrote to `:memory:`/`/tmp`!),
    // preventing silent 0/0 false-negative sweeps!
    let trailing_volatile_tested = !trailing_volatile.is_empty() || cut_at > 0 || bootstrap_completed;
    if trailing_volatile_tested {
        cuts.push(BarrierCutPoint {
            freeze_before_flush: None,
            frozen_by_barrier: false,
            durable: trailing_durable,
            volatile: trailing_volatile,
            metrics: recording_metrics.clone(),
            trace_seq_cut: trailing_trace_seq,
            acked_op_count: cut_at,
            in_flight_op: None,
            bootstrap_completed,
        });
    }

    let barriers_tested = cuts.iter().filter(|c| c.frozen_by_barrier).count();
    let branches = cfg.branches_per_barrier.max(1);
    let max_jobs = cfg.jobs.clamp(1, 16);

    // Key dedup on (post_crash_disk_sha256, acked_op_count, in_flight_op, bootstrap_completed)
    // so an earlier cut with a weaker durability oracle NEVER skips a later stricter cut!
    let mut seen_single_shas: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut seen_nested_shas: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut unique_crashed_disks_tested = 0usize;
    let mut nested_recovery_barriers_captured = 0usize;
    let mut nested_crashes_tested = 0usize;
    let mut passed_states = 0usize;
    let mut failed_states = 0usize;
    let mut deduped_snapshots_skipped = 0usize;
    let mut policy_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_failure: Option<TrialArtifacts> = None;
    let mut first_bug_seed_path: Option<String> = None;
    let mut seed_seq = 0u64;
    let effective_nested_ckpt = cfg.nested_recovery_checkpoint
        || matches!(
            cfg.target,
            TargetSpec::DuckdbWal {
                verify_checkpoint: true,
                ..
            }
        );

    struct PlannedSingleTask {
        task_idx: usize,
        cut_idx: usize,
        pname: String,
        policy: CrashPolicy,
        crash_seed: u64,
        outcome: CrashOutcome,
        acknowledged: BTreeMap<String, String>,
        deleted: BTreeSet<String>,
        in_flight: Option<InFlightTx>,
        expected_db_exists: bool,
    }

    // Stage 3a: Pre-plan ALL unique single-crash recovery tasks sequentially so RNG & dedup are
    // 100% deterministic regardless of `--jobs` concurrency!
    let mut single_tasks: Vec<PlannedSingleTask> = Vec::new();
    for (cut_idx, cut) in cuts.iter().enumerate() {
        let (acknowledged, deleted) = reconstruct_expected_state(
            &cfg.target,
            &cfg.workload,
            cut.acked_op_count,
            cut.bootstrap_completed,
        );
        let in_flight = reconstruct_in_flight(&cfg.target, &cfg.workload, cut.in_flight_op);
        let expected_db_exists = cut.bootstrap_completed || cut.acked_op_count > 0;

        let cut_branches = if cut.volatile.is_empty() { 1 } else { branches };
        for b_idx in 0..cut_branches {
            seed_seq += 1;
            let (pname, policy) = if cut.volatile.is_empty() {
                ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed)
            } else {
                pick_sweep_policy(&mut rng, b_idx, cfg.torn_4k_only)
            };
            let crash_seed = cfg.base_seed.wrapping_add(seed_seq * 104729 + 17);
            let outcome = apply_crash(&cut.durable, &cut.volatile, &policy, crash_seed);

            let single_key = (
                outcome.post_crash_disk_sha256.clone(),
                cut.acked_op_count,
                cut.in_flight_op,
                cut.bootstrap_completed,
            );
            if !seen_single_shas.insert(single_key) {
                deduped_snapshots_skipped += 1;
                continue;
            }
            let task_idx = single_tasks.len();
            single_tasks.push(PlannedSingleTask {
                task_idx,
                cut_idx,
                pname,
                policy,
                crash_seed,
                outcome,
                acknowledged: acknowledged.clone(),
                deleted: deleted.clone(),
                in_flight: in_flight.clone(),
                expected_db_exists,
            });
        }
    }

    // Stage 3b: Execute single-crash recovery VMs via bounded parallel KVM pool (Semaphore(max_jobs))
    struct SingleOutcome {
        task_idx: usize,
        verdict: OracleVerdict,
        recovered: BTreeMap<String, String>,
        boot2_ms: u64,
        wall_ms: u64,
        rec_barriers: Vec<PreFlushBarrier>,
    }

    let sem = Arc::new(Semaphore::new(max_jobs));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut single_results: Vec<SingleOutcome> = Vec::with_capacity(single_tasks.len());

    if max_jobs == 1 {
        for task in &single_tasks {
            if cfg.stop_on_first_failure && stop_flag.load(Ordering::Relaxed) {
                break;
            }
            let v_start = Instant::now();
            let (verdict, recovered, boot2_ms, rec_barriers, _rec_metrics) =
                verify_snapshot_recovery_inner(
                    assets,
                    &cfg.target,
                    cfg.accel,
                    task.outcome.snapshot.clone(),
                    &task.acknowledged,
                    &task.deleted,
                    task.in_flight.as_ref(),
                    task.expected_db_exists,
                    cfg.nested_crash,
                    false,
                    cfg.nested_crash && cfg.nested_recovery_checkpoint,
                    false,
                )
                .await?;
            if !verdict.passed && cfg.stop_on_first_failure {
                stop_flag.store(true, Ordering::Relaxed);
            }
            single_results.push(SingleOutcome {
                task_idx: task.task_idx,
                verdict,
                recovered,
                boot2_ms,
                wall_ms: v_start.elapsed().as_millis() as u64,
                rec_barriers,
            });
        }
    } else {
        // Deterministic gap-free parallel pool: check `stop_flag` ONLY before spawning so
        // indices `0..m-1` always finish without gaps (`first_failure` and counts are bit-identical
        // to `--jobs 1`!), and always `join_set.shutdown().await` on error so zero VMs/tempdirs leak!
        let mut join_set: JoinSet<Result<SingleOutcome>> = JoinSet::new();
        let mut first_err: Option<anyhow::Error> = None;
        for task in &single_tasks {
            while let Some(res) = join_set.try_join_next() {
                match res {
                    Ok(Ok(out)) => single_results.push(out),
                    Ok(Err(e)) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(je) => {
                        if first_err.is_none() {
                            first_err = Some(anyhow::anyhow!("recovery worker panicked: {je}"));
                        }
                    }
                }
            }
            if first_err.is_some()
                || (cfg.stop_on_first_failure && stop_flag.load(Ordering::Relaxed))
            {
                break;
            }
            let permit = Arc::clone(&sem).acquire_owned().await?;
            if first_err.is_some()
                || (cfg.stop_on_first_failure && stop_flag.load(Ordering::Relaxed))
            {
                drop(permit);
                break;
            }
            let assets_c = assets.clone();
            let target_c = cfg.target.clone();
            let accel = cfg.accel;
            let snap_c = task.outcome.snapshot.clone();
            let ack_c = task.acknowledged.clone();
            let del_c = task.deleted.clone();
            let inf_c = task.in_flight.clone();
            let exp_db = task.expected_db_exists;
            let record_b = cfg.nested_crash;
            let force_ckpt = cfg.nested_crash && cfg.nested_recovery_checkpoint;
            let stop_on_fail = cfg.stop_on_first_failure;
            let stop_c = Arc::clone(&stop_flag);
            let task_idx = task.task_idx;

            join_set.spawn(async move {
                let _permit = permit;
                let v_start = Instant::now();
                let (verdict, recovered, boot2_ms, rec_barriers, _rec_metrics) =
                    verify_snapshot_recovery_inner(
                        &assets_c,
                        &target_c,
                        accel,
                        snap_c,
                        &ack_c,
                        &del_c,
                        inf_c.as_ref(),
                        exp_db,
                        record_b,
                        false,
                        force_ckpt,
                        false,
                    )
                    .await?;
                if !verdict.passed && stop_on_fail {
                    stop_c.store(true, Ordering::Relaxed);
                }
                Ok(SingleOutcome {
                    task_idx,
                    verdict,
                    recovered,
                    boot2_ms,
                    wall_ms: v_start.elapsed().as_millis() as u64,
                    rec_barriers,
                })
            });
        }
        if let Some(err) = first_err {
            join_set.shutdown().await;
            return Err(err);
        }
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(out)) => single_results.push(out),
                Ok(Err(e)) => {
                    join_set.shutdown().await;
                    return Err(e);
                }
                Err(je) => {
                    join_set.shutdown().await;
                    return Err(anyhow::anyhow!("recovery worker panicked: {je}"));
                }
            }
        }
        single_results.sort_by_key(|r| r.task_idx);
    }

    // Process single-crash results in exact deterministic `task_idx` order and plan nested crash tasks
    struct PlannedNestedTask {
        nested_idx: usize,
        task_idx: usize,
        boot2_ms: u64,
        rb: PreFlushBarrier,
        n_pname: String,
        n_policy: CrashPolicy,
        n_seed: u64,
        n_outcome: CrashOutcome,
    }
    let mut nested_tasks: Vec<PlannedNestedTask> = Vec::new();

    for res in single_results {
        let task = &single_tasks[res.task_idx];
        let cut = &cuts[task.cut_idx];
        unique_crashed_disks_tested += 1;
        *policy_counts.entry(task.pname.clone()).or_default() += 1;

        if !res.verdict.passed {
            failed_states += 1;
            if first_failure.is_none() {
                let crash_spec = CrashSpec {
                    seed: task.crash_seed,
                    policy: task.policy.clone(),
                    accel: cfg.accel,
                    freeze_before_flush: cut.freeze_before_flush,
                    fault_schedule: None,
                    nested_crash: None,
                    fill_disk_after_op: None,
                    fill_disk_leave_bytes: None,
                    release_disk_before_crash: false,
            fs_type: FsType::Ext4,
                };
                let cut_trace = truncate_trace_at_seq(&base_trace, cut.trace_seq_cut);
                let art = TrialArtifacts::assemble_from_outcome(
                    cfg.target.clone(),
                    cfg.workload.clone(),
                    crash_spec,
                    recording_boot_ms,
                    res.boot2_ms,
                    res.wall_ms,
                    guest_wc.clone(),
                    guest_sv.clone(),
                    guest_dv.clone(),
                    cut.metrics.clone(),
                    cut.durable.clone(),
                    cut.volatile.clone(),
                    task.outcome.clone(),
                    None,
                    task.acknowledged.clone(),
                    task.deleted.clone(),
                    task.in_flight.clone(),
                    cut.in_flight_op,
                    cut.acked_op_count,
                    cut.bootstrap_completed,
                    cut.frozen_by_barrier,
                    res.verdict,
                    res.recovered,
                    cut_trace,
                    None,
                )?;
                if let Some(out_dir) = &cfg.output_dir {
                    fs::create_dir_all(out_dir)?;
                    let sp = out_dir.join("bug.seed");
                    art.write_bug_seed(&sp, true)?;
                    art.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                    first_bug_seed_path = Some(sp.display().to_string());
                }
                first_failure = Some(art);
                if cfg.stop_on_first_failure {
                    break;
                }
            }
            continue;
        }

        passed_states += 1;

        if cfg.nested_crash {
            let non_empty_rec: Vec<&PreFlushBarrier> = res
                .rec_barriers
                .iter()
                .filter(|rb| !rb.volatile_before_flush.is_empty())
                .collect();
            nested_recovery_barriers_captured += non_empty_rec.len();

            let chosen_idxs =
                select_evenly_spaced_indices(non_empty_rec.len(), cfg.max_nested_barriers_per_cut);
            for (n_i, r_idx) in chosen_idxs.into_iter().enumerate() {
                let rb = non_empty_rec[r_idx].clone();
                seed_seq += 1;
                let (n_pname, n_policy) = pick_sweep_policy(&mut rng, n_i, cfg.torn_4k_only);
                let n_seed = cfg.base_seed.wrapping_add(seed_seq * 224737 + 31);
                let n_outcome = apply_crash(
                    &rb.durable_before_flush,
                    &rb.volatile_before_flush,
                    &n_policy,
                    n_seed,
                );
                let nested_key = (
                    n_outcome.post_crash_disk_sha256.clone(),
                    cut.acked_op_count,
                    cut.in_flight_op,
                    cut.bootstrap_completed,
                );
                if !seen_nested_shas.insert(nested_key) {
                    deduped_snapshots_skipped += 1;
                    continue;
                }
                let nested_idx = nested_tasks.len();
                nested_tasks.push(PlannedNestedTask {
                    nested_idx,
                    task_idx: res.task_idx,
                    boot2_ms: res.boot2_ms,
                    rb,
                    n_pname,
                    n_policy,
                    n_seed,
                    n_outcome,
                });
            }
        }
    }

    // Stage 3c: Execute Recursive Nested Recovery Verification VMs via the SAME bounded KVM pool!
    if !(cfg.stop_on_first_failure && first_failure.is_some()) && !nested_tasks.is_empty() {
        struct NestedOutcome {
            nested_idx: usize,
            verdict: OracleVerdict,
            recovered: BTreeMap<String, String>,
            boot3_ms: u64,
            wall_ms: u64,
        }

        let stop_nested = Arc::new(AtomicBool::new(false));
        let mut nested_results: Vec<NestedOutcome> = Vec::with_capacity(nested_tasks.len());

        if max_jobs == 1 {
            for nt in &nested_tasks {
                if cfg.stop_on_first_failure && stop_nested.load(Ordering::Relaxed) {
                    break;
                }
                let task = &single_tasks[nt.task_idx];
                let nv_start = Instant::now();
                let (verdict, recovered, boot3_ms) = verify_snapshot_recovery(
                    assets,
                    &cfg.target,
                    cfg.accel,
                    nt.n_outcome.snapshot.clone(),
                    &task.acknowledged,
                    &task.deleted,
                    task.in_flight.as_ref(),
                    task.expected_db_exists,
                )
                .await?;
                if !verdict.passed && cfg.stop_on_first_failure {
                    stop_nested.store(true, Ordering::Relaxed);
                }
                nested_results.push(NestedOutcome {
                    nested_idx: nt.nested_idx,
                    verdict,
                    recovered,
                    boot3_ms,
                    wall_ms: nv_start.elapsed().as_millis() as u64,
                });
            }
        } else {
            let mut join_set: JoinSet<Result<NestedOutcome>> = JoinSet::new();
            let mut first_err: Option<anyhow::Error> = None;
            for nt in &nested_tasks {
                while let Some(res) = join_set.try_join_next() {
                    match res {
                        Ok(Ok(out)) => nested_results.push(out),
                        Ok(Err(e)) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                        Err(je) => {
                            if first_err.is_none() {
                                first_err =
                                    Some(anyhow::anyhow!("nested recovery worker panicked: {je}"));
                            }
                        }
                    }
                }
                if first_err.is_some()
                    || (cfg.stop_on_first_failure && stop_nested.load(Ordering::Relaxed))
                {
                    break;
                }
                let permit = Arc::clone(&sem).acquire_owned().await?;
                if first_err.is_some()
                    || (cfg.stop_on_first_failure && stop_nested.load(Ordering::Relaxed))
                {
                    drop(permit);
                    break;
                }
                let task = &single_tasks[nt.task_idx];
                let assets_c = assets.clone();
                let target_c = cfg.target.clone();
                let accel = cfg.accel;
                let snap_c = nt.n_outcome.snapshot.clone();
                let ack_c = task.acknowledged.clone();
                let del_c = task.deleted.clone();
                let inf_c = task.in_flight.clone();
                let exp_db = task.expected_db_exists;
                let stop_on_fail = cfg.stop_on_first_failure;
                let stop_c = Arc::clone(&stop_nested);
                let nested_idx = nt.nested_idx;

                join_set.spawn(async move {
                    let _permit = permit;
                    let nv_start = Instant::now();
                    let (verdict, recovered, boot3_ms) = verify_snapshot_recovery(
                        &assets_c,
                        &target_c,
                        accel,
                        snap_c,
                        &ack_c,
                        &del_c,
                        inf_c.as_ref(),
                        exp_db,
                    )
                    .await?;
                    if !verdict.passed && stop_on_fail {
                        stop_c.store(true, Ordering::Relaxed);
                    }
                    Ok(NestedOutcome {
                        nested_idx,
                        verdict,
                        recovered,
                        boot3_ms,
                        wall_ms: nv_start.elapsed().as_millis() as u64,
                    })
                });
            }
            if let Some(err) = first_err {
                join_set.shutdown().await;
                return Err(err);
            }
            while let Some(res) = join_set.join_next().await {
                match res {
                    Ok(Ok(out)) => nested_results.push(out),
                    Ok(Err(e)) => {
                        join_set.shutdown().await;
                        return Err(e);
                    }
                    Err(je) => {
                        join_set.shutdown().await;
                        return Err(anyhow::anyhow!("nested recovery worker panicked: {je}"));
                    }
                }
            }
            nested_results.sort_by_key(|r| r.nested_idx);
        }

        for nres in nested_results {
            let nt = &nested_tasks[nres.nested_idx];
            let task = &single_tasks[nt.task_idx];
            let cut = &cuts[task.cut_idx];
            nested_crashes_tested += 1;
            *policy_counts
                .entry(format!("nested:{}", nt.n_pname))
                .or_default() += 1;

            if nres.verdict.passed {
                passed_states += 1;
            } else {
                failed_states += 1;
                if first_failure.is_none() {
                    let nested_spec = NestedCrashSpec {
                        recovery_flush: nt.rb.flush_epoch_after,
                        policy: nt.n_policy.clone(),
                        seed: nt.n_seed,
                        run_recovery_checkpoint: effective_nested_ckpt,
                    };
                    let nested_sum = NestedCrashSummary {
                        recovery_flush_target: nt.rb.flush_epoch_after,
                        frozen_by_barrier: true,
                        recovery_boot_ms: nt.boot2_ms,
                        flushes_observed: nt.rb.metrics_before_flush.flushes,
                        volatile_ops_total: nt.n_outcome.volatile_ops_total,
                        volatile_ops_kept: nt.n_outcome.volatile_ops_kept,
                        volatile_ops_dropped: nt.n_outcome.volatile_ops_dropped,
                        volatile_ops_torn: nt.n_outcome.volatile_ops_torn,
                        post_nested_disk_sha256: nt.n_outcome.post_crash_disk_sha256.clone(),
                    };
                    let crash_spec = CrashSpec {
                        seed: task.crash_seed,
                        policy: task.policy.clone(),
                        accel: cfg.accel,
                        freeze_before_flush: cut.freeze_before_flush,
                        fault_schedule: None,
                        nested_crash: Some(nested_spec),
                        fill_disk_after_op: None,
                        fill_disk_leave_bytes: None,
                        release_disk_before_crash: false,
            fs_type: FsType::Ext4,
                    };
                    let cut_trace = truncate_trace_at_seq(&base_trace, cut.trace_seq_cut);
                    let art = TrialArtifacts::assemble_from_outcome(
                        cfg.target.clone(),
                        cfg.workload.clone(),
                        crash_spec,
                        recording_boot_ms,
                        nres.boot3_ms,
                        nres.wall_ms,
                        guest_wc.clone(),
                        guest_sv.clone(),
                        guest_dv.clone(),
                        cut.metrics.clone(),
                        cut.durable.clone(),
                        cut.volatile.clone(),
                        task.outcome.clone(),
                        Some((nt.n_outcome.clone(), nested_sum)),
                        task.acknowledged.clone(),
                        task.deleted.clone(),
                        task.in_flight.clone(),
                        cut.in_flight_op,
                        cut.acked_op_count,
                        cut.bootstrap_completed,
                        cut.frozen_by_barrier,
                        nres.verdict,
                        nres.recovered,
                        cut_trace,
                        None,
                    )?;
                    if let Some(out_dir) = &cfg.output_dir {
                        fs::create_dir_all(out_dir)?;
                        let sp = out_dir.join("bug.seed");
                        art.write_bug_seed(&sp, true)?;
                        art.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                        first_bug_seed_path = Some(sp.display().to_string());
                    }
                    first_failure = Some(art);
                    if cfg.stop_on_first_failure {
                        break;
                    }
                }
            }
        }
    }

    if (cut_at > 0 || bootstrap_completed) && (passed_states + failed_states == 0) {
        bail!("barrier sweep evaluated 0 recovery states for a non-empty workload (cut_at={cut_at}, bootstrap_completed={bootstrap_completed})");
    }

    let sweep_wall_ms = sweep_start.elapsed().as_millis() as u64;
    let first_viols = first_failure
        .as_ref()
        .map(|a| a.report.verdict.violations.clone())
        .unwrap_or_default();
    let (sweep_verdict, _) = TrialVerdict::finalize(
        cfg.target.short_name(),
        cfg.accel,
        FsType::Ext4,
        sweep_wall_ms,
        Some("sweep".to_string()),
        first_viols,
        None,
        CoverageProof {
            ops_attempted: cfg.workload.crash_after_op,
            ops_committed: cut_at + u64::from(bootstrap_completed),
            nbd_writes_workload: recording_metrics.writes,
            barriers_captured,
            barriers_evaluated: barriers_tested,
            barriers_dropped: recording_metrics.barriers_dropped,
            volatile_bytes_evicted: recording_metrics.volatile_bytes_evicted,
            trace_events_dropped: recording_metrics.trace_events_dropped,
            crash_states_evaluated: passed_states + failed_states,
            crash_states_failed: failed_states,
            ..Default::default()
        },
        &CoverageRequirements {
            min_committed_ops: 1,
            require_nbd_writes: false,
            require_crash_states_evaluated: true,
            ..Default::default()
        },
        ArtifactPaths {
            bug_seed: first_bug_seed_path.clone(),
            ..Default::default()
        },
        None,
    );

    let summary = SweepSummary {
        schema_version: SCHEMA_VERSION,
        target: cfg.target,
        workload: cfg.workload,
        recording_boot_ms,
        recording_flushes,
        barriers_captured,
        barriers_tested,
        trailing_volatile_tested,
        unique_crashed_disks_tested,
        nested_recovery_barriers_captured,
        nested_crashes_tested,
        passed_states,
        failed_states,
        deduped_snapshots_skipped,
        policy_counts,
        total_wall_ms: sweep_wall_ms,
        first_bug_seed_path,
        trial_verdict: Some(sweep_verdict),
    };

    Ok((summary, first_failure))
}

#[derive(Debug, Clone)]
pub struct GuidedSearchConfig {
    pub target: TargetSpec,
    pub accel: VmAccel,
    pub workload: WorkloadSpec,
    pub base_seed: u64,
    pub budget: usize,
    pub torn_4k_only: bool,
    pub stop_on_first_failure: bool,
    pub output_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuidedSearchReport {
    pub schema_version: u32,
    pub target: TargetSpec,
    pub barriers_analyzed: usize,
    pub inplace_multipage_barriers: usize,
    pub candidates_evaluated: usize,
    pub passed_states: usize,
    pub failed_states: usize,
    pub boots_to_first_bug: Option<usize>,
    pub total_wall_ms: u64,
    pub search_summary: nemesis_search::SearchSummary,
    pub first_bug_seed_path: Option<String>,
    /// Canonical sealed v2 verdict (`RC-B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

/// Week-3 Layer-3 UCB1 Guided Fault Optimizer (`nemesis search`):
/// Records one workload trace, classifies every `PreFlushBarrier` by structural risk
/// (`InPlaceMultiPage` > `InPlaceSmall` > `FreshMultiPage` > `FreshSmall`), and schedules
/// candidate crash-amnesia probes via `Ucb1Scheduler` so high-yield corruption bugs surface
/// in a fraction of the recovery boots required by uniform random/linear sweeps.
pub async fn run_guided_search(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    cfg: GuidedSearchConfig,
) -> Result<(GuidedSearchReport, Option<TrialArtifacts>)> {
    use nemesis_search::{
        analyze_barrier, prior_for_disk_arm, BarrierClass, DiskFaultArm, FaultFamily,
        Ucb1Scheduler,
    };

    validate_target_assets(assets, &cfg.target)?;
    validate_workload_spec(&cfg.workload)?;

    let start = Instant::now();
    let tmp = TempDirGuard::new("search")?;
    let nbd_sock = tmp.path().join("nbd-search.sock");

    let mut base_trace = Vec::new();
    base_trace.push(TraceRecord::Header {
        schema_version: SCHEMA_VERSION,
        target: cfg.target.clone(),
        workload: cfg.workload.clone(),
        crash: CrashSpec {
            seed: cfg.base_seed,
            policy: CrashPolicy::DropAllUnflushed,
            accel: cfg.accel,
            freeze_before_flush: None,
            fault_schedule: None,
            nested_crash: None,
            fill_disk_after_op: None,
            fill_disk_leave_bytes: None,
            release_disk_before_crash: false,
            fs_type: FsType::Ext4,
        },
        base_disk_sha256: base_disk.sha256().to_string(),
    });

    // Stage 1: Record workload barriers once (defer barrier snapshot cloning until after TargetReady)
    let store = BlockStore::new(base_disk.clone()).with_barrier_recording(false);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;
    let mut last_trace_len = 0usize;

    let vm_cfg = make_vm_config(assets, &cfg.target, nbd_sock, tmp.path(), cfg.accel, true);
    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };
    let recording_boot_ms = vm.boot_wall_ms();
    let guest_wc = vm.ready_info().write_cache.clone();
    let guest_sv = vm.ready_info().sqlite_version.clone();
    let guest_dv = vm.ready_info().duckdb_version.clone();
    let mount_end_flush_epoch = nbd.with_store(|st| st.flush_epoch());

    let ops = generate_workload_ops(&cfg.workload);
    let cut_at = cfg.workload.crash_after_op.min(ops.len() as u64);
    let mut bootstrap_completed = false;
    let mut ready_flush_epoch = 0u64;
    let mut spans = Vec::with_capacity(cut_at as usize);

    let record_res: Result<()> = async {
        match &cfg.target {
            TargetSpec::Kv { .. } => {
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::SqliteWal {
                db,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
                ..
            } => {
                vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable)
                    .await?;
                bootstrap_completed = *bootstrap_durable;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::DuckdbWal {
                db,
                fsync_mode,
                wal_autocheckpoint_entries,
                bootstrap_durable,
                ..
            } => {
                vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable)
                    .await?;
                bootstrap_completed = *bootstrap_durable;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::GenericPack {
                adapter,
                config_json,
                ..
            } => {
                vm.pack_open(adapter, config_json).await?;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
        }

        ready_flush_epoch = nbd.with_store_mut(|st| {
            st.set_barrier_recording(true);
            st.flush_epoch()
        });

        for (idx_zero, (k, v)) in ops.iter().enumerate() {
            let op_idx = (idx_zero as u64) + 1;
            if op_idx > cut_at {
                break;
            }
            let start_epoch = nbd.with_store(|st| st.flush_epoch());
            let delete_key = delete_target_for_op(op_idx, &cfg.target);
            match &cfg.target {
                TargetSpec::Kv { mode } => vm.kv_put(*mode, k, v).await?,
                TargetSpec::SqliteWal {
                    checkpoint_every, ..
                } => {
                    let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.sqlite_put(op_idx, k, v, do_ckpt).await?;
                }
                TargetSpec::DuckdbWal {
                    checkpoint_every, ..
                } => {
                    let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.duckdb_put(op_idx, k, v, delete_key, do_ckpt).await?;
                }
                TargetSpec::GenericPack { .. } => vm.pack_step(op_idx, k, v, delete_key).await?,
            }
            let (nbd_trace_seq, nbd_op_seq, end_epoch, nbd_pending_volatile) =
                drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
            spans.push(OpEpochSpan {
                op_idx,
                start_epoch,
                end_epoch,
            });
            base_trace.push(TraceRecord::WorkloadAck {
                op_index: op_idx,
                key: k.clone(),
                value_len: v.len(),
                nbd_trace_seq,
                nbd_op_seq,
                nbd_flush_epoch: end_epoch,
                nbd_pending_volatile,
            });
        }
        if cfg.workload.trigger_writeback {
            let (files_flushed, errors) = vm.trigger_writeback().await?;
            let (nbd_trace_seq, _, _, nbd_pending_volatile) =
                drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
            base_trace.push(TraceRecord::Writeback {
                files_flushed,
                errors,
                nbd_trace_seq,
                nbd_pending_volatile,
            });
        }
        Ok(())
    }
    .await;

    if let Err(e) = record_res {
        let _ = vm.kill_hard().await;
        let _ = nbd.shutdown().await;
        return Err(e);
    }

    let (recorded_barriers, trailing_dur, trailing_vol, trailing_metrics, trailing_seq) =
        nbd.with_store_mut(|st| {
            (
                st.take_barriers(),
                st.durable_snapshot().clone(),
                st.volatile_ops().to_vec(),
                st.metrics(),
                st.trace_seq(),
            )
        });
    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    // Stage 2: Extract structural features & group candidate cuts by `BarrierClass`
    let mut cuts: Vec<(BarrierCutPoint, nemesis_search::BarrierFeatures)> = Vec::new();
    for b in recorded_barriers {
        if b.volatile_before_flush.is_empty()
            || b.flush_epoch_after <= mount_end_flush_epoch
            || b.flush_epoch_after <= ready_flush_epoch
        {
            continue;
        }
        let feat = analyze_barrier(&b);
        let (acked, inflight, boot_done) = map_barrier_to_workload_state(
            b.flush_epoch_after,
            ready_flush_epoch,
            bootstrap_completed,
            &spans,
        );
        cuts.push((
            BarrierCutPoint {
                freeze_before_flush: Some(b.flush_epoch_after),
                frozen_by_barrier: true,
                durable: b.durable_before_flush,
                volatile: b.volatile_before_flush,
                metrics: b.metrics_before_flush,
                trace_seq_cut: b.trace_seq_before_flush,
                acked_op_count: acked,
                in_flight_op: inflight,
                bootstrap_completed: boot_done,
            },
            feat,
        ));
    }
    // ALWAYS append the final post-workload cut whenever ops were acked (or bootstrap ran),
    // even when `trailing_vol` is empty (`--no-writeback` or target wrote to `:memory:`/`/tmp`!).
    if !trailing_vol.is_empty() || cut_at > 0 || bootstrap_completed {
        let synth = PreFlushBarrier {
            flush_epoch_after: trailing_metrics.flushes + 1,
            durable_before_flush: trailing_dur.clone(),
            volatile_before_flush: trailing_vol.clone(),
            metrics_before_flush: trailing_metrics.clone(),
            trace_seq_before_flush: trailing_seq,
            is_fua: false,
        };
        let feat = analyze_barrier(&synth);
        cuts.push((
            BarrierCutPoint {
                freeze_before_flush: None,
                frozen_by_barrier: false,
                durable: trailing_dur,
                volatile: trailing_vol,
                metrics: trailing_metrics.clone(),
                trace_seq_cut: trailing_seq,
                acked_op_count: cut_at,
                in_flight_op: None,
                bootstrap_completed,
            },
            feat,
        ));
    }

    // Sort highest-prior cuts first within each BarrierClass (largest in-place overwrites first!)
    let mut class_queues: BTreeMap<BarrierClass, Vec<usize>> = BTreeMap::new();
    for (idx, (_, feat)) in cuts.iter().enumerate() {
        class_queues.entry(feat.class).or_default().push(idx);
    }
    for idxs in class_queues.values_mut() {
        idxs.sort_by(|&a, &b| {
            cuts[b]
                .1
                .prior_score
                .total_cmp(&cuts[a].1.prior_score)
                .then_with(|| cuts[b].1.max_write_bytes.cmp(&cuts[a].1.max_write_bytes))
                .then_with(|| a.cmp(&b))
        });
    }

    let families: Vec<FaultFamily> = if cfg.torn_4k_only {
        vec![
            FaultFamily::Torn4kHead,
            FaultFamily::Torn4kTail,
            FaultFamily::Torn4kPrefix,
            FaultFamily::DropAll,
            FaultFamily::Reorder,
        ]
    } else {
        vec![
            FaultFamily::Torn4kHead,
            FaultFamily::Torn4kTail,
            FaultFamily::Torn4kPrefix,
            FaultFamily::DropAll,
            FaultFamily::Reorder,
            FaultFamily::Torn512,
        ]
    };

    let mut arm_priors = Vec::new();
    let mut arm_cursor: BTreeMap<DiskFaultArm, usize> = BTreeMap::new();
    for (&class, q) in &class_queues {
        if q.is_empty() {
            continue;
        }
        for &ff in &families {
            // Exclude zero-fault Torn4k* families on single-page (`Small`) barriers!
            if !ff.is_applicable_to(class) {
                continue;
            }
            let arm = DiskFaultArm {
                barrier_class: class,
                fault_family: ff,
            };
            arm_priors.push((arm, prior_for_disk_arm(class, ff)));
            arm_cursor.insert(arm, 0);
        }
    }

    let mut sched = Ucb1Scheduler::new(arm_priors, 1.414);
    let mut seen_keys: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut evaluated = 0usize;
    let mut passed_states = 0usize;
    let mut failed_states = 0usize;
    let mut boots_to_first_bug: Option<usize> = None;
    let mut first_failure: Option<TrialArtifacts> = None;
    let mut first_bug_seed_path: Option<String> = None;
    let mut step_seq = 0u64;

    // Stage 3: UCB1-guided probe loop up to `cfg.budget`
    while evaluated < cfg.budget {
        let available: Vec<DiskFaultArm> = arm_cursor
            .iter()
            .filter_map(|(&arm, &cur)| {
                let qlen = class_queues.get(&arm.barrier_class).map(|v| v.len()).unwrap_or(0);
                if cur < qlen { Some(arm) } else { None }
            })
            .collect();
        let Some(arm) = sched.select(Some(&available)) else {
            break;
        };
        let cur = arm_cursor.get_mut(&arm).unwrap();
        let cut_idx = class_queues[&arm.barrier_class][*cur];
        *cur += 1;

        let (cut, feat) = &cuts[cut_idx];
        step_seq += 1;
        let crash_seed = cfg.base_seed.wrapping_add(step_seq * 104729 + 19);
        let policy = arm.fault_family.to_policy(crash_seed);
        let outcome = apply_crash(&cut.durable, &cut.volatile, &policy, crash_seed);

        let key = (
            outcome.post_crash_disk_sha256.clone(),
            cut.acked_op_count,
            cut.in_flight_op,
            cut.bootstrap_completed,
        );
        if !seen_keys.insert(key) {
            sched.observe_dedup(&arm);
            continue;
        }

        let (acknowledged, deleted) = reconstruct_expected_state(
            &cfg.target,
            &cfg.workload,
            cut.acked_op_count,
            cut.bootstrap_completed,
        );
        let in_flight = reconstruct_in_flight(&cfg.target, &cfg.workload, cut.in_flight_op);
        let expected_db_exists = cut.bootstrap_completed || cut.acked_op_count > 0;

        let v_start = Instant::now();
        let (verdict, recovered, boot2_ms, _rec_b, _rec_metrics) = verify_snapshot_recovery_inner(
            assets,
            &cfg.target,
            cfg.accel,
            outcome.snapshot.clone(),
            &acknowledged,
            &deleted,
            in_flight.as_ref(),
            expected_db_exists,
            false,
            false,
            false,
            false,
        )
        .await?;

        evaluated += 1;
        // Use purely deterministic crash-outcome structural features (never jbd2-timer-dependent
        // recovery flush counts!) so UCB1 exploration rewards stay deterministic across runs.
        let faulted_ops = (outcome.volatile_ops_dropped + outcome.volatile_ops_torn) as u64;
        let novelty_hash = feat.extent_hash
            ^ ((arm.fault_family as u64).wrapping_mul(0x517cc1b727220a95))
            ^ (faulted_ops.wrapping_mul(0x9e3779b97f4a7c15));
        let bug = !verdict.passed;
        sched.observe(&arm, novelty_hash, faulted_ops, bug);

        if bug {
            failed_states += 1;
            if first_failure.is_none() {
                boots_to_first_bug = Some(evaluated);
                let crash_spec = CrashSpec {
                    seed: crash_seed,
                    policy,
                    accel: cfg.accel,
                    freeze_before_flush: cut.freeze_before_flush,
                    fault_schedule: None,
                    nested_crash: None,
                    fill_disk_after_op: None,
                    fill_disk_leave_bytes: None,
                    release_disk_before_crash: false,
            fs_type: FsType::Ext4,
                };
                let cut_trace = truncate_trace_at_seq(&base_trace, cut.trace_seq_cut);
                let art = TrialArtifacts::assemble_from_outcome(
                    cfg.target.clone(),
                    cfg.workload.clone(),
                    crash_spec,
                    recording_boot_ms,
                    boot2_ms,
                    v_start.elapsed().as_millis() as u64,
                    guest_wc.clone(),
                    guest_sv.clone(),
                    guest_dv.clone(),
                    cut.metrics.clone(),
                    cut.durable.clone(),
                    cut.volatile.clone(),
                    outcome,
                    None,
                    acknowledged,
                    deleted,
                    in_flight,
                    cut.in_flight_op,
                    cut.acked_op_count,
                    cut.bootstrap_completed,
                    cut.frozen_by_barrier,
                    verdict,
                    recovered,
                    cut_trace,
                    None,
                )?;
                if let Some(out_dir) = &cfg.output_dir {
                    fs::create_dir_all(out_dir)?;
                    let sp = out_dir.join("bug.seed");
                    art.write_bug_seed(&sp, true)?;
                    art.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                    first_bug_seed_path = Some(sp.display().to_string());
                }
                first_failure = Some(art);
                if cfg.stop_on_first_failure {
                    break;
                }
            }
        } else {
            passed_states += 1;
        }
    }

    if (cut_at > 0 || bootstrap_completed) && evaluated == 0 {
        bail!("guided search evaluated 0 recovery states for a non-empty workload (cut_at={cut_at}, bootstrap_completed={bootstrap_completed})");
    }

    let inplace_multipage_barriers = cuts
        .iter()
        .filter(|(_, f)| f.class == BarrierClass::InPlaceMultiPage)
        .count();

    let search_wall_ms = start.elapsed().as_millis() as u64;
    let first_viols = first_failure
        .as_ref()
        .map(|a| a.report.verdict.violations.clone())
        .unwrap_or_default();
    let (search_verdict, _) = TrialVerdict::finalize(
        cfg.target.short_name(),
        cfg.accel,
        FsType::Ext4,
        search_wall_ms,
        Some("guided_search".to_string()),
        first_viols,
        None,
        CoverageProof {
            ops_attempted: cfg.workload.crash_after_op,
            ops_committed: cut_at + u64::from(bootstrap_completed),
            nbd_writes_workload: trailing_metrics.writes,
            barriers_captured: cuts.len(),
            barriers_evaluated: evaluated,
            barriers_dropped: trailing_metrics.barriers_dropped,
            volatile_bytes_evicted: trailing_metrics.volatile_bytes_evicted,
            trace_events_dropped: trailing_metrics.trace_events_dropped,
            crash_states_evaluated: evaluated,
            crash_states_failed: failed_states,
            ..Default::default()
        },
        &CoverageRequirements {
            min_committed_ops: 1,
            require_nbd_writes: false,
            require_crash_states_evaluated: true,
            ..Default::default()
        },
        ArtifactPaths {
            bug_seed: first_bug_seed_path.clone(),
            ..Default::default()
        },
        None,
    );

    let report = GuidedSearchReport {
        schema_version: SCHEMA_VERSION,
        target: cfg.target,
        barriers_analyzed: cuts.len(),
        inplace_multipage_barriers,
        candidates_evaluated: evaluated,
        passed_states,
        failed_states,
        boots_to_first_bug,
        total_wall_ms: search_wall_ms,
        search_summary: sched.summary(),
        first_bug_seed_path,
        trial_verdict: Some(search_verdict),
    };

    Ok((report, first_failure))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrier_to_workload_mapping_is_exact_across_all_edge_cases() {
        // ready_flush_epoch = 4; op1=(4,5), op2=(5,5) [no flush], op3=(5,7) [2 flushes], bg flush #8, op4=(8,9)
        let spans = vec![
            OpEpochSpan { op_idx: 1, start_epoch: 4, end_epoch: 5 },
            OpEpochSpan { op_idx: 2, start_epoch: 5, end_epoch: 5 },
            OpEpochSpan { op_idx: 3, start_epoch: 5, end_epoch: 7 },
            OpEpochSpan { op_idx: 4, start_epoch: 8, end_epoch: 9 },
        ];

        // During init/bootstrap (E <= 4): 0 acked, no inflight, bootstrap not completed
        assert_eq!(map_barrier_to_workload_state(3, 4, true, &spans), (0, None, false));
        assert_eq!(map_barrier_to_workload_state(4, 4, true, &spans), (0, None, false));

        // E = 5: op1 in-flight (4 < 5 <= 5), 0 acked, bootstrap completed
        assert_eq!(map_barrier_to_workload_state(5, 4, true, &spans), (0, Some(1), true));

        // E = 6: op1 & op2 acked (end_epoch=5 < 6), op3 in-flight (5 < 6 <= 7)
        assert_eq!(map_barrier_to_workload_state(6, 4, true, &spans), (2, Some(3), true));

        // E = 7: op1 & op2 acked, op3 STILL in-flight (second flush of op3!)
        assert_eq!(map_barrier_to_workload_state(7, 4, true, &spans), (2, Some(3), true));

        // E = 8: background flush between op3 and op4 -> op1..3 acked, NO op in-flight!
        assert_eq!(map_barrier_to_workload_state(8, 4, true, &spans), (3, None, true));

        // E = 9: op4 in-flight
        assert_eq!(map_barrier_to_workload_state(9, 4, true, &spans), (3, Some(4), true));

        // E = 10: post-workload flush -> all 4 acked, no op in-flight
        assert_eq!(map_barrier_to_workload_state(10, 4, true, &spans), (4, None, true));
    }

    #[test]
    fn evenly_spaced_index_selection_hits_both_endpoints() {
        assert_eq!(select_evenly_spaced_indices(0, 3), Vec::<usize>::new());
        assert_eq!(select_evenly_spaced_indices(2, 3), vec![0, 1]);
        assert_eq!(select_evenly_spaced_indices(5, 1), vec![4]);
        assert_eq!(select_evenly_spaced_indices(5, 2), vec![0, 4]);
        assert_eq!(select_evenly_spaced_indices(5, 3), vec![0, 2, 4]);
        assert_eq!(select_evenly_spaced_indices(10, 4), vec![0, 3, 6, 9]);
    }

    #[test]
    fn reconstruct_expected_state_tracks_mixed_deletes_deterministically() {
        let target = TargetSpec::DuckdbWal {
            db: "test.duckdb".into(),
            fsync_mode: "STANDARD".into(),
            wal_autocheckpoint_entries: 0,
            checkpoint_every: 0,
            bootstrap_durable: false,
            mix_deletes: true,
            verify_checkpoint: false,
        };
        let wl = WorkloadSpec {
            workload_seed: 1,
            total_ops: 6,
            crash_after_op: 6,
            value_bytes: 32,
            trigger_writeback: true,
        };
        // op3 deletes k0001; op6 deletes k0004
        let (ack, del) = reconstruct_expected_state(&target, &wl, 6, false);
        assert_eq!(ack.len(), 4);
        assert!(!ack.contains_key("k0001"));
        assert!(!ack.contains_key("k0004"));
        assert!(ack.contains_key("k0002"));
        assert!(ack.contains_key("k0003"));
        assert!(ack.contains_key("k0005"));
        assert!(ack.contains_key("k0006"));
        assert!(del.contains("k0001"));
        assert!(del.contains("k0004"));
    }

    #[test]
    fn fault_error_classification_separates_enospc_eio_and_corruption() {
        let corrupt = anyhow::anyhow!("IO Error: Checksum mismatch in WAL block");
        assert!(!is_enospc_error(&corrupt));
        assert!(!is_eio_or_ro_error(&corrupt));
        assert!(!is_expected_fault_error(&corrupt, 1, true));

        let fileio = anyhow::anyhow!("fileio subsystem invariant violated");
        assert!(!is_eio_or_ro_error(&fileio));

        let sqlite_full = anyhow::anyhow!("SQLITE_FULL: database or disk is full");
        assert!(is_enospc_error(&sqlite_full));
        assert!(is_expected_fault_error(&sqlite_full, 0, true));
        assert!(!is_expected_fault_error(&sqlite_full, 0, false));

        let lmdb_full = anyhow::anyhow!("MDB_MAP_FULL (os error 28)");
        assert!(is_enospc_error(&lmdb_full));

        let eio = anyhow::anyhow!("fsync failed: EIO (Input/output error)");
        assert!(is_eio_or_ro_error(&eio));
        assert!(!is_enospc_error(&eio));
        assert!(!is_expected_fault_error(&eio, 0, true));
        assert!(is_expected_fault_error(&eio, 1, false));
    }

    #[test]
    fn bug_seed_denies_unknown_fields_and_validates_invariants() {
        let bad_typo = r#"{
            "schema_version": 1,
            "nemesis_version": "0.1.0",
            "target": {"kind": "kv", "mode": "full_fsync"},
            "workload": {"workload_seed": 1, "total_ops": 4, "crash_after_op": 4, "value_bytes": 32},
            "crash": {"seed": 1, "policy": {"mode": "drop_all_unflushed"}, "accel": "kvm", "fill_disk_at_op": 2},
            "acknowledged_count": 4,
            "expected_failure": {"violation_kinds": [], "missing_key_count": 0, "mismatched_key_count": 0, "integrity_ok": true, "mount_ok": true, "digest_sha256": "00"},
            "nbd_summary": {"base_disk_sha256": "00", "pre_crash_durable_sha256": "00", "post_crash_disk_sha256": "00", "writes": 0, "fua_writes": 0, "flushes": 0, "volatile_ops_total": 0, "volatile_ops_kept": 0, "volatile_ops_dropped": 0, "volatile_ops_torn": 0, "dirty_sectors_post_crash": 0}
        }"#;
        assert!(serde_json::from_str::<BugSeed>(bad_typo).is_err());

        let wl = WorkloadSpec {
            workload_seed: 1,
            total_ops: 4,
            crash_after_op: 4,
            value_bytes: 32,
            trigger_writeback: true,
        };
        let orphan_release = CrashSpec {
            seed: 1,
            policy: CrashPolicy::DropAllUnflushed,
            accel: VmAccel::Kvm,
            freeze_before_flush: None,
            fault_schedule: None,
            nested_crash: None,
            fill_disk_after_op: None,
            fill_disk_leave_bytes: None,
            release_disk_before_crash: true,
            fs_type: FsType::Ext4,
        };
        assert!(orphan_release.validate(&wl).is_err());

        let oob_fill = CrashSpec {
            fill_disk_after_op: Some(4),
            release_disk_before_crash: false,
            fs_type: FsType::Ext4,
            ..orphan_release
        };
        assert!(oob_fill.validate(&wl).is_err());
    }
}
