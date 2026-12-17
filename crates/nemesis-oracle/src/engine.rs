use crate::oracle::{evaluate_oracles, OracleVerdict};
use crate::schema::{
    BugSeed, CrashSpec, NbdSummary, RunReport, TargetSpec, TraceRecord, WorkloadSpec,
    SCHEMA_VERSION,
};
use crate::shrink::ShrinkReport;
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashDecision, CrashOutcome, CrashPolicy,
    DurableSnapshot, NbdServerHandle, NbdServerOptions, OpCrashAction, StoreMetrics, VolatileOp,
};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory guard guaranteeing zero leaked `/tmp/nemesis-*` dirs on `?` error returns.
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> Result<Self> {
        let n = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nemesis-{prefix}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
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

/// Reconstruct the exact expected durable KV state for a given workload + acked_op_count + bootstrap state.
pub fn reconstruct_acknowledged(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    acked_op_count: u64,
    bootstrap_completed: bool,
) -> BTreeMap<String, String> {
    let mut expected = if bootstrap_completed
        && matches!(
            target,
            TargetSpec::SqliteWal {
                bootstrap_durable: true,
                ..
            }
        ) {
        bootstrap_durable_rows()
    } else {
        BTreeMap::new()
    };

    let ops = generate_workload_ops(workload);
    for (idx, (k, v)) in ops.into_iter().enumerate() {
        if ((idx as u64) + 1) > acked_op_count {
            break;
        }
        expected.insert(k, v);
    }
    expected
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
    pub in_flight: Option<(String, String)>,
    pub in_flight_op: Option<u64>,
    pub acked_op_count: u64,
    pub bootstrap_completed: bool,
    pub frozen_by_barrier: bool,
    pub trace_records: Vec<TraceRecord>,
    pub bug_seed: Option<BugSeed>,
    pub exact_disk_patch: Option<CowDiskPatch>,
}

impl TrialArtifacts {
    /// Canonical single builder shared by `run_trial`, CoW branch failures in `run_campaign`, and `apply_shrink`.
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
        nbd_metrics: StoreMetrics,
        pre_crash_durable: DurableSnapshot,
        volatile_ops: Vec<VolatileOp>,
        crash_outcome: CrashOutcome,
        acknowledged: BTreeMap<String, String>,
        in_flight: Option<(String, String)>,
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
        let nbd_summary = NbdSummary {
            base_disk_sha256: base_sha,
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

        // Ensure trace_records ends with the exact PowerCut + OracleResult matching this outcome
        while matches!(
            trace_records.last(),
            Some(TraceRecord::PowerCut { .. } | TraceRecord::OracleResult { .. })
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
            frozen_by_barrier,
            boot1_ms,
            boot2_ms,
            total_wall_ms,
            guest_write_cache,
            guest_sqlite_version,
            acked_op_count,
            acknowledged_count: acknowledged.len(),
            recovered_count: recovered.len(),
            nbd_metrics,
            nbd_summary,
            verdict,
            shrink,
        };

        Ok(Self {
            report,
            pre_crash_durable,
            volatile_ops,
            crash_outcome,
            acknowledged,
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
            self.report.nbd_metrics,
            self.pre_crash_durable,
            self.volatile_ops,
            new_outcome,
            self.acknowledged,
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
pub async fn verify_snapshot_recovery(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    in_flight: Option<&(String, String)>,
    expected_db_exists: bool,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    let tmp = TempDirGuard::new("recover")?;
    let nbd_sock = tmp.path().join("nbd-recover.sock");

    let store = BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot());
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), accel);
    cfg.require_mount_ok = false;

    let mut vm = RunningVm::boot(cfg).await?;
    let boot_ms = vm.boot_wall_ms();
    let ready = vm.ready_info().clone();
    let mount_ok = ready.mount_ok;
    let mount_err = ready.mount_err.clone();

    let (integrity_ok, integrity_output, recovered) = if !mount_ok {
        (false, "mount_failed".to_string(), BTreeMap::new())
    } else if ready.remounted_ro || ready.ext4_errors_count > 0 {
        let msg = format!(
            "ext4 degraded on boot: remounted_ro={} errors_count={}",
            ready.remounted_ro, ready.ext4_errors_count
        );
        (false, msg, BTreeMap::new())
    } else {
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
                if state.remounted_ro {
                    diag.push("ext4 remounted read-only".to_string());
                }
                if state.ext4_errors_count > 0 {
                    diag.push(format!("ext4 errors_count={}", state.ext4_errors_count));
                }
                let ok = state.integrity_ok && diag.is_empty();
                let out = if ok {
                    "ok".to_string()
                } else {
                    diag.join("; ")
                };
                (ok, out, state.entries)
            }
            TargetSpec::SqliteWal { db, .. } => {
                let res = vm.sqlite_verify(db).await?;
                let mut ok = res.integrity_ok && res.error.is_none();
                let mut out = if let Some(err) = res.error {
                    err
                } else {
                    res.integrity_output
                };
                if !res.db_exists && expected_db_exists {
                    ok = false;
                    out = format!("durable database `{db}` disappeared after power cut ({out})");
                }
                (ok, out, res.entries)
            }
        }
    };

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    let verdict = evaluate_oracles(
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        acknowledged,
        in_flight,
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
    };
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, nbd_opts).await?;
    let mut last_trace_len = 0usize;

    // 2. Boot microVM
    let cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), crash.accel);
    let mut vm = RunningVm::boot(cfg).await?;
    let boot1_ms = vm.boot_wall_ms();
    let guest_write_cache = vm.ready_info().write_cache.clone();
    let guest_sqlite_version = vm.ready_info().sqlite_version.clone();

    // 3. Initialize target inside guest (abort cleanly if freeze_before_flush fires during open/bootstrap)
    let mut bootstrap_completed = false;
    let mut acknowledged = BTreeMap::new();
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
            Some(Err(e)) if !nbd.is_frozen() => {
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                return Err(e).context("sqlite_open failed unexpectedly");
            }
            Some(Err(_)) => {}
        }
    }

    // 4. Execute deterministic workload up to crash_after_op
    let ops = generate_workload_ops(&workload);
    let cut_at = workload.crash_after_op.min(ops.len() as u64);
    let mut acked_op_count = 0u64;
    let mut in_flight: Option<(String, String)> = None;
    let mut in_flight_op: Option<u64> = None;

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
                // NBD froze RIGHT BEFORE target NBD_CMD_FLUSH — this op was dispatched in-flight!
                in_flight = Some((k.clone(), v.clone()));
                in_flight_op = Some(op_idx);
                break;
            }
            Some(Ok(())) => {
                acked_op_count = op_idx;
                acknowledged.insert(k.clone(), v.clone());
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
            }
            Some(Err(e)) => {
                if nbd.is_frozen() {
                    in_flight = Some((k.clone(), v.clone()));
                    in_flight_op = Some(op_idx);
                    break;
                }
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                return Err(e).with_context(|| format!("workload op #{op_idx} failed unexpectedly"));
            }
        }
    }

    // Optional background writeback simulation (sync_file_range without fsync/FLUSH) before post-ACK power cut
    if workload.trigger_writeback && !nbd.is_frozen() {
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
            if !nbd.is_frozen() {
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                return Err(e).context("trigger_writeback failed unexpectedly");
            }
        }
    }

    // 5. Simulated sudden AC power loss: freeze NBD FIRST, then SIGKILL QEMU immediately!
    let frozen_by_barrier = nbd.was_frozen_by_barrier();
    nbd.freeze();
    vm.kill_hard().await?;
    let final_store = nbd.shutdown().await?;

    // Drain any final trailing NBD events chronologically
    let final_trace = final_store.trace();
    if final_trace.len() > last_trace_len {
        for ev in &final_trace[last_trace_len..] {
            trace_records.push(TraceRecord::NbdEvent { event: ev.clone() });
        }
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

    // 7. Boot fresh recovery microVM on the crashed disk snapshot & verify invariants
    let expected_db_exists = bootstrap_completed || acked_op_count > 0;
    let (verdict, recovered, boot2_ms) = verify_snapshot_recovery(
        assets,
        &target,
        crash.accel,
        crash_outcome.snapshot.clone(),
        &acknowledged,
        in_flight.as_ref(),
        expected_db_exists,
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
        nbd_metrics,
        pre_crash_durable,
        volatile_ops,
        crash_outcome,
        acknowledged,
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

    if base_disk.sha256() != seed.nbd_summary.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: bug.seed expects {}, local base disk is {} (run `./scripts/build-guest.sh`)",
            seed.nbd_summary.base_disk_sha256,
            base_disk.sha256()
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
                bail!("bug.seed has no `exact_disk_patch_file` sidecar — re-run without --exact-disk");
            };
            let patch_path = seed_path.with_file_name(patch_rel);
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
            let acknowledged = reconstruct_acknowledged(
                &seed.target,
                &seed.workload,
                acked_ops,
                seed.bootstrap_completed,
            );
            let in_flight = seed.in_flight_op.and_then(|op_idx| {
                let ops = generate_workload_ops(&seed.workload);
                ops.into_iter().nth((op_idx as usize).saturating_sub(1))
            });
            let expected_db_exists = seed.bootstrap_completed || acked_ops > 0;

            let (verdict, _rec, _boot_ms) = verify_snapshot_recovery(
                assets,
                &seed.target,
                seed.crash.accel,
                crashed_snap,
                &acknowledged,
                in_flight.as_ref(),
                expected_db_exists,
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
        let inflight = trial.in_flight.clone();
        let inflight_op = trial.in_flight_op;
        let acked_ops = trial.acked_op_count;
        let boot_done = trial.bootstrap_completed;
        let frozen_barrier = trial.frozen_by_barrier;
        let boot1_ms = trial.report.boot1_ms;
        let guest_wc = trial.report.guest_write_cache.clone();
        let guest_sv = trial.report.guest_sqlite_version.clone();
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
                            nbd_metrics.clone(),
                            pre_dur.clone(),
                            vol.clone(),
                            b_outcome,
                            ack.clone(),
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
