use crate::oracle::{OracleVerdict, ViolationKind};
use anyhow::{bail, ensure, Result};
use nemesis_nbd::{CrashDecision, CrashPolicy, NbdFaultSchedule, NbdTraceEvent, StoreMetrics};
use nemesis_vm::{KvSyncMode, VmAccel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 3;
pub const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsType {
    #[default]
    Ext4,
    Xfs,
}

impl FsType {
    pub fn is_default(&self) -> bool {
        matches!(self, FsType::Ext4)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FsType::Ext4 => "ext4",
            FsType::Xfs => "xfs",
        }
    }
}

/// Parsed causal workload coordinate from `BarrierAnchor::op_marker_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CausalTarget {
    Init,
    Op(u64),
    AfterOp(u64),
    Tx(usize),
    AfterTx(usize),
    Wh(usize),
    AfterWh(usize),
    Byo(usize),
    AfterByo(usize),
    PostWorkload,
    Other(String),
}

/// Optional semantic barrier anchor (v2) replacing brittle absolute `flush_epoch_after`
/// matching on verify-fix replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BarrierAnchor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_marker_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extent_hash: Option<String>,
}

impl BarrierAnchor {
    pub fn parse_causal_target(&self) -> Option<CausalTarget> {
        let id = self.op_marker_id.as_deref()?;
        Some(parse_op_marker_id(id))
    }
}

pub fn parse_op_marker_id(id: &str) -> CausalTarget {
    if id == "init" || id == "seed" {
        return CausalTarget::Init;
    }
    if id == "post_workload" || id == "post_workload_cut" {
        return CausalTarget::PostWorkload;
    }
    if let Some(rest) = id.strip_prefix("op:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<u64>() {
            return CausalTarget::Op(n);
        }
    }
    if let Some(rest) = id.strip_prefix("after_op:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<u64>() {
            return CausalTarget::AfterOp(n);
        }
    }
    if let Some(rest) = id.strip_prefix("tx:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<usize>() {
            return CausalTarget::Tx(n);
        }
    }
    if let Some(rest) = id.strip_prefix("after_tx:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<usize>() {
            return CausalTarget::AfterTx(n);
        }
    }
    if let Some(rest) = id.strip_prefix("wh:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<usize>() {
            return CausalTarget::Wh(n);
        }
    }
    if let Some(rest) = id.strip_prefix("after_wh:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<usize>() {
            return CausalTarget::AfterWh(n);
        }
    }
    if let Some(rest) = id.strip_prefix("byo_op:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<usize>() {
            return CausalTarget::Byo(n);
        }
    }
    if let Some(rest) = id.strip_prefix("after_byo_op:") {
        if let Ok(n) = rest.split(':').next().unwrap_or("").parse::<usize>() {
            return CausalTarget::AfterByo(n);
        }
    }
    CausalTarget::Other(id.to_string())
}

/// Content-addressed artifact pointer (`RC-A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

fn validate_confined_rel_path(field: &str, p: &str) -> Result<()> {
    ensure!(!p.trim().is_empty(), "{field} cannot be empty");
    let path = std::path::Path::new(p);
    ensure!(
        !path.is_absolute(),
        "{field} must be a relative path (got {p:?})"
    );
    for comp in path.components() {
        ensure!(
            matches!(comp, std::path::Component::Normal(_)),
            "{field} cannot contain traversal or root components (got {p:?})"
        );
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetSpec {
    Kv {
        mode: KvSyncMode,
    },
    SqliteWal {
        #[serde(default = "default_sqlite_db")]
        db: String,
        /// "FULL", "NORMAL", or "OFF"
        synchronous: String,
        #[serde(default = "default_wal_autocheckpoint")]
        wal_autocheckpoint: i64,
        /// Issue an explicit TRUNCATE checkpoint every N ops (0 = rely only on autocheckpoint).
        #[serde(default)]
        checkpoint_every: u64,
        /// Bootstrap the SQLite DB durably under synchronous=FULL before switching to `synchronous`
        /// (models an existing production DB being updated under weaker sync settings).
        #[serde(default)]
        bootstrap_durable: bool,
    },
    DuckdbWal {
        #[serde(default = "default_duckdb_db")]
        db: String,
        /// "STANDARD", "FULL", or "NONE"
        fsync_mode: String,
        #[serde(default)]
        wal_autocheckpoint_entries: u64,
        /// Issue an explicit CHECKPOINT every N ops (0 = rely only on autocheckpoint).
        #[serde(default)]
        checkpoint_every: u64,
        /// Bootstrap the DuckDB database durably under fsync_mode=STANDARD before workload.
        #[serde(default)]
        bootstrap_durable: bool,
        /// Mix deterministic DELETEs into transactions (stresses delete bitmaps, ART index, and atomicity).
        #[serde(default)]
        mix_deletes: bool,
        /// Run CHECKPOINT inside the final recovery verifier after scanning rows.
        #[serde(default)]
        verify_checkpoint: bool,
    },
    /// Pluggable read-only tools-disk target (`nemesis pack` + NDJSON stdio adapter at `/mnt/tools/<adapter>`).
    GenericPack {
        name: String,
        tools_img: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools_sha256: Option<String>,
        #[serde(default = "default_pack_adapter")]
        adapter: String,
        #[serde(default)]
        config_json: String,
        #[serde(default)]
        mix_deletes: bool,
        #[serde(default = "default_pack_memory_mb")]
        memory_mb: u32,
    },
}

fn default_pack_adapter() -> String {
    "bin/nemesis-adapter".to_string()
}

fn default_pack_memory_mb() -> u32 {
    384
}

fn default_sqlite_db() -> String {
    "test.db".to_string()
}

fn default_duckdb_db() -> String {
    "test.duckdb".to_string()
}

fn default_wal_autocheckpoint() -> i64 {
    4
}

impl TargetSpec {
    pub fn short_name(&self) -> String {
        match self {
            TargetSpec::Kv { mode } => format!("kv-{mode:?}").to_lowercase(),
            TargetSpec::SqliteWal { synchronous, .. } => {
                format!("sqlite-wal-{}", synchronous.to_lowercase())
            }
            TargetSpec::DuckdbWal { fsync_mode, .. } => {
                format!("duckdb-wal-{}", fsync_mode.to_lowercase())
            }
            TargetSpec::GenericPack { name, .. } => format!("pack-{name}"),
        }
    }

    pub fn is_duckdb(&self) -> bool {
        matches!(self, TargetSpec::DuckdbWal { .. })
    }

    pub fn has_bootstrap_durable(&self) -> bool {
        matches!(
            self,
            TargetSpec::SqliteWal {
                bootstrap_durable: true,
                ..
            } | TargetSpec::DuckdbWal {
                bootstrap_durable: true,
                ..
            }
        )
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            TargetSpec::Kv { .. } => Ok(()),
            TargetSpec::SqliteWal {
                db, synchronous, ..
            } => {
                validate_confined_rel_path("SqliteWal.db", db)?;
                let upper = synchronous.to_ascii_uppercase();
                ensure!(
                    matches!(upper.as_str(), "FULL" | "NORMAL" | "OFF"),
                    "invalid SqliteWal.synchronous {synchronous:?} (expected FULL, NORMAL, or OFF)"
                );
                Ok(())
            }
            TargetSpec::DuckdbWal { db, fsync_mode, .. } => {
                validate_confined_rel_path("DuckdbWal.db", db)?;
                let upper = fsync_mode.to_ascii_uppercase();
                ensure!(
                    matches!(upper.as_str(), "STANDARD" | "FULL" | "NONE"),
                    "invalid DuckdbWal.fsync_mode {fsync_mode:?} (expected STANDARD, FULL, or NONE)"
                );
                Ok(())
            }
            TargetSpec::GenericPack {
                name,
                tools_img,
                tools_sha256,
                adapter,
                memory_mb,
                ..
            } => {
                ensure!(!name.trim().is_empty(), "GenericPack.name cannot be empty");
                ensure!(
                    !tools_img.trim().is_empty(),
                    "GenericPack.tools_img cannot be empty"
                );
                if let Some(sha) = tools_sha256 {
                    ensure!(
                        is_valid_sha256_hex(sha),
                        "GenericPack.tools_sha256 must be 64 lowercase hex chars (got {sha:?})"
                    );
                }
                validate_confined_rel_path("GenericPack.adapter", adapter)?;
                ensure!(
                    *memory_mb >= 64,
                    "GenericPack.memory_mb must be >= 64 (got {memory_mb})"
                );
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSpec {
    pub workload_seed: u64,
    pub total_ops: u64,
    /// Power cut occurs right after this 1-based acknowledged write op.
    pub crash_after_op: u64,
    /// Value payload size in bytes (larger values cross 4 KiB pages and trigger WAL frames/checkpoints).
    #[serde(default = "default_value_bytes")]
    pub value_bytes: usize,
    /// Push dirty OS page-cache file blocks to /dev/vda via sync_file_range (NO fsync/FLUSH!) before power-cut.
    #[serde(default = "default_true")]
    pub trigger_writeback: bool,
}

fn default_value_bytes() -> usize {
    256
}

fn default_true() -> bool {
    true
}

/// Specification for a nested second power-cut during crash recovery (Crash #2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NestedCrashSpec {
    /// 1-based NBD_CMD_FLUSH index during Recovery VM #1 at which power is yanked a second time.
    pub recovery_flush: u64,
    pub policy: CrashPolicy,
    pub seed: u64,
    /// If true, Recovery VM #1 also runs CHECKPOINT after opening the DB (for DuckDB recovery torture).
    #[serde(default)]
    pub run_recovery_checkpoint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NestedCrashSummary {
    pub recovery_flush_target: u64,
    pub frozen_by_barrier: bool,
    pub recovery_boot_ms: u64,
    pub flushes_observed: u64,
    pub volatile_ops_total: usize,
    pub volatile_ops_kept: usize,
    pub volatile_ops_dropped: usize,
    pub volatile_ops_torn: usize,
    pub post_nested_disk_sha256: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrashSpec {
    pub seed: u64,
    pub policy: CrashPolicy,
    pub accel: VmAccel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_before_flush: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_schedule: Option<NbdFaultSchedule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_crash: Option<NestedCrashSpec>,
    /// Optional 0-based op index after which `/mnt/data` is filled via `fallocate` (`0` = right after target open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill_disk_after_op: Option<u64>,
    /// Free bytes left on `/mnt/data` when `fill_disk_after_op` triggers (default: 4096).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill_disk_leave_bytes: Option<u64>,
    /// If true, unlink the ENOSPC filler file before power-cut/reboot so recovery boots with free space.
    #[serde(default, skip_serializing_if = "is_false")]
    pub release_disk_before_crash: bool,
    /// Data filesystem type (v2 extension slot; defaults to `ext4` for v1 seeds).
    #[serde(default, skip_serializing_if = "FsType::is_default")]
    pub fs_type: FsType,
    /// When true, continue issuing remaining workload ops after a live NBD EIO/ENOSPC fault
    /// (treating the failed op as ambiguous instead of aborting the trial immediately).
    #[serde(default, skip_serializing_if = "is_false")]
    pub continue_after_fault: bool,
    /// Optional guest `CLOCK_REALTIME` step (ms) injected mid-workload during Boot-1 (v0.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_step_ms: Option<i64>,
    /// Optional hypervisor QMP stop/cont VM pause duration (ms) mid-workload during Boot-1 (v0.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_pause_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NbdSummary {
    pub base_disk_sha256: String,
    pub pre_crash_durable_sha256: String,
    pub post_crash_disk_sha256: String,
    pub writes: u64,
    pub fua_writes: u64,
    pub flushes: u64,
    pub volatile_ops_total: usize,
    pub volatile_ops_kept: usize,
    pub volatile_ops_dropped: usize,
    pub volatile_ops_torn: usize,
    pub dirty_sectors_post_crash: usize,
    #[serde(default)]
    pub faults_injected: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureSignature {
    pub violation_kinds: Vec<ViolationKind>,
    pub missing_key_count: usize,
    pub mismatched_key_count: usize,
    pub integrity_ok: bool,
    pub mount_ok: bool,
    pub digest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier_anchor: Option<BarrierAnchor>,
}

/// Self-contained `<5 KB` versioned bug reproducer artifact (`nemesis replay bug.seed`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BugSeed {
    pub schema_version: u32,
    pub nemesis_version: String,
    pub target: TargetSpec,
    pub workload: WorkloadSpec,
    pub crash: CrashSpec,
    /// Number of workload write ops acknowledged before power cut (distinct from bootstrap rows).
    #[serde(default)]
    pub acked_op_count: u64,
    /// Optional 1-based workload op index that was dispatched and interrupted mid-flight by power cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight_op: Option<u64>,
    /// Whether `bootstrap_durable` completed durably before power cut.
    #[serde(default)]
    pub bootstrap_completed: bool,
    /// Total expected durable key count (workload acks union durable bootstrap rows).
    pub acknowledged_count: usize,
    pub expected_failure: FailureSignature,
    pub nbd_summary: NbdSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_disk_patch_file: Option<String>,
    /// 1-based workload op indices that failed during `continue_after_fault` live fault injection
    /// (ambiguous: may or may not have persisted before the fault/crash).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_op_indices: Vec<u64>,
    /// Compact preview of non-KeepAll crash decisions (omitted when CrashPolicy::ExplicitMask already carries them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub highlighted_decisions: Vec<CrashDecision>,
    /// Canonical SHA-256 of the invariant `nemesis.toml` config fields (anti-cheat lock for `verify-fix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    /// Self-integrity SHA-256 over the seed's invariant workload/crash/oracle parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_sha256: Option<String>,
}

impl WorkloadSpec {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.total_ops >= 1, "workload.total_ops must be >= 1");
        ensure!(
            self.crash_after_op >= 1 && self.crash_after_op <= self.total_ops,
            "workload.crash_after_op ({}) must be in 1..={}",
            self.crash_after_op,
            self.total_ops
        );
        ensure!(
            self.value_bytes >= 8,
            "workload.value_bytes ({}) must be >= 8",
            self.value_bytes
        );
        Ok(())
    }
}

impl CrashSpec {
    pub fn validate(&self, workload: &WorkloadSpec) -> Result<()> {
        if self.freeze_before_flush == Some(0) {
            bail!("crash.freeze_before_flush is 1-based and cannot be 0");
        }
        if let Some(fs) = &self.fault_schedule {
            fs.validate()?;
        }
        if let Some(nc) = &self.nested_crash {
            ensure!(
                nc.recovery_flush >= 1,
                "crash.nested_crash.recovery_flush is 1-based and must be >= 1"
            );
        }
        match self.fill_disk_after_op {
            Some(op) => {
                ensure!(
                    op < workload.crash_after_op,
                    "crash.fill_disk_after_op ({op}) must be < workload.crash_after_op ({}) so at least one op executes under ENOSPC",
                    workload.crash_after_op
                );
            }
            None => {
                ensure!(
                    self.fill_disk_leave_bytes.is_none(),
                    "crash.fill_disk_leave_bytes cannot be set without crash.fill_disk_after_op"
                );
                ensure!(
                    !self.release_disk_before_crash,
                    "crash.release_disk_before_crash cannot be true without crash.fill_disk_after_op"
                );
            }
        }
        Ok(())
    }
}

impl BugSeed {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&self.schema_version),
            "unsupported bug.seed schema_version {} (supported {}..={})",
            self.schema_version,
            MIN_SUPPORTED_SCHEMA_VERSION,
            SCHEMA_VERSION
        );
        self.target.validate()?;
        self.workload.validate()?;
        self.crash.validate(&self.workload)?;
        if let Some(expected) = &self.workload_sha256 {
            let actual = self.compute_workload_sha256()?;
            ensure!(
                actual == *expected,
                "WORKLOAD_HASH_MISMATCH: bug.seed invariant workload/crash parameters were modified (expected {expected}, got {actual})"
            );
        } else if self.schema_version >= 2 {
            bail!(
                "WORKLOAD_HASH_MISSING: schema_version >= 2 bug.seed must carry workload_sha256 (anti-tamper guard)"
            );
        }
        Ok(())
    }

    /// Deterministic SHA-256 over ALL verdict-deciding invariant fields of the seed
    /// (excluding mutable `tools_img` path, while pinning `tools_sha256`, `base_disk_sha256`,
    /// `acked_op_count`, `in_flight_op`, `ambiguous_op_indices`, `config_sha256`, `workload`,
    /// `crash`, and `expected_failure`).
    pub fn compute_workload_sha256(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let target_invariant = match &self.target {
            TargetSpec::GenericPack {
                name,
                adapter,
                config_json,
                mix_deletes,
                memory_mb,
                tools_sha256,
                ..
            } => serde_json::json!({
                "kind": "generic_pack",
                "name": name,
                "adapter": adapter,
                "config_json": config_json,
                "mix_deletes": mix_deletes,
                "memory_mb": memory_mb,
                "tools_sha256": tools_sha256,
            }),
            other => serde_json::to_value(other)?,
        };
        let payload = serde_json::json!({
            "target": target_invariant,
            "workload": &self.workload,
            "crash": &self.crash,
            "expected_failure": &self.expected_failure,
            "acked_op_count": self.acked_op_count,
            "in_flight_op": self.in_flight_op,
            "bootstrap_completed": self.bootstrap_completed,
            "ambiguous_op_indices": &self.ambiguous_op_indices,
            "base_disk_sha256": &self.nbd_summary.base_disk_sha256,
            "config_sha256": &self.config_sha256,
        });
        let bytes = serde_json::to_vec(&payload)?;
        let digest = Sha256::digest(&bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }
}

/// Versioned machine-readable result emitted by `nemesis run` / `nemesis replay`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub schema_version: u32,
    pub nemesis_version: String,
    pub target: TargetSpec,
    pub workload: WorkloadSpec,
    pub crash: CrashSpec,
    pub passed: bool,
    pub frozen_by_barrier: bool,
    pub boot1_ms: u64,
    pub boot2_ms: u64,
    pub total_wall_ms: u64,
    pub guest_write_cache: String,
    pub guest_sqlite_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_duckdb_version: Option<String>,
    pub acked_op_count: u64,
    pub acknowledged_count: usize,
    pub recovered_count: usize,
    pub nbd_metrics: StoreMetrics,
    pub nbd_summary: NbdSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_summary: Option<NestedCrashSummary>,
    pub verdict: OracleVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shrink: Option<crate::shrink::ShrinkReport>,
    /// Canonical sealed v2 verdict (`RC-B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<crate::verdict::TrialVerdict>,
}

/// Summary report emitted by `nemesis sweep` (NBD-Barrier CoW Branching + optional Nested Recovery Crashes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepSummary {
    pub schema_version: u32,
    pub target: TargetSpec,
    pub workload: WorkloadSpec,
    pub recording_boot_ms: u64,
    pub recording_flushes: u64,
    pub barriers_captured: usize,
    pub barriers_tested: usize,
    pub trailing_volatile_tested: bool,
    pub unique_crashed_disks_tested: usize,
    pub nested_recovery_barriers_captured: usize,
    pub nested_crashes_tested: usize,
    pub passed_states: usize,
    pub failed_states: usize,
    pub deduped_snapshots_skipped: usize,
    pub policy_counts: BTreeMap<String, usize>,
    pub total_wall_ms: u64,
    pub first_bug_seed_path: Option<String>,
    /// Canonical sealed v2 verdict (`RC-B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<crate::verdict::TrialVerdict>,
}

/// Versioned chronological NDJSON record for `trace.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum TraceRecord {
    Header {
        schema_version: u32,
        target: TargetSpec,
        workload: WorkloadSpec,
        crash: CrashSpec,
        base_disk_sha256: String,
    },
    TargetReady {
        bootstrap_completed: bool,
        nbd_trace_seq: u64,
        nbd_flush_epoch: u64,
    },
    WorkloadAck {
        op_index: u64,
        key: String,
        value_len: usize,
        nbd_trace_seq: u64,
        nbd_op_seq: u64,
        nbd_flush_epoch: u64,
        nbd_pending_volatile: usize,
    },
    Writeback {
        files_flushed: usize,
        errors: Vec<String>,
        nbd_trace_seq: u64,
        nbd_pending_volatile: usize,
    },
    FillDisk {
        after_op: u64,
        leave_bytes: u64,
        allocated_bytes: u64,
        avail_bytes: u64,
        nbd_trace_seq: u64,
    },
    ReleaseDisk {
        avail_bytes: u64,
        nbd_trace_seq: u64,
    },
    OpMarker {
        marker_id: String,
        op_index: Option<u64>,
        quiesced: bool,
    },
    FiemapForensics {
        fs_type: FsType,
        quirk_detected: bool,
        detail: String,
    },
    NbdEvent {
        event: NbdTraceEvent,
    },
    PowerCut {
        acked_ops: u64,
        frozen_by_barrier: bool,
        policy: CrashPolicy,
        pre_crash_durable_sha256: String,
        post_crash_disk_sha256: String,
        volatile_ops_total: usize,
        volatile_ops_kept: usize,
        volatile_ops_dropped: usize,
        volatile_ops_torn: usize,
        decisions: Vec<CrashDecision>,
    },
    NestedPowerCut {
        recovery_flush_target: u64,
        frozen_by_barrier: bool,
        policy: CrashPolicy,
        pre_nested_durable_sha256: String,
        post_nested_disk_sha256: String,
        volatile_ops_total: usize,
        volatile_ops_kept: usize,
        volatile_ops_dropped: usize,
        volatile_ops_torn: usize,
    },
    OracleResult {
        passed: bool,
        acknowledged_count: usize,
        recovered_count: usize,
        failure_signature: Option<FailureSignature>,
        missing_keys: Vec<String>,
        integrity_output: String,
        recovered_sample: BTreeMap<String, String>,
    },
}
