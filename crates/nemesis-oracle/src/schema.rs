use crate::oracle::{OracleVerdict, ViolationKind};
use nemesis_nbd::{CrashDecision, CrashPolicy, NbdFaultSchedule, NbdTraceEvent, StoreMetrics};
use nemesis_vm::{KvSyncMode, VmAccel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct FailureSignature {
    pub violation_kinds: Vec<ViolationKind>,
    pub missing_key_count: usize,
    pub mismatched_key_count: usize,
    pub integrity_ok: bool,
    pub mount_ok: bool,
    pub digest_sha256: String,
}

/// Self-contained `<5 KB` versioned bug reproducer artifact (`nemesis replay bug.seed`).
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Compact preview of non-KeepAll crash decisions (omitted when CrashPolicy::ExplicitMask already carries them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub highlighted_decisions: Vec<CrashDecision>,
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
}

/// Versioned chronological NDJSON record for `trace.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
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
