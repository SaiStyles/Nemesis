use crate::oracle::{OracleVerdict, ViolationKind};
use nemesis_nbd::{CrashDecision, CrashPolicy, NbdTraceEvent, StoreMetrics};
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
}

fn default_sqlite_db() -> String {
    "test.db".to_string()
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
        }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashSpec {
    pub seed: u64,
    pub policy: CrashPolicy,
    pub accel: VmAccel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_before_flush: Option<u64>,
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
    pub acked_op_count: u64,
    pub acknowledged_count: usize,
    pub recovered_count: usize,
    pub nbd_metrics: StoreMetrics,
    pub nbd_summary: NbdSummary,
    pub verdict: OracleVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shrink: Option<crate::shrink::ShrinkReport>,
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
