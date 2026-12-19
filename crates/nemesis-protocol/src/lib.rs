use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Monotonic control-channel wire version asserted strictly at VM boot.
pub const PROTOCOL_VERSION: u32 = 9;

/// Linux `FS_IOC_FIEMAP` extent flags mirrored for cross-crate host/guest forensics.
pub const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
pub const FIEMAP_EXTENT_UNKNOWN: u32 = 0x0000_0002;
pub const FIEMAP_EXTENT_DELALLOC: u32 = 0x0000_0004;
pub const FIEMAP_EXTENT_ENCODED: u32 = 0x0000_0008;
pub const FIEMAP_EXTENT_NOT_ALIGNED: u32 = 0x0000_0100;
pub const FIEMAP_EXTENT_DATA_INLINE: u32 = 0x0000_0200;
pub const FIEMAP_EXTENT_UNWRITTEN: u32 = 0x0000_0800;
pub const FIEMAP_EXTENT_SHARED: u32 = 0x0000_2000;

/// Bitmask of `FIEMAP_EXTENT_*` flags indicating an extent has NO valid aligned physical block offset.
pub const FIEMAP_EXTENT_UNMAPPED_MASK: u32 = FIEMAP_EXTENT_UNKNOWN
    | FIEMAP_EXTENT_DELALLOC
    | FIEMAP_EXTENT_ENCODED
    | FIEMAP_EXTENT_NOT_ALIGNED
    | FIEMAP_EXTENT_DATA_INLINE;

/// Ordering fence executed inside the guest before acknowledging an `OpMarker`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerFence {
    /// Zero guest disk I/O; relies on prior synchronous RPC completion.
    None,
    /// Poll `/sys/block/<dev>/inflight` until `writes == 0` (bounded 250ms, zero disk I/O).
    #[default]
    QuiesceInflight,
    /// Run `sync_file_range(WAIT_BEFORE|WRITE|WAIT_AFTER)` on `/mnt/data` (NO `fsync`/`FLUSH`) + `QuiesceInflight`.
    DrainDataWriteback,
}

/// Filesystem-agnostic mount/error health telemetry (`ext4` and `xfs`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsHealthInfo {
    #[serde(default = "default_fs_type_str")]
    pub fs_type: String,
    #[serde(default)]
    pub remounted_ro: bool,
    #[serde(default)]
    pub fs_shutdown: bool,
    #[serde(default)]
    pub fs_errors_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn default_fs_type_str() -> String {
    "ext4".to_string()
}

impl FsHealthInfo {
    pub fn ext4(remounted_ro: bool, errors_count: u64) -> Self {
        Self {
            fs_type: "ext4".to_string(),
            remounted_ro,
            fs_shutdown: remounted_ro,
            fs_errors_count: errors_count,
            detail: None,
        }
    }

    pub fn degraded_reason(&self, allowed_baseline: u64) -> Option<String> {
        if self.remounted_ro || self.fs_shutdown || self.fs_errors_count > allowed_baseline {
            let mut msg = format!(
                "{} filesystem degraded (remounted_ro={}, fs_shutdown={}, errors_count={}, baseline={})",
                self.fs_type,
                self.remounted_ro,
                self.fs_shutdown,
                self.fs_errors_count,
                allowed_baseline
            );
            if let Some(d) = &self.detail {
                if !d.is_empty() {
                    msg.push_str(": ");
                    msg.push_str(d);
                }
            }
            Some(msg)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileExtent {
    pub logical_offset: u64,
    pub physical_offset: u64,
    pub length: u64,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vfs_all_zero: Option<bool>,
}

impl FileExtent {
    /// Single source of truth: true iff this extent has a real, sector-aligned physical block mapping
    /// (excludes `DELALLOC`, `UNKNOWN`, `DATA_INLINE`, `NOT_ALIGNED`, `ENCODED`, and zero-length extents).
    pub fn is_physically_mapped(&self) -> bool {
        self.length > 0 && (self.flags & FIEMAP_EXTENT_UNMAPPED_MASK) == 0
    }

    /// Physical byte offset if and only if [`Self::is_physically_mapped`] holds.
    pub fn physical_offset_mapped(&self) -> Option<u64> {
        self.is_physically_mapped().then_some(self.physical_offset)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileExtentMap {
    pub rel_path: String,
    pub size_bytes: u64,
    pub extents: Vec<FileExtent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
pub enum KvSyncMode {
    NaiveNoFsync,
    NoDirFsync,
    FullFsync,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    #[serde(flatten)]
    pub payload: GuestRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    #[serde(flatten)]
    pub payload: GuestResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum GuestRequest {
    Ping,
    KvPut {
        mode: KvSyncMode,
        key: String,
        value: String,
    },
    KvReadAll,
    SqliteOpen {
        db: String,
        journal_mode: String,
        synchronous: String,
        #[serde(default = "default_wal_autocheckpoint")]
        wal_autocheckpoint: i64,
        #[serde(default)]
        bootstrap_durable: bool,
    },
    SqlitePut {
        seq: u64,
        key: String,
        value: String,
        #[serde(default)]
        checkpoint: bool,
    },
    SqliteVerify {
        db: String,
        #[serde(default)]
        integrity_only: bool,
    },
    DuckdbOpen {
        db: String,
        /// "STANDARD", "FULL", or "NONE"
        fsync_mode: String,
        #[serde(default)]
        wal_autocheckpoint_entries: u64,
        #[serde(default)]
        bootstrap_durable: bool,
    },
    DuckdbPut {
        seq: u64,
        key: String,
        value: String,
        /// Optional key to delete within the same transaction (stresses ART index + delete bitmaps).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delete_key: Option<String>,
        #[serde(default)]
        checkpoint: bool,
    },
    DuckdbVerify {
        db: String,
        /// If true, run CHECKPOINT after recovery scan to exercise post-recovery checkpointing too.
        #[serde(default)]
        run_checkpoint: bool,
        /// Optional fsync_mode ("STANDARD" | "FULL" | "NONE") applied before recovery CHECKPOINT.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fsync_mode: Option<String>,
    },
    /// Open a persistent user/OSS target adapter inside `/mnt/tools/<adapter>`.
    PackOpen {
        adapter: String,
        #[serde(default)]
        config_json: String,
    },
    /// Execute a single deterministic KV/transaction step on the open `GenericPack` adapter.
    PackStep {
        seq: u64,
        key: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delete_key: Option<String>,
    },
    /// Run a fresh one-shot recovery + integrity verifier inside `/mnt/tools/<adapter> verify`.
    PackVerify {
        adapter: String,
        #[serde(default)]
        config_json: String,
    },
    Exec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Fsck {
        /// Optional block device path; defaults to active `/dev/<block_name>` inside the guest.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
    },
    /// Start a long-lived unmodified service binary (or sidecar) in its own process group.
    ServiceStart {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ready_tcp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ready_http_path: Option<String>,
        #[serde(default = "default_service_ready_timeout_ms")]
        ready_timeout_ms: u64,
    },
    /// Start an OCI container from an attached read-only EROFS block disk (`nemesis-c0..c3`)
    /// inside an isolated `CLONE_NEWNS | CLONE_NEWPID` overlayfs + bind-mounted NBD `/mnt/data` sandbox.
    ContainerStart {
        spec: ContainerSpec,
    },
    /// Execute a short-lived command inside a running container's mount & PID namespace (e.g. `pg_isready`).
    ContainerExec {
        name: String,
        argv: Vec<String>,
        #[serde(default = "default_client_op_timeout_ms")]
        timeout_ms: u64,
    },
    /// Stop all running managed services and containers cleanly (SIGTERM -> SIGKILL).
    ServiceStop,
    /// Execute a concurrent client operation on a bounded worker slot (`0..8`) without blocking `ctl`.
    /// `adapter = "@http"` invokes the built-in zero-dep HTTP/1.1 client; otherwise spawns `/mnt/tools/<adapter> client`.
    ClientOp {
        worker_id: u8,
        adapter: String,
        op_json: String,
        #[serde(default = "default_client_op_timeout_ms")]
        timeout_ms: u64,
    },
    /// Query live filesystem health (`ext4` / `xfs`) on `/mnt/data` (and `/mnt/data2` if mounted).
    FsHealth,
    /// Host-driven causal operation boundary marker with bounded in-flight block quiescing.
    OpMarker {
        marker_id: String,
        #[serde(default)]
        fence: MarkerFence,
    },
    /// Read-only `FS_IOC_FIEMAP` scan (`fm_flags = 0`) over `/mnt/data` for extent attribution & search.
    FiemapScan {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_path: Option<String>,
        #[serde(default = "default_fiemap_max_files")]
        max_files: usize,
        #[serde(default)]
        probe_unwritten_zeros: bool,
    },
    /// Allocate `/mnt/data/.nemesis-enospc-filler` leaving `leave_bytes` free on the data filesystem
    /// to inject true Linux `-ENOSPC` without triggering read-only remounts.
    FillDisk {
        leave_bytes: u64,
    },
    /// Remove `/mnt/data/.nemesis-enospc-filler` and durably sync `/mnt/data` to restore free disk space.
    ReleaseDisk,
    /// Push dirty OS page-cache file blocks to /dev/vda via sync_file_range (NO fsync/FLUSH).
    TriggerWriteback,
    Shutdown,
}

fn default_wal_autocheckpoint() -> i64 {
    4
}

fn default_service_ready_timeout_ms() -> u64 {
    10_000
}

fn default_client_op_timeout_ms() -> u64 {
    4_000
}

fn default_upper_tmpfs_mb() -> u32 {
    128
}

fn default_container_ready_timeout_ms() -> u64 {
    25_000
}

fn default_fiemap_max_files() -> usize {
    512
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerVolumeMount {
    /// Subdirectory under `/mnt/data` backing this container volume on the tortured NBD ext4 disk.
    pub host_subdir: String,
    /// Absolute mount path inside the container rootfs (e.g. `/var/lib/postgresql`, `/app/data`).
    pub container_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerSpec {
    pub name: String,
    /// Block disk slot name reported in `ReadyInfo.container_disks` (e.g. `"c0"`, `"c1"`).
    pub disk_slot: String,
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub volume_mounts: Vec<ContainerVolumeMount>,
    #[serde(default)]
    pub pod_hosts: Vec<String>,
    #[serde(default = "default_upper_tmpfs_mb")]
    pub upper_tmpfs_mb: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_tcp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_http_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_cmd: Option<Vec<String>>,
    #[serde(default = "default_container_ready_timeout_ms")]
    pub ready_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadyInfo {
    pub protocol_version: u32,
    pub write_cache: String,
    pub mount_ok: bool,
    pub mount_err: Option<String>,
    #[serde(default)]
    pub fs_health: FsHealthInfo,
    #[serde(default)]
    pub tools_mounted: bool,
    #[serde(default)]
    pub data2_mounted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data2_mount_err: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data2_write_cache: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<u8>,
    pub sqlite_version: Option<String>,
    #[serde(default)]
    pub duckdb_version: Option<String>,
    #[serde(default)]
    pub container_disks: BTreeMap<String, String>,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorruptFileEntry {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvVerifyResult {
    pub dir_exists: bool,
    pub integrity_ok: bool,
    pub corrupt_files: Vec<CorruptFileEntry>,
    pub entries: BTreeMap<String, String>,
    #[serde(default)]
    pub fs_health: FsHealthInfo,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteVerifyResult {
    pub db_exists: bool,
    pub db_size_bytes: u64,
    pub wal_exists: bool,
    pub shm_exists: bool,
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub entries: BTreeMap<String, String>,
    #[serde(default)]
    pub fs_health: FsHealthInfo,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuckdbVerifyResult {
    pub db_exists: bool,
    pub db_size_bytes: u64,
    pub wal_exists: bool,
    pub wal_size_bytes: u64,
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub entries: BTreeMap<String, String>,
    #[serde(default)]
    pub fs_health: FsHealthInfo,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackVerifyResult {
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub entries: BTreeMap<String, String>,
    #[serde(default)]
    pub fs_health: FsHealthInfo,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestResponse {
    Ready(ReadyInfo),
    Pong {
        ok: bool,
    },
    Ack {
        ok: bool,
        key: Option<String>,
        seq: Option<u64>,
    },
    KvState(KvVerifyResult),
    SqliteOpened {
        ok: bool,
        journal_mode: String,
        synchronous: String,
    },
    SqliteState(SqliteVerifyResult),
    DuckdbOpened {
        ok: bool,
        fsync_mode: String,
    },
    DuckdbState(DuckdbVerifyResult),
    PackOpened {
        ok: bool,
        info: String,
    },
    PackState(PackVerifyResult),
    ExecResult {
        ok: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    FsckResult {
        ok: bool,
        exit_code: i32,
        output: String,
    },
    ServiceStarted {
        ok: bool,
        pid: u32,
        info: String,
    },
    ServiceStopped {
        ok: bool,
        stopped: usize,
    },
    ContainerExecResult {
        ok: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    ClientOpResult {
        ok: bool,
        timed_out: bool,
        result_json: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    FsHealthState {
        ok: bool,
        health: FsHealthInfo,
    },
    OpMarkerAck {
        ok: bool,
        marker_id: String,
        files_drained: usize,
        inflight_quiesced: bool,
    },
    FiemapResult {
        ok: bool,
        files: Vec<FileExtentMap>,
        truncated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    DiskFillResult {
        ok: bool,
        allocated_bytes: u64,
        avail_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    WritebackDone {
        ok: bool,
        files_flushed: usize,
        errors: Vec<String>,
    },
    Bye {
        ok: bool,
    },
    Error {
        ok: bool,
        error: String,
    },
}
