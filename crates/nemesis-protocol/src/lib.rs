use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Monotonic control-channel wire version asserted strictly at VM boot.
pub const PROTOCOL_VERSION: u32 = 14;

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
    /// Optional full logical SHA-256 hex digest (populated only when `FiemapScan.include_hashes = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// Optional 16-hex SHA-256 prefix per 4 KiB logical page (capped at 256 pages = 1 MiB).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_hashes: Vec<String>,
    /// True when `include_hashes = true`, `size_bytes > 0`, and every logical byte read is `0x00`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_zero: bool,
    /// True when `include_hashes = true` but hashing was skipped (file > per-file cap, scan budget exhausted, or concurrent truncation).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hash_skipped: bool,
    /// Non-empty when `pread(2)` returned an I/O error (`EIO`/`EUCLEAN`/etc.) while hashing this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_error: Option<String>,
    /// True when `FS_IOC_FIEMAP` stopped at the per-file extent cap (256) before reaching `FIEMAP_EXTENT_LAST`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extents_truncated: bool,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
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
        /// Optional target-scoped Linux `CLONE_NEWTIME` monotonic/boottime clock offset (ms).
        /// Applied strictly to the target process tree (never `nemesis-guest-agent`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        monotonic_offset_ms: Option<i64>,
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
    /// Read-only `FS_IOC_FIEMAP` scan (`fm_flags = 0`) over `/mnt/data` for extent attribution, search & forensic diffing.
    FiemapScan {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_path: Option<String>,
        #[serde(default = "default_fiemap_max_files")]
        max_files: usize,
        #[serde(default)]
        probe_unwritten_zeros: bool,
        /// When true, also compute read-only `pread(2)` full SHA-256 + 4 KiB page hashes + all-zero flag.
        #[serde(default)]
        include_hashes: bool,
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
    /// Execute an arbitrary workload or verifier command inside the guest or a running OCI container,
    /// with optional streaming `NEMESIS_MARKER`/`NEMESIS_RECEIPT` protocol, synchronous `FillDisk`
    /// marker actions, `0o444` RAM tmpfs receipt injection, and `inotify(IN_OPEN)` read verification.
    RunCommand {
        target: CommandExecTarget,
        argv: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ambiguous_content: Option<String>,
        #[serde(default)]
        watch_receipt_read: bool,
        #[serde(default)]
        capture_effects_out: bool,
        #[serde(default)]
        stream_markers: bool,
        /// When true (locked `verify_cmd`), omit candidate `/mnt/tools/lib` from `LD_LIBRARY_PATH`.
        #[serde(default)]
        strip_tools_lib_path: bool,
        #[serde(default)]
        marker_fault_actions: Vec<GuestMarkerAction>,
        #[serde(default = "default_run_command_timeout_ms")]
        timeout_ms: u64,
    },
    /// Host acknowledgement for a synchronous `NEMESIS_MARKER_SYNC` event emitted during `RunCommand`.
    /// One-way control message (guest does not send an RPC response for this request).
    CmdMarkerAck {
        req_id: u64,
        seq: u64,
    },
    /// Start one or more declarative loopback HTTP/1.1 + SSE chaos mock servers inside the guest.
    MockStart {
        specs: Vec<MockServerSpec>,
        #[serde(default)]
        seed_effects: Vec<MockEffectRecord>,
    },
    /// Drain (or snapshot) metadata-only recorded external side effects from guest mock servers.
    MockDrain {
        #[serde(default)]
        reset: bool,
    },
    /// Stop all running guest loopback mock servers cleanly.
    MockStop,
    /// Set guest `CLOCK_REALTIME` to an explicit Unix timestamp (clamped to `[2000-01-01, 2100-01-01]`).
    ClockSet {
        unix_sec: i64,
        #[serde(default)]
        unix_nsec: u32,
    },
    /// Shift guest `CLOCK_REALTIME` forward or backward by `delta_ms` milliseconds.
    ClockStep {
        delta_ms: i64,
    },
    /// Freeze or thaw a target cgroup v2 subtree (`/sys/fs/cgroup/target/<name>`) atomically without signals.
    ProcessFreeze {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        frozen: bool,
        #[serde(default = "default_freeze_max_duration_ms")]
        max_duration_ms: u64,
    },
    /// Throttle CPU bandwidth of a target cgroup v2 subtree via `cpu.max` (`None` restores `"max"`).
    CpuThrottle {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quota_pct: Option<u8>,
        #[serde(default = "default_cpu_period_us")]
        period_us: u32,
    },
    /// Apply or clear guest cgroup v2 memory pressure (`memory.high`) or OOM limits (`memory.max`, `memory.oom.group`).
    /// Relative limits are computed from unreclaimable `memory.stat` (`anon + shmem + slab_unreclaimable + pagetables`),
    /// NEVER raw `memory.current` (which includes reclaimable page cache).
    MemoryLimit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        high_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relative_unreclaimable_pct: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headroom_bytes: Option<u64>,
        #[serde(default)]
        oom_group: bool,
        #[serde(default)]
        clear: bool,
    },
    /// Read live guest cgroup v2 memory counters, unreclaimable footprint, OOM events, and PSI stall total.
    MemoryStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// Synchronously drain any buffered property JSONL lines from `/run/nemesis/props.jsonl`.
    DrainProperties {
        #[serde(default)]
        reset: bool,
    },
    /// Read live SanCov shared-memory bitmap (`/run/nemesis/cov.shm`) and zero-recompile eBPF
    /// `raw_syscalls/sys_exit` errno transitions.
    ReadCoverage {
        #[serde(default)]
        reset: bool,
    },
    /// Mix deterministic seed bytes into the guest kernel CRNG (`RNDADDENTROPY` + `RNDRESEEDCRNG`)
    /// so `MAP_PRIVATE` CoW sibling VM forks never wake with cloned kernel/vDSO `getrandom` state.
    ReseedRng {
        seed_bytes: Vec<u8>,
    },
    /// Temporarily demote a deterministic subset of target cgroup thread IDs to `SCHED_IDLE`
    /// for `duration_ms` (and restore them to `SCHED_OTHER`) to perturb multi-thread interleavings.
    ProcessJitter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        duration_ms: u64,
        seed: u64,
    },
    Shutdown,
}

fn default_freeze_max_duration_ms() -> u64 {
    30_000
}

fn default_cpu_period_us() -> u32 {
    100_000
}

fn default_run_command_timeout_ms() -> u64 {
    60_000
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
    /// When true (`oneshot = true` OCI targets), PID-1 `mini_init` keeps the overlayfs + `/mnt/data`
    /// mounts alive on signal wait without launching `argv` (supports distroless/scratch images).
    #[serde(default)]
    pub idle_init: bool,
    /// Optional target-scoped Linux `CLONE_NEWTIME` monotonic/boottime clock offset (ms).
    /// Applied strictly to the container process tree (never `nemesis-guest-agent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monotonic_offset_ms: Option<i64>,
}

/// Execution target for [`GuestRequest::RunCommand`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandExecTarget {
    Guest,
    Container { name: String },
}

/// Synchronous guest-side fault action triggered inline on a 0-based `NEMESIS_MARKER` ordinal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestMarkerAction {
    FillDiskAtOrdinal { ordinal: usize, leave_bytes: u64 },
}

/// Streaming protocol event emitted by [`GuestRequest::RunCommand`] over `nemesis.ctl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CmdStreamEventKind {
    Marker {
        marker_id: String,
        sync: bool,
    },
    Receipt {
        receipt_id: String,
        payload: String,
    },
    Ambiguous {
        receipt_id: String,
        payload: String,
    },
    MarkerActionResult {
        ordinal: usize,
        ok: bool,
        allocated_bytes: u64,
        avail_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Synchronous happens-before notification emitted exclusively by the guest loopback mock server
    /// (never parseable from workload stdout).
    MockEffect {
        mock: String,
        seq: u64,
    },
}

/// 1-based match count predicate for declarative [`MockRuleSpec`] matching.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MockCallMatcher {
    #[default]
    All,
    First,
    Nth { n: u64 },
    Every { n: u64 },
    Range { start: u64, end: u64 },
}

impl MockCallMatcher {
    pub fn matches(&self, count_1based: u64) -> bool {
        match *self {
            MockCallMatcher::All => true,
            MockCallMatcher::First => count_1based == 1,
            MockCallMatcher::Nth { n } => n > 0 && count_1based == n,
            MockCallMatcher::Every { n } => n > 0 && count_1based.is_multiple_of(n),
            MockCallMatcher::Range { start, end } => count_1based >= start && count_1based <= end,
        }
    }
}

/// Generic fault injection behavior for a declarative [`MockRuleSpec`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MockFaultSpec {
    #[default]
    None,
    Status { code: u16 },
    DelayMs { ms: u64 },
    TimeoutHang,
    ResetBeforeHeaders,
    DropAfterBytes { bytes: usize },
    SseDropAfterChunk { chunk: usize },
    /// Write response bytes in small `chunk_bytes` pieces with `delay_ms` between writes (`TCP_NODELAY`).
    DripBytes { chunk_bytes: usize, delay_ms: u64 },
    /// Write `bytes` of response and perform a TCP half-close (`shutdown(SHUT_WR)`) without `RST`.
    HalfCloseAfterBytes { bytes: usize },
}

fn default_mock_method() -> String {
    "*".to_string()
}

fn default_mock_path() -> String {
    "*".to_string()
}

fn default_mock_status() -> u16 {
    200
}

fn default_mock_default_status() -> u16 {
    404
}

/// Ordered declarative HTTP/1.1 + SSE rule evaluated by the guest loopback mock server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockRuleSpec {
    pub id: String,
    #[serde(default = "default_mock_method")]
    pub method: String,
    #[serde(default = "default_mock_path")]
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json_match: BTreeMap<String, String>,
    #[serde(default)]
    pub on_call: MockCallMatcher,
    #[serde(default = "default_mock_status")]
    pub status: u16,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub sse_chunks: Vec<String>,
    #[serde(default)]
    pub commit_before_fault: bool,
    #[serde(default)]
    pub fault: MockFaultSpec,
}

/// Declarative loopback mock server specification (`[[service.mocks]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockServerSpec {
    pub name: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub side_effect: bool,
    #[serde(default)]
    pub dedup_by_effect_id: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_id_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_id_json: Option<String>,
    #[serde(default = "default_mock_default_status")]
    pub default_status: u16,
    /// Optional opt-in bound on committed anonymous (`effect_id == None`) effects per attempted op.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effects_per_op: Option<usize>,
    #[serde(default)]
    pub rules: Vec<MockRuleSpec>,
}

fn is_false_flag(b: &bool) -> bool {
    !*b
}

/// Metadata-only, secret-safe record of a single HTTP request observed by a guest mock server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockEffectRecord {
    pub seq: u64,
    pub mock: String,
    pub rule_id: String,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_id: Option<String>,
    #[serde(default)]
    pub dedup_hit: bool,
    #[serde(default)]
    pub committed: bool,
    pub status: u16,
    #[serde(default)]
    pub fault_fired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_id: Option<String>,
    /// True when the guest mock server could not complete a synchronous happens-before stamp
    /// with host NBD `trace_seq` (e.g. fired outside an active `RunCommand` streaming window).
    #[serde(default, skip_serializing_if = "is_false_flag")]
    pub hb_unsynced: bool,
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
    #[serde(default)]
    pub cgroup2_ready: bool,
    #[serde(default)]
    pub props_port_ready: bool,
    #[serde(default)]
    pub psi_enabled: bool,
    /// True when the guest kernel supports Linux time namespaces (`CONFIG_TIME_NS` / `/proc/self/ns/time`).
    #[serde(default)]
    pub timens_supported: bool,
    /// True when the read-only eBPF `raw_syscalls/sys_exit` coverage probe attached cleanly.
    #[serde(default)]
    pub ebpf_cov_ready: bool,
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
    CmdStreamEvent {
        seq: u64,
        event: CmdStreamEventKind,
    },
    CmdResult {
        ok: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
        #[serde(default)]
        timed_out: bool,
        #[serde(default)]
        receipt_opened: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effects_json: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_error: Option<String>,
    },
    MockStarted {
        ok: bool,
        endpoints: BTreeMap<String, String>,
    },
    MockLog {
        ok: bool,
        records: Vec<MockEffectRecord>,
        dropped: u64,
    },
    MockStopped {
        ok: bool,
        stopped: usize,
    },
    ClockState {
        ok: bool,
        pre_unix_ns: i64,
        post_unix_ns: i64,
    },
    CgroupControlResult {
        ok: bool,
        frozen_verified: bool,
        cgroup_path: String,
    },
    MemoryState {
        ok: bool,
        cgroup_path: String,
        current_bytes: u64,
        unreclaimable_bytes: u64,
        file_cache_bytes: u64,
        peak_bytes: u64,
        oom_events: u64,
        oom_kill_events: u64,
        high_events: u64,
        psi_some_total_us: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applied_high_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applied_max_bytes: Option<u64>,
    },
    PropertiesBatch {
        ok: bool,
        lines: Vec<String>,
        dropped: u64,
        truncated: bool,
    },
    CoverageSnapshot {
        ok: bool,
        shm_present: bool,
        /// Non-zero `(edge_idx, hit_count)` entries from `/run/nemesis/cov.shm`.
        non_zero_edges: Vec<(u16, u8)>,
        /// Optional `(syscall_nr, errno)` pairs (positive Linux errno `1..=255`) observed via
        /// guest eBPF `raw_syscalls/sys_exit`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        syscall_errnos: Vec<(u32, i32)>,
    },
    RngReseeded {
        ok: bool,
        entropy_added_bits: u32,
        crng_reseeded: bool,
    },
    ProcessJitterResult {
        ok: bool,
        tids_perturbed: usize,
    },
    Bye {
        ok: bool,
    },
    Error {
        ok: bool,
        error: String,
    },
}
