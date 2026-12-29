use super::*;

pub(super) fn default_health() -> String {
    "GET /healthz".to_string()
}

pub(super) fn default_true() -> bool {
    true
}

pub(super) fn default_mem() -> u32 {
    256
}

pub(super) fn default_vcpus() -> u8 {
    1
}

pub(super) fn is_default_vcpus(v: &u8) -> bool {
    *v <= 1
}

pub(super) fn default_ops() -> usize {
    10
}

pub(super) fn default_initial_balance() -> i64 {
    10_000
}

pub(super) fn default_accounts() -> Vec<String> {
    vec![
        "acct_alice".to_string(),
        "acct_bob".to_string(),
        "acct_carol".to_string(),
        "acct_dave".to_string(),
    ]
}

pub(super) fn default_seed_ep() -> String {
    "POST /v1/accounts".to_string()
}

pub(super) fn default_seed_body() -> String {
    r#"{"id":"{{account}}","balance":{{initial_balance}}}"#.to_string()
}

pub(super) fn default_transfer_ep() -> String {
    "POST /v1/transfers".to_string()
}

pub(super) fn default_transfer_body() -> String {
    r#"{"from":"{{from}}","to":"{{to}}","amount":{{amount}}}"#.to_string()
}

pub(super) fn default_idemp_header() -> String {
    "Idempotency-Key".to_string()
}

pub(super) fn default_balances_ep() -> String {
    "GET /v1/accounts".to_string()
}

pub(super) fn default_branches() -> usize {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpSidecarSpec {
    pub name: String,
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_tcp: Option<String>,
    /// Optional container tarball path (resolved to `erofs_img` by CLI before running the gate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Read-only EROFS image path for OCI container sidecars (attached as `nemesis-c*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_img: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_sha256: Option<String>,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub data_mounts: Vec<String>,
    /// Optional readiness command executed inside the sidecar container (e.g. `["pg_isready", "-h", "127.0.0.1", "-p", "5432"]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_cmd: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpServiceSpec {
    pub name: String,
    #[serde(default)]
    pub tools_img: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_sha256: Option<String>,
    /// Binary path inside `/mnt/tools/` (e.g. `bin/app`), or argv[0] when `erofs_img` is set.
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional service port (`None` for non-HTTP / `oneshot` CLI / worker daemon targets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional HTTP health check endpoint (e.g. `"GET /healthz"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    /// When true, target is a one-shot CLI / embedded DB (not a persistent network daemon).
    /// OCI containers use PID-1 `idle_init` to keep overlayfs + `/mnt/data` alive for `RunCommand`.
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub oneshot: bool,
    #[serde(default = "default_mem")]
    pub memory_mb: u32,
    /// Guest vCPU count (`1..=4`, default `1`; unlocks multi-core Go/Tokio concurrency on KVM).
    #[serde(default = "default_vcpus", skip_serializing_if = "is_default_vcpus")]
    pub vcpus: u8,
    #[serde(default)]
    pub sidecars: Vec<HttpSidecarSpec>,
    /// Declarative guest loopback HTTP/1.1 + SSE chaos mock servers (`[[service.mocks]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mocks: Vec<MockServerSpec>,
    /// Optional read-only EROFS image path for OCI container apps (attached as `nemesis-c*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_img: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_sha256: Option<String>,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub data_mounts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_cmd: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_timeout_ms: Option<u64>,
    /// Optional custom HTTP headers sent on every workload/query request (e.g. `Authorization`, `X-API-Key`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Optional one-shot setup command (e.g. DB migrations `["alembic", "upgrade", "head"]`) run once inside
    /// the app container after Boot-1 startup, before workload traffic begins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_cmd: Option<Vec<String>>,
    /// Optional target-scoped Linux `CLONE_NEWTIME` monotonic/boottime clock offset (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monotonic_offset_ms: Option<i64>,
}

impl HttpServiceSpec {
    pub fn has_containers(&self) -> bool {
        self.erofs_img.is_some() || self.sidecars.iter().any(|s| s.erofs_img.is_some())
    }

    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(8080)
    }

    pub fn effective_health(&self) -> String {
        self.health.clone().unwrap_or_else(default_health)
    }
}

pub(super) fn default_byo_exec_in() -> String {
    "auto".to_string()
}

pub(super) fn default_byo_min_one() -> usize {
    1
}

pub(super) fn default_byo_min_one_u64() -> u64 {
    1
}

pub(super) fn default_byo_workload_timeout_ms() -> u64 {
    60_000
}

pub(super) fn default_byo_verify_timeout_ms() -> u64 {
    30_000
}

/// Generic, zero-hardcoded Bring-Your-Own (`[workload.byo]`) workload & recovery verifier spec.
/// Executes `workload_cmd` and `verify_cmd` strictly inside the network-isolated microVM via
/// `GuestRequest::RunCommand` (zero host shell execution), speaking the opaque UTF-8 line protocol
/// (`NEMESIS_MARKER`, `NEMESIS_MARKER_SYNC`, `NEMESIS_RECEIPT`, `NEMESIS_AMBIGUOUS`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByoWorkloadSpec {
    pub workload_cmd: Vec<String>,
    pub verify_cmd: Vec<String>,
    #[serde(default = "default_byo_exec_in")]
    pub exec_in: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scripts_dir: Option<String>,
    #[serde(default = "default_byo_min_one")]
    pub min_receipts: usize,
    #[serde(default = "default_byo_min_one_u64")]
    pub min_nbd_writes: u64,
    #[serde(default = "default_byo_min_one")]
    pub min_barriers: usize,
    #[serde(default = "default_true")]
    pub pre_crash_verify: bool,
    #[serde(default = "default_byo_workload_timeout_ms")]
    pub workload_timeout_ms: u64,
    #[serde(default = "default_byo_verify_timeout_ms")]
    pub verify_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// Single opaque committed or ambiguous operation receipt captured from `NEMESIS_RECEIPT` / `NEMESIS_AMBIGUOUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByoReceipt {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    #[serde(default)]
    pub trace_before: u64,
    #[serde(default)]
    pub trace_seq: u64,
    #[serde(default)]
    pub op_ordinal: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpEndpointsSpec {
    #[serde(default = "default_seed_ep")]
    pub seed: String,
    #[serde(default = "default_seed_body")]
    pub seed_body: String,
    #[serde(default = "default_transfer_ep")]
    pub transfer: String,
    #[serde(default = "default_transfer_body")]
    pub transfer_body: String,
    #[serde(default = "default_idemp_header")]
    pub idempotency_header: String,
    #[serde(default = "default_balances_ep")]
    pub balances: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_lookup: Option<String>,
}

impl Default for HttpEndpointsSpec {
    fn default() -> Self {
        Self {
            seed: default_seed_ep(),
            seed_body: default_seed_body(),
            transfer: default_transfer_ep(),
            transfer_body: default_transfer_body(),
            idempotency_header: default_idemp_header(),
            balances: default_balances_ep(),
            transfer_lookup: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpLedgerWorkloadSpec {
    #[serde(default = "default_ops")]
    pub ops: usize,
    #[serde(default = "default_accounts")]
    pub accounts: Vec<String>,
    #[serde(default = "default_initial_balance")]
    pub initial_balance: i64,
    #[serde(default)]
    pub min_balance: i64,
    #[serde(default = "default_seed_one")]
    pub workload_seed: u64,
    #[serde(default)]
    pub http: HttpEndpointsSpec,
}

pub(super) fn default_seed_one() -> u64 {
    1
}

impl Default for HttpLedgerWorkloadSpec {
    fn default() -> Self {
        Self {
            ops: default_ops(),
            accounts: default_accounts(),
            initial_balance: default_initial_balance(),
            min_balance: 0,
            workload_seed: 1,
            http: HttpEndpointsSpec::default(),
        }
    }
}

pub(super) fn is_false_http(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFaultsSpec {
    #[serde(default = "default_true")]
    pub power_cut: bool,
    #[serde(default = "default_true")]
    pub network_chaos: bool,
    #[serde(default = "default_true")]
    pub torn_4k: bool,
    #[serde(default)]
    pub enospc: bool,
    #[serde(default = "default_enospc_leave_bytes")]
    pub enospc_leave_bytes: u64,
    /// When `enospc = true`, unlink the disk-filler file before crash so recovery boots with free space (default `false`: recovery boots on a still-full disk).
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub enospc_release_before_crash: bool,
    #[serde(default = "default_branches")]
    pub branches_per_barrier: usize,
    #[serde(default = "default_base_seed")]
    pub base_seed: u64,
    /// Enable live block-layer `-EIO` fault injection during the HTTP workload (1-shot causal write EIO).
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub disk_eio: bool,
    /// Optional explicit NBD causal fault schedule (overrides default 1-shot `disk_eio` rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbd_fault_schedule: Option<NbdFaultSchedule>,
    /// Optional 0-based op index at which `disk_eio` arms its causal matcher (default `ops / 2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eio_at_op: Option<usize>,
    /// Optional explicit BYO marker name at which `disk_eio` arms (disarms at `after_<marker>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eio_at_marker: Option<String>,
    // --- v0.5 Non-Storage Live Chaos & Gray-Failure Controls ---
    /// Step guest wall-clock (`CLOCK_REALTIME`) mid-workload by `clock_step_ms` (+/- ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_step_ms: Option<i64>,
    /// Optional deterministic initial RTC base (e.g. `"2026-01-01T00:00:00"`) when clock chaos is armed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtc_base: Option<String>,
    /// Freeze target cgroup v2 (`cgroup.freeze`, zero signals) mid-workload for `cpu_freeze_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_freeze_ms: Option<u64>,
    /// Hypervisor QMP stop/cont VM pause duration (ms) mid-workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_pause_ms: Option<u64>,
    /// Throttle target cgroup v2 CPU quota (`1..=100` percent) during workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttle_pct: Option<u8>,
    /// Soft memory pressure (`memory.high` as percentage of unreclaimable baseline RAM, e.g. `80`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_pressure_pct: Option<u8>,
    /// Hard OOMKill injection (`memory.max = unreclaimable + oom_headroom_mb`).
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub oom_kill: bool,
    /// Headroom MiB above unreclaimable memory when `oom_kill = true` (default 4 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_headroom_mb: Option<u64>,
    /// Kill entire cgroup on OOM (`memory.oom.group=1`) vs single worker (`0`).
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub oom_group: bool,
    /// Pre-commit slow-disk NBD latency (ms) injected on writes/flushes during workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_disk_ms: Option<u64>,
    /// 0-RAM-snapshot mid-recovery double-crash (Crash #2 during Recovery VM #1).
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub recovery_crash: bool,
    /// When `recovery_crash = true`, apply `TornWrite4K` (falling back to `DropAllUnflushed`) on Crash #2.
    #[serde(default, skip_serializing_if = "is_false_http")]
    pub recovery_crash_torn: bool,
    /// Per-TID `SCHED_IDLE` jitter duration (ms) applied to target cgroup threads mid-workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_jitter_ms: Option<u64>,
}

pub(super) fn default_enospc_leave_bytes() -> u64 {
    4096
}

pub(super) fn default_base_seed() -> u64 {
    4000
}

impl Default for HttpFaultsSpec {
    fn default() -> Self {
        Self {
            power_cut: true,
            network_chaos: true,
            torn_4k: true,
            enospc: false,
            enospc_leave_bytes: 4096,
            enospc_release_before_crash: false,
            branches_per_barrier: 2,
            base_seed: 4000,
            disk_eio: false,
            nbd_fault_schedule: None,
            eio_at_op: None,
            eio_at_marker: None,
            clock_step_ms: None,
            rtc_base: None,
            cpu_freeze_ms: None,
            vm_pause_ms: None,
            cpu_throttle_pct: None,
            memory_pressure_pct: None,
            oom_kill: false,
            oom_headroom_mb: None,
            oom_group: false,
            slow_disk_ms: None,
            recovery_crash: false,
            recovery_crash_torn: false,
            thread_jitter_ms: None,
        }
    }
}

impl HttpFaultsSpec {
    /// Returns true if any v0.5 live non-storage chaos fault is armed.
    pub fn has_live_non_storage_chaos(&self) -> bool {
        self.clock_step_ms.is_some()
            || self.cpu_freeze_ms.is_some()
            || self.vm_pause_ms.is_some()
            || self.cpu_throttle_pct.is_some()
            || self.memory_pressure_pct.is_some()
            || self.oom_kill
            || self.slow_disk_ms.is_some()
            || self.thread_jitter_ms.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct HttpGateConfig {
    pub service: HttpServiceSpec,
    pub workload: HttpLedgerWorkloadSpec,
    /// When `Some(...)`, runs the unified 0-FP idempotent webhook / CRUD gate instead of the Payment Ledger gate.
    pub webhook: Option<HttpWebhookWorkloadSpec>,
    /// When `Some(...)`, runs the generic BYO workload/verifier gate (`[workload.byo]`).
    pub byo: Option<ByoWorkloadSpec>,
    /// When `Some(...)`, runs the concurrent `@http-stateful` / S3 ETag CAS fuzzer (`[workload.fuzz]`).
    pub fuzz: Option<crate::http_stateful::HttpStatefulFuzzSpec>,
    /// Canonical SHA-256 of packed `[workload.byo].scripts_dir` (anti-smuggling lock for `verify-fix`).
    pub byo_scripts_sha256: Option<String>,
    pub faults: HttpFaultsSpec,
    /// Antithesis-style property assertion configuration (`[properties]` + `--strict-properties`).
    pub properties: crate::properties::PropertyConfig,
    pub strict_properties: bool,
    pub sqlite_integrity_check: Option<String>,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub jobs: usize,
    /// Optional canonical SHA-256 of invariant `nemesis.toml` fields stamped into `bug.seed` for anti-cheat `verify-fix`.
    pub config_sha256: Option<String>,
    pub out_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFailureSignature {
    pub violation_kinds: Vec<ViolationKind>,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_barrier_flush: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failing_policy_torn_4k: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failing_policy_keep_all: bool,
    pub digest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier_anchor: Option<BarrierAnchor>,
}

/// Self-contained `<5 KB` reproducible HTTP service / AI-PR failure seed (`bug.seed`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpServiceSeed {
    pub schema_version: u32,
    pub kind: String, // "http_service_seed"
    pub nemesis_version: String,
    pub service: HttpServiceSpec,
    pub workload: HttpLedgerWorkloadSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<HttpWebhookWorkloadSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byo: Option<ByoWorkloadSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz: Option<crate::http_stateful::HttpStatefulFuzzSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byo_scripts_sha256: Option<String>,
    pub faults: HttpFaultsSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<crate::properties::PropertyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqlite_integrity_check: Option<String>,
    pub accel: VmAccel,
    pub base_disk_sha256: String,
    pub expected_failure: HttpFailureSignature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_crash_replay_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_disk_patch_file: Option<String>,
    /// Minimal snapshot of attempts up to the failing barrier so `--exact-disk` replay
    /// runs the full ledger oracle on the crashed disk without needing Boot 1!
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_attempts: Vec<TransferAttempt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_webhook_attempts: Vec<WebhookAttempt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_byo_receipts: Vec<ByoReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_byo_ambiguous: Vec<ByoReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_mock_effects: Vec<MockEffectRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_fuzz_history: Vec<crate::linearizability::HistoryOp>,
    /// Secret env keys redacted to `<REDACTED>` when this seed was saved; pass `--env KEY=VAL` on replay if required by the app.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs_env: Vec<String>,
    #[serde(default, skip_serializing_if = "FsType::is_default")]
    pub fs_type: FsType,
    /// Canonical SHA-256 of invariant `nemesis.toml` fields (anti-cheat lock for `verify-fix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    /// Self-integrity SHA-256 over the seed's invariant workload/faults/oracle parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_sha256: Option<String>,
    /// Exact committed op count observed during the failing capture (anti-cheat floor for `verify-fix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_committed_count: Option<u64>,
}

impl HttpServiceSeed {
    pub fn compute_workload_sha256(&self) -> Result<String> {
        let mut hashed_env: BTreeMap<&str, String> = BTreeMap::new();
        for (k, v) in &self.service.env {
            let d = Sha256::digest(v.as_bytes());
            let mut h = String::with_capacity(64);
            for b in d {
                use std::fmt::Write as _;
                let _ = write!(&mut h, "{b:02x}");
            }
            hashed_env.insert(k.as_str(), h);
        }
        let sidecars_inv: Vec<serde_json::Value> = self
            .service
            .sidecars
            .iter()
            .map(|sc| {
                serde_json::json!({
                    "name": &sc.name,
                    "erofs_sha256": &sc.erofs_sha256,
                    "program": &sc.program,
                    "args": &sc.args,
                    "data_mounts": &sc.data_mounts,
                })
            })
            .collect();
        let mut payload = serde_json::json!({
            "service_invariant": {
                "name": &self.service.name,
                "program": &self.service.program,
                "args": &self.service.args,
                "working_dir": &self.service.working_dir,
                "user": &self.service.user,
                "data_mounts": &self.service.data_mounts,
                "memory_mb": self.service.memory_mb,
                "tools_sha256": &self.service.tools_sha256,
                "erofs_sha256": &self.service.erofs_sha256,
                "env_hashes": hashed_env,
                "sidecars": sidecars_inv,
            },
            "needs_env": &self.needs_env,
            "live_committed_count": self.live_committed_count,
            "base_disk_sha256": &self.base_disk_sha256,
            "accel": &self.accel,
            "config_sha256": &self.config_sha256,
            "workload": &self.workload,
            "webhook": &self.webhook,
            "faults": &self.faults,
            "sqlite_integrity_check": &self.sqlite_integrity_check,
            "fs_type": &self.fs_type,
            "expected_failure": &self.expected_failure,
        });
        // Preserve 100% hash compatibility with existing v2 ledger/webhook seeds while
        // tamper-locking BYO, oneshot, scripts_sha256, mocks, and all executed service fields!
        if self.byo.is_some()
            || self.fuzz.is_some()
            || self.properties.is_some()
            || self.byo_scripts_sha256.is_some()
            || self.service.oneshot
            || !self.service.mocks.is_empty()
        {
            let mut hashed_headers: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in &self.service.headers {
                let h = Sha256::digest(v.as_bytes());
                let mut hx = String::with_capacity(16);
                for b in &h[..8] {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hx, "{b:02x}");
                }
                hashed_headers.insert(k.clone(), hx);
            }
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("byo".to_string(), serde_json::to_value(&self.byo)?);
                if self.fuzz.is_some() {
                    obj.insert("fuzz".to_string(), serde_json::to_value(&self.fuzz)?);
                }
                if self.properties.is_some() {
                    obj.insert(
                        "properties".to_string(),
                        serde_json::to_value(&self.properties)?,
                    );
                }
                obj.insert(
                    "byo_scripts_sha256".to_string(),
                    serde_json::to_value(&self.byo_scripts_sha256)?,
                );
                obj.insert(
                    "oneshot".to_string(),
                    serde_json::Value::Bool(self.service.oneshot),
                );
                obj.insert(
                    "mocks".to_string(),
                    serde_json::to_value(&self.service.mocks)?,
                );
                obj.insert(
                    "setup_cmd".to_string(),
                    serde_json::to_value(&self.service.setup_cmd)?,
                );
                obj.insert(
                    "ready_cmd".to_string(),
                    serde_json::to_value(&self.service.ready_cmd)?,
                );
                obj.insert("port".to_string(), serde_json::to_value(self.service.port)?);
                obj.insert(
                    "health".to_string(),
                    serde_json::to_value(&self.service.health)?,
                );
                obj.insert(
                    "header_hashes".to_string(),
                    serde_json::to_value(&hashed_headers)?,
                );
            }
        }
        // Conditionally tamper-lock `vcpus` when > 1 (preserving 100% hash compatibility with
        // existing 1-vCPU seeds while blocking multi-core race verification downgrade attacks).
        if self.service.vcpus > 1 {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "vcpus".to_string(),
                    serde_json::Value::from(self.service.vcpus.clamp(1, 4)),
                );
            }
        }
        if let Some(off) = self.service.monotonic_offset_ms.filter(|&m| m != 0) {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "monotonic_offset_ms".to_string(),
                    serde_json::Value::from(off),
                );
            }
        }
        let bytes = serde_json::to_vec(&payload)?;
        let digest = Sha256::digest(&bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }

    pub fn validate_workload_hash(&self) -> Result<()> {
        if let Some(expected) = &self.workload_sha256 {
            let actual = self.compute_workload_sha256()?;
            ensure!(
                actual == *expected,
                "WORKLOAD_HASH_MISMATCH: http_service_seed invariant workload/fault parameters were modified (expected {expected}, got {actual})"
            );
        } else if self.schema_version >= 2 {
            bail!(
                "WORKLOAD_HASH_MISSING: schema_version >= 2 http_service_seed must carry workload_sha256 (anti-tamper guard)"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpGateReport {
    pub passed: bool,
    #[serde(default)]
    pub budget_exceeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inconclusive_reason: Option<String>,
    pub service_name: String,
    pub accel: VmAccel,
    pub live_transfers_attempted: usize,
    pub live_transfers_committed: usize,
    pub crash_states_evaluated: usize,
    pub crash_states_failed: usize,
    pub barriers_captured: usize,
    pub wall_ms: u64,
    pub violations: Vec<Violation>,
    pub failure_signature: Option<HttpFailureSignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_seed: Option<String>,
    #[serde(default)]
    pub has_exact_disk_patch: bool,
    /// Canonical sealed v2 verdict (`RC-B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReplayResult {
    pub reproduced_failure: bool,
    pub kinds_match: bool,
    #[serde(default)]
    pub inconclusive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inconclusive_reason: Option<String>,
    pub wall_ms: u64,
    pub violations: Vec<Violation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

