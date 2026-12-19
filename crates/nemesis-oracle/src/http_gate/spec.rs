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
    pub port: u16,
    #[serde(default = "default_health")]
    pub health: String,
    #[serde(default = "default_mem")]
    pub memory_mb: u32,
    #[serde(default)]
    pub sidecars: Vec<HttpSidecarSpec>,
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
}

impl HttpServiceSpec {
    pub fn has_containers(&self) -> bool {
        self.erofs_img.is_some() || self.sidecars.iter().any(|s| s.erofs_img.is_some())
    }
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
            branches_per_barrier: 2,
            base_seed: 4000,
            disk_eio: false,
            nbd_fault_schedule: None,
            eio_at_op: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpGateConfig {
    pub service: HttpServiceSpec,
    pub workload: HttpLedgerWorkloadSpec,
    /// When `Some(...)`, runs the unified 0-FP idempotent webhook / CRUD gate instead of the Payment Ledger gate.
    pub webhook: Option<HttpWebhookWorkloadSpec>,
    pub faults: HttpFaultsSpec,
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
    pub faults: HttpFaultsSpec,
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
        let payload = serde_json::json!({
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

