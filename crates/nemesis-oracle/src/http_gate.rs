//! Zero-adapter HTTP Service & Payment Ledger Merge Gate (`[service]` in `nemesis.toml`).
//!
//! Runs unmodified HTTP backend binaries inside rootless microVMs with ZERO Nemesis SDKs or
//! custom stdin/stdout adapters:
//! - Phase 1 (Live Network + Idempotency + NBD Barrier Capture): boots Server VM `1` (`10.77.0.1`)
//!   and Client VM `10` (`10.77.0.10`) over `nemesis-net` (or single-VM loopback under TCG),
//!   seeds accounts, runs deterministic transfers with asymmetric `1 -> 10` response blackholes,
//!   fresh-TCP retries, and concurrent duplicate storms, and captures every `PreFlushBarrier`.
//! - Phase 2 (NBD-Barrier CoW Power-Cut Sweep + Post-Crash Retry): evaluates crashed ext4 disk
//!   states (parallel KVM pool or lean TCG smoke), restarts the unmodified HTTP binary on each
//!   crashed disk, checks conservation / non-negativity / durability / ext4 health, and replays
//!   the last acknowledged `Idempotency-Key` after reboot to kill in-memory idempotency caches.

use crate::engine::{compute_file_sha256, resolve_confined_rel_path, TempDirGuard};
use crate::ledger::{
    evaluate_ledger_oracle, BalanceSnapshot, LedgerSpec, TransferAttempt, TransferOutcome,
};
use crate::oracle::{Violation, ViolationKind};
use crate::schema::SCHEMA_VERSION;
use crate::webhook::{
    evaluate_webhook_oracle, json_get_path, parse_webhook_list_json, HttpWebhookWorkloadSpec,
    WebhookAttempt, WebhookListObservation, WebhookOutcome,
};
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashPolicy, DurableSnapshot, NbdServerHandle,
    NbdServerOptions, Tear4kPattern,
};
use nemesis_net::{NetSwitchConfig, NetSwitchHandle};
use nemesis_protocol::{ContainerSpec, ContainerVolumeMount};
use nemesis_vm::{ClientOpOutcome, GuestAssets, RunningVm, VmAccel, VmConfig, VmNetConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

fn default_health() -> String {
    "GET /healthz".to_string()
}

fn default_true() -> bool {
    true
}

fn default_mem() -> u32 {
    256
}

fn default_ops() -> usize {
    10
}

fn default_initial_balance() -> i64 {
    10_000
}

fn default_accounts() -> Vec<String> {
    vec![
        "acct_alice".to_string(),
        "acct_bob".to_string(),
        "acct_carol".to_string(),
        "acct_dave".to_string(),
    ]
}

fn default_seed_ep() -> String {
    "POST /v1/accounts".to_string()
}

fn default_seed_body() -> String {
    r#"{"id":"{{account}}","balance":{{initial_balance}}}"#.to_string()
}

fn default_transfer_ep() -> String {
    "POST /v1/transfers".to_string()
}

fn default_transfer_body() -> String {
    r#"{"from":"{{from}}","to":"{{to}}","amount":{{amount}}}"#.to_string()
}

fn default_idemp_header() -> String {
    "Idempotency-Key".to_string()
}

fn default_balances_ep() -> String {
    "GET /v1/accounts".to_string()
}

fn default_branches() -> usize {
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

fn default_seed_one() -> u64 {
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
}

fn default_enospc_leave_bytes() -> u64 {
    4096
}

fn default_base_seed() -> u64 {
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
    pub jobs: usize,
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
}

/// Cap parallel microVM job count using `min(/proc/meminfo MemAvailable, cgroup v2 available RAM)`
/// so containerized CI pods and laptops never hit OOM-kill / swap thrash.
pub fn cap_jobs_for_memory(requested: usize, memory_mb: u32) -> usize {
    let meminfo_mb = std::fs::read_to_string("/proc/meminfo").ok().and_then(|raw| {
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024);
            }
        }
        None
    });
    let cgroup_mb = (|| -> Option<usize> {
        let max_raw = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
        let max_bytes: usize = max_raw.trim().parse().ok()?;
        let cur_raw = std::fs::read_to_string("/sys/fs/cgroup/memory.current").ok()?;
        let cur_bytes: usize = cur_raw.trim().parse().ok()?;
        Some(max_bytes.saturating_sub(cur_bytes) / (1024 * 1024))
    })();
    let avail_mb = match (meminfo_mb, cgroup_mb) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return requested.max(1),
    };
    let per_vm = (memory_mb as usize).saturating_add(256).max(256);
    let headroom = 1536usize;
    let safe_max = avail_mb.saturating_sub(headroom) / per_vm;
    requested.min(safe_max.max(1)).max(1)
}

fn parse_method_path(spec: &str) -> Result<(String, String)> {
    let trimmed = spec.trim();
    if let Some((m, p)) = trimmed.split_once(' ') {
        Ok((m.trim().to_ascii_uppercase(), p.trim().to_string()))
    } else {
        Ok(("GET".to_string(), trimmed.to_string()))
    }
}

fn render_template(tpl: &str, vars: &[(&str, String)]) -> String {
    let mut out = tpl.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

#[derive(Debug, Deserialize)]
struct GuestHttpResp {
    status: Option<u16>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    attempts: Vec<GuestHttpAttempt>,
}

#[derive(Debug, Deserialize)]
struct GuestHttpAttempt {
    status: Option<u16>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    timed_out: bool,
    #[serde(default)]
    error: Option<String>,
}

fn parse_balances_json(body: &str) -> Result<BTreeMap<String, i64>> {
    let v: serde_json::Value = serde_json::from_str(body)
        .with_context(|| format!("failed to parse balances JSON: {body:?}"))?;
    let mut out = BTreeMap::new();
    if let Some(obj) = v.get("accounts").and_then(|x| x.as_object()) {
        for (k, val) in obj {
            let bal = val
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("non-integer balance for {k}: {val}"))?;
            out.insert(k.clone(), bal);
        }
        return Ok(out);
    }
    if let Some(arr) = v.as_array().or_else(|| v.get("accounts").and_then(|x| x.as_array())) {
        for item in arr {
            let id = item
                .get("id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing account id in {item}"))?;
            let bal = item
                .get("balance")
                .and_then(|x| x.as_i64())
                .ok_or_else(|| anyhow::anyhow!("missing integer balance in {item}"))?;
            out.insert(id.to_string(), bal);
        }
        return Ok(out);
    }
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if let Some(bal) = val.as_i64() {
                out.insert(k.clone(), bal);
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    bail!("unrecognized balances JSON shape: {body:?}")
}

fn extract_tx_id(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("id")
        .or_else(|| v.get("tx_id"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
}

fn classify_http_attempt(att: &GuestHttpAttempt) -> TransferOutcome {
    if att.timed_out || att.error.is_some() {
        return TransferOutcome::Indeterminate {
            reason: att
                .error
                .clone()
                .unwrap_or_else(|| "HTTP timeout".to_string()),
        };
    }
    match att.status {
        Some(200..=299) => TransferOutcome::Committed {
            tx_id: extract_tx_id(&att.body),
        },
        // 408 Request Timeout, 429 Too Many Requests, 499 Client Closed Request can occur
        // after server commit or on overload — classify Indeterminate (0..=1) to prevent FPs!
        Some(408 | 429 | 499) => TransferOutcome::Indeterminate {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(400..=499) => TransferOutcome::Rejected {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(code) => TransferOutcome::Indeterminate {
            reason: format!("HTTP {code}: {}", att.body.trim()),
        },
        None => TransferOutcome::Indeterminate {
            reason: "no HTTP status".to_string(),
        },
    }
}

fn classify_webhook_attempt(att: &GuestHttpAttempt) -> WebhookOutcome {
    if att.timed_out || att.error.is_some() {
        return WebhookOutcome::Indeterminate {
            reason: att
                .error
                .clone()
                .unwrap_or_else(|| "HTTP timeout".to_string()),
        };
    }
    match att.status {
        Some(200..=299) => WebhookOutcome::Committed,
        Some(408 | 429 | 499) => WebhookOutcome::Indeterminate {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(400..=499) => WebhookOutcome::Rejected {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(code) => WebhookOutcome::Indeterminate {
            reason: format!("HTTP {code}: {}", att.body.trim()),
        },
        None => WebhookOutcome::Indeterminate {
            reason: "no HTTP status".to_string(),
        },
    }
}

/// On an explicit retry after a blackhole or duplicate attempt, a `duplicate_statuses` hit
/// (such as `409 Conflict`) confirms the logical event WAS committed!
fn classify_webhook_retry_attempt(
    att: &GuestHttpAttempt,
    duplicate_statuses: &[u16],
) -> WebhookOutcome {
    if !att.timed_out && att.error.is_none() {
        if let Some(code) = att.status {
            if duplicate_statuses.contains(&code) {
                return WebhookOutcome::Committed;
            }
        }
    }
    classify_webhook_attempt(att)
}

fn sanitize_vol_prefix(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if s.is_empty() {
        s.push_str("svc");
    }
    s
}

fn build_container_volume_mounts(svc_name: &str, data_mounts: &[String]) -> Vec<ContainerVolumeMount> {
    let prefix = sanitize_vol_prefix(svc_name);
    let mut mounts = Vec::new();
    let mut has_mnt_data = false;
    for (idx, raw) in data_mounts.iter().enumerate() {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "/" {
            continue;
        }
        let cpath = if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        };
        if cpath == "/mnt/data" {
            has_mnt_data = true;
        }
        mounts.push(ContainerVolumeMount {
            host_subdir: format!("vol-{prefix}-{idx}"),
            container_path: cpath,
        });
    }
    if !has_mnt_data {
        mounts.push(ContainerVolumeMount {
            host_subdir: format!("vol-{prefix}-data"),
            container_path: "/mnt/data".to_string(),
        });
    }
    mounts
}

fn normalize_container_abs_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.trim().split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Translate a container/service `sqlite_integrity_check` path into its guest `/mnt/data/` relative path
/// using longest-prefix matching with strict `/` path boundaries across BOTH main service & sidecars.
fn translate_sqlite_path_for_guest(db_path: &str, svc: &HttpServiceSpec) -> String {
    let norm = normalize_container_abs_path(db_path);
    let mut best: Option<(usize, String)> = None;

    let mut check_mounts = |mounts: Vec<ContainerVolumeMount>| {
        for m in mounts {
            let mp = normalize_container_abs_path(&m.container_path);
            let prefix_with_slash = format!("{mp}/");
            if let Some(rel) = norm.strip_prefix(&prefix_with_slash) {
                if !rel.is_empty() && best.as_ref().is_none_or(|(len, _)| mp.len() > *len) {
                    best = Some((mp.len(), format!("{}/{rel}", m.host_subdir)));
                }
            }
        }
    };

    if svc.erofs_img.is_some() {
        check_mounts(build_container_volume_mounts(&svc.name, &svc.data_mounts));
    }
    for sc in &svc.sidecars {
        if sc.erofs_img.is_some() {
            check_mounts(build_container_volume_mounts(&sc.name, &sc.data_mounts));
        }
    }
    if let Some((_, translated)) = best {
        return translated;
    }
    norm.strip_prefix("/mnt/data/")
        .unwrap_or(&norm)
        .trim_start_matches('/')
        .to_string()
}

struct ResolvedServiceDisks {
    tools_disk: Option<PathBuf>,
    tools_sha256: String,
    container_disks: Vec<PathBuf>,
    sidecar_slots: Vec<Option<String>>,
    app_slot: Option<String>,
}

fn resolve_and_verify_service_disks(
    svc: &HttpServiceSpec,
    base_dir: Option<&Path>,
    verify_sha: bool,
) -> Result<ResolvedServiceDisks> {
    let resolve_p = |raw: &str| -> PathBuf {
        let p = PathBuf::from(raw);
        if p.is_absolute() || p.is_file() {
            p
        } else if let Some(dir) = base_dir {
            dir.join(p)
        } else {
            p
        }
    };

    let (tools_disk, tools_sha256) = if !svc.tools_img.trim().is_empty() {
        let tp = resolve_p(&svc.tools_img);
        if !tp.is_file() {
            bail!("missing service tools_img at {}", tp.display());
        }
        let sha = compute_file_sha256(&tp)?;
        if verify_sha {
            if let Some(expected) = &svc.tools_sha256 {
                anyhow::ensure!(
                    &sha == expected,
                    "tools_sha256 mismatch for {}: expected {expected}, got {sha}",
                    tp.display()
                );
            }
        }
        (Some(tp), sha)
    } else {
        (None, String::new())
    };

    let mut container_disks = Vec::new();
    let mut sidecar_slots = Vec::with_capacity(svc.sidecars.len());
    for sc in &svc.sidecars {
        if let Some(erofs_raw) = &sc.erofs_img {
            let ep = resolve_p(erofs_raw);
            if !ep.is_file() {
                bail!(
                    "missing sidecar {:?} container EROFS image at {}",
                    sc.name,
                    ep.display()
                );
            }
            let sha = compute_file_sha256(&ep)?;
            if verify_sha {
                if let Some(expected) = &sc.erofs_sha256 {
                    anyhow::ensure!(
                        &sha == expected,
                        "erofs_sha256 mismatch for sidecar {:?} ({}): expected {expected}, got {sha}",
                        sc.name,
                        ep.display()
                    );
                }
            }
            let slot = format!("c{}", container_disks.len());
            container_disks.push(ep);
            sidecar_slots.push(Some(slot));
        } else {
            sidecar_slots.push(None);
        }
    }

    let app_slot = if let Some(erofs_raw) = &svc.erofs_img {
        let ep = resolve_p(erofs_raw);
        if !ep.is_file() {
            bail!(
                "missing service {:?} container EROFS image at {}",
                svc.name,
                ep.display()
            );
        }
        let sha = compute_file_sha256(&ep)?;
        if verify_sha {
            if let Some(expected) = &svc.erofs_sha256 {
                anyhow::ensure!(
                    &sha == expected,
                    "erofs_sha256 mismatch for service {:?} ({}): expected {expected}, got {sha}",
                    svc.name,
                    ep.display()
                );
            }
        }
        let slot = format!("c{}", container_disks.len());
        container_disks.push(ep);
        Some(slot)
    } else {
        None
    };

    anyhow::ensure!(
        tools_disk.is_some() || app_slot.is_some(),
        "HTTP service {:?} must specify either tools_img (binary/pack) or erofs_img (OCI container)",
        svc.name
    );

    Ok(ResolvedServiceDisks {
        tools_disk,
        tools_sha256,
        container_disks,
        sidecar_slots,
        app_slot,
    })
}

fn is_safe_dev_fixture_value(val: &str) -> bool {
    matches!(
        val.trim(),
        "" | "dev" | "trust" | "postgres" | "test" | "local" | "localhost" | "password"
    )
}

fn looks_like_secret_value(val: &str) -> bool {
    let v = val.trim();
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "eyJ",
        "-----BEGIN",
        "Bearer ",
        "Basic ",
    ];
    PREFIXES.iter().any(|p| v.starts_with(p))
}

/// Truncate & scrub an HTTP response snippet stored in `TransferOutcome` / `WebhookOutcome`
/// so secrets never leak and `bug.seed` stays strictly under 5 KiB (`RC-3 / O-9`).
fn cap_outcome_reason(raw: &str) -> String {
    let scrubbed = redact_raw_text_secrets(raw.trim());
    const MAX_REASON_BYTES: usize = 120;
    if scrubbed.len() <= MAX_REASON_BYTES {
        return scrubbed;
    }
    let mut end = MAX_REASON_BYTES - 3;
    while end > 0 && !scrubbed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &scrubbed[..end])
}

/// Scrub ALL embedded URI credentials (`scheme://user:password@host`), libpq `password=...` DSNs,
/// and inline `Bearer <tok>` / `Basic <tok>` headers inside any string (`RC-3 / O-4`).
fn redact_uri_userinfo(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 16);
    let mut cursor = 0usize;
    while let Some(rel) = val[cursor..].find("://") {
        let scheme_pos = cursor + rel;
        let after_scheme = scheme_pos + 3;
        let rest = &val[after_scheme..];
        let auth_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ';'))
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let pass = &userinfo[colon_pos + 1..];
                if !pass.contains("{{") && !is_safe_dev_fixture_value(pass) {
                    out.push_str(&val[cursor..after_scheme + colon_pos + 1]);
                    out.push_str("<REDACTED>");
                    cursor = after_scheme + at_pos;
                    continue;
                }
            }
        }
        out.push_str(&val[cursor..after_scheme + auth_end]);
        cursor = after_scheme + auth_end;
    }
    out.push_str(&val[cursor..]);
    redact_inline_auth_and_libpq(&out)
}

fn redact_inline_auth_and_libpq(val: &str) -> String {
    let mut s = val.to_string();
    // Scrub inline `Bearer <token>` / `Basic <token>` headers (e.g. single-arg `"Authorization: Bearer xxx"`).
    for prefix in ["Bearer ", "Basic ", "bearer ", "basic "] {
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        while let Some(rel) = s[pos..].find(prefix) {
            let start = pos + rel + prefix.len();
            let end = s[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .map(|i| start + i)
                .unwrap_or(s.len());
            out.push_str(&s[pos..start]);
            let tok = &s[start..end];
            if tok.contains("{{") || is_safe_dev_fixture_value(tok) {
                out.push_str(tok);
            } else {
                out.push_str("<REDACTED>");
            }
            pos = end;
        }
        out.push_str(&s[pos..]);
        s = out;
    }
    // Scrub libpq / DSN keyword `password=secret` (whitespace-delimited or `;`-delimited key=val).
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while pos < s.len() {
        let next_delim = s[pos..]
            .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&'))
            .map(|i| pos + i)
            .unwrap_or(s.len());
        let seg = &s[pos..next_delim];
        if let Some((k, v)) = seg.split_once('=') {
            let clean_k = k
                .rsplit('?')
                .next()
                .unwrap_or(k)
                .trim_start_matches(['"', '\'']);
            if !v.contains("{{")
                && ((is_sensitive_key_name(clean_k) && !is_safe_dev_fixture_value(v))
                    || looks_like_secret_value(v))
            {
                out.push_str(k);
                out.push_str("=<REDACTED>");
            } else {
                out.push_str(seg);
            }
        } else {
            out.push_str(seg);
        }
        if next_delim < s.len() {
            let ch = s[next_delim..].chars().next().unwrap();
            out.push(ch);
            pos = next_delim + ch.len_utf8();
        } else {
            pos = s.len();
        }
    }
    out
}

fn is_sensitive_key_name(key: &str) -> bool {
    let ku = key.to_ascii_uppercase();
    // Explicitly exempt known non-secret config names.
    if matches!(
        ku.as_str(),
        "POSTGRES_HOST_AUTH_METHOD"
            | "IDEMPOTENCY_KEY"
            | "KEY_SPACE"
            | "MATCH_KEY"
            | "PUBLIC_KEY"
            | "PRIMARY_KEY"
    ) {
        return false;
    }
    let tokens: Vec<&str> = ku
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let sensitive_token = tokens.iter().any(|t| {
        matches!(
            *t,
            "SECRET"
                | "TOKEN"
                | "PASSWORD"
                | "PASSWD"
                | "PASS"
                | "PWD"
                | "PGPASSWORD"
                | "REQUIREPASS"
                | "MASTERPASS"
                | "AUTHTOKEN"
                | "APISECRET"
                | "ACCESSKEY"
                | "SECRETKEY"
                | "CONNSTR"
                | "APIKEY"
                | "KEY"
                | "PRIVATE"
                | "CREDENTIAL"
                | "CREDENTIALS"
                | "CRED"
                | "AUTH"
                | "BEARER"
                | "SIGNING"
                | "CERT"
                | "DSN"
        ) || t.ends_with("PASS")
            || t.ends_with("SECRET")
            || t.ends_with("TOKEN")
    });
    sensitive_token
        || ku.contains("API_KEY")
        || ku.contains("SECRET")
        || ku.contains("TOKEN")
        || ku.contains("PASSWORD")
        || ku.contains("PASSWD")
        || ku.contains("PRIVATE_KEY")
        || ku.contains("BEARER")
        || ku.starts_with("AWS_")
        || ku.starts_with("OPENAI_")
        || ku.starts_with("ANTHROPIC_")
        || ku.starts_with("STRIPE_")
        || ku.starts_with("GITHUB_")
        || ku.starts_with("JWT_")
}

fn redact_env_map_with_keys(
    env: &BTreeMap<String, String>,
    redacted_keys: &mut BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in env {
        let uri_scrubbed = redact_uri_userinfo(v);
        if uri_scrubbed != *v {
            redacted_keys.insert(k.clone());
            out.insert(k.clone(), uri_scrubbed);
            continue;
        }
        if looks_like_secret_value(v) {
            redacted_keys.insert(k.clone());
            out.insert(k.clone(), "<REDACTED>".to_string());
            continue;
        }
        if is_sensitive_key_name(k) && !is_safe_dev_fixture_value(v) {
            redacted_keys.insert(k.clone());
            out.insert(k.clone(), "<REDACTED>".to_string());
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

#[cfg(test)]
fn redact_env_map(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut keys = BTreeSet::new();
    redact_env_map_with_keys(env, &mut keys)
}

fn redact_args_vec(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            redact_next = false;
            if is_safe_dev_fixture_value(arg) {
                out.push(arg.clone());
            } else {
                out.push("<REDACTED>".to_string());
            }
            continue;
        }
        let uri_scrubbed = redact_uri_userinfo(arg);
        if uri_scrubbed != *arg {
            out.push(uri_scrubbed);
            continue;
        }
        if let Some((flag, val)) = arg.split_once('=') {
            if is_sensitive_key_name(flag) || looks_like_secret_value(val) {
                if is_safe_dev_fixture_value(val) {
                    out.push(arg.clone());
                } else {
                    out.push(format!("{flag}=<REDACTED>"));
                }
                continue;
            }
        }
        if arg.starts_with('-') && is_sensitive_key_name(arg) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        if looks_like_secret_value(arg) {
            out.push("<REDACTED>".to_string());
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn replace_unquoted_json_templates(src: &str) -> (String, Vec<(String, String)>) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 32);
    let mut replacements = Vec::new();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = src[i + 2..].find("}}") {
                let end = i + 2 + rel_end + 2;
                let orig = src[i..end].to_string();
                let idx = replacements.len();
                let quoted_token = format!("\"__NEMESIS_TPL_{idx}__\"");
                out.push_str(&quoted_token);
                replacements.push((quoted_token, orig));
                i = end;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, replacements)
}

fn redact_query_string_secrets(path_or_url: &str) -> String {
    let uri_scrubbed = redact_uri_userinfo(path_or_url);
    let Some((prefix, query)) = uri_scrubbed.split_once('?') else {
        return uri_scrubbed;
    };
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !v.contains("{{")
                && ((is_sensitive_key_name(k) && !is_safe_dev_fixture_value(v))
                    || looks_like_secret_value(v))
            {
                parts.push(format!("{k}=<REDACTED>"));
                continue;
            }
        }
        parts.push(pair.to_string());
    }
    format!("{prefix}?{}", parts.join("&"))
}

fn redact_raw_text_secrets(raw: &str) -> String {
    // First scrub full-string patterns that span whitespace (`Bearer <tok>`, `Basic <tok>`,
    // embedded URI userinfo, and libpq/query `password=...`) while preserving `{{...}}`.
    let pre = redact_uri_userinfo(raw);
    // Then scan individual tokens for standalone secret prefixes (`sk_live_`, `ghp_`, `AKIA`, etc.).
    let mut out = String::with_capacity(pre.len());
    let mut token = String::new();
    let flush_token = |tok: &mut String, dst: &mut String| {
        if tok.is_empty() {
            return;
        }
        if !tok.contains("{{") && looks_like_secret_value(tok) {
            dst.push_str("<REDACTED>");
        } else {
            dst.push_str(tok);
        }
        tok.clear();
    };
    for ch in pre.chars() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | '&') {
            flush_token(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush_token(&mut token, &mut out);
    out
}

fn redact_json_secrets(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key_name(k) {
                    if let Some(s) = v.as_str() {
                        if !s.contains("{{")
                            && !s.starts_with("__NEMESIS_TPL_")
                            && !is_safe_dev_fixture_value(s)
                        {
                            *v = serde_json::Value::String("<REDACTED>".to_string());
                            continue;
                        }
                    }
                }
                redact_json_secrets(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_secrets(item);
            }
        }
        serde_json::Value::String(s) => {
            let uri_scrubbed = redact_uri_userinfo(s);
            if uri_scrubbed != *s {
                *s = uri_scrubbed;
            } else if !s.contains("{{")
                && !s.starts_with("__NEMESIS_TPL_")
                && looks_like_secret_value(s)
            {
                *s = "<REDACTED>".to_string();
            }
        }
        _ => {}
    }
}

/// Shared JSON/text secret scrubber used across HTTP seeds, Cluster seeds, and GenericPack `config_json` (`RC-3`).
pub fn redact_json_string_secrets(raw: &str) -> String {
    let (prepped, replacements) = replace_unquoted_json_templates(raw);
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&prepped) {
        redact_json_secrets(&mut parsed);
        if let Ok(mut s) = serde_json::to_string(&parsed) {
            for (tok, orig) in replacements {
                s = s.replace(&tok, &orig);
            }
            return s;
        }
    }
    redact_raw_text_secrets(raw)
}

fn redact_webhook_for_seed(wh: &HttpWebhookWorkloadSpec) -> HttpWebhookWorkloadSpec {
    let mut copy = wh.clone();
    copy.mutate = redact_query_string_secrets(&copy.mutate);
    if let Some(l) = &copy.list {
        copy.list = Some(redact_query_string_secrets(l));
    }
    if let Some(l) = &copy.lookup {
        copy.lookup = Some(redact_query_string_secrets(l));
    }
    copy.body = redact_json_string_secrets(&copy.body);
    copy
}

fn redact_ledger_workload_for_seed(wl: &HttpLedgerWorkloadSpec) -> HttpLedgerWorkloadSpec {
    let mut copy = wl.clone();
    copy.http.seed = redact_query_string_secrets(&copy.http.seed);
    copy.http.seed_body = redact_json_string_secrets(&copy.http.seed_body);
    copy.http.transfer = redact_query_string_secrets(&copy.http.transfer);
    copy.http.transfer_body = redact_json_string_secrets(&copy.http.transfer_body);
    copy.http.balances = redact_query_string_secrets(&copy.http.balances);
    if let Some(l) = &copy.http.transfer_lookup {
        copy.http.transfer_lookup = Some(redact_query_string_secrets(l));
    }
    copy
}

fn redact_service_for_seed(svc: &HttpServiceSpec) -> (HttpServiceSpec, Vec<String>) {
    let mut redacted_keys = BTreeSet::new();
    let mut copy = svc.clone();
    copy.env = redact_env_map_with_keys(&copy.env, &mut redacted_keys);
    copy.args = redact_args_vec(&copy.args);
    copy.health = redact_query_string_secrets(&copy.health);
    copy.program = redact_uri_userinfo(&copy.program);
    if let Some(rc) = &copy.ready_cmd {
        copy.ready_cmd = Some(redact_args_vec(rc));
    }
    for sc in &mut copy.sidecars {
        sc.env = redact_env_map_with_keys(&sc.env, &mut redacted_keys);
        sc.args = redact_args_vec(&sc.args);
        sc.program = redact_uri_userinfo(&sc.program);
        if let Some(rc) = &sc.ready_cmd {
            sc.ready_cmd = Some(redact_args_vec(rc));
        }
    }
    (copy, redacted_keys.into_iter().collect())
}

fn sanitize_transfer_attempt_for_seed(att: &TransferAttempt) -> TransferAttempt {
    let mut c = att.clone();
    match &mut c.outcome {
        TransferOutcome::Rejected { reason } | TransferOutcome::Indeterminate { reason } => {
            *reason = cap_outcome_reason(reason);
        }
        TransferOutcome::Committed { tx_id } => {
            if let Some(id) = tx_id {
                *id = cap_outcome_reason(id);
            }
        }
    }
    c
}

fn sanitize_webhook_attempt_for_seed(att: &WebhookAttempt) -> WebhookAttempt {
    let mut c = att.clone();
    match &mut c.outcome {
        WebhookOutcome::Rejected { reason } | WebhookOutcome::Indeterminate { reason } => {
            *reason = cap_outcome_reason(reason);
        }
        WebhookOutcome::Committed => {}
    }
    c
}

fn has_redacted_request_fields(
    wl: &HttpLedgerWorkloadSpec,
    wh: Option<&HttpWebhookWorkloadSpec>,
) -> bool {
    if let Some(w) = wh {
        w.mutate.contains("<REDACTED>")
            || w.body.contains("<REDACTED>")
            || w.list.as_deref().is_some_and(|s| s.contains("<REDACTED>"))
            || w.lookup.as_deref().is_some_and(|s| s.contains("<REDACTED>"))
    } else {
        wl.http.seed.contains("<REDACTED>")
            || wl.http.seed_body.contains("<REDACTED>")
            || wl.http.transfer.contains("<REDACTED>")
            || wl.http.transfer_body.contains("<REDACTED>")
            || wl.http.balances.contains("<REDACTED>")
            || wl
                .http
                .transfer_lookup
                .as_deref()
                .is_some_and(|s| s.contains("<REDACTED>"))
    }
}

fn build_pod_hosts(svc: &HttpServiceSpec) -> Vec<String> {
    let mut hosts = vec![svc.name.clone()];
    for sc in &svc.sidecars {
        if !sc.name.is_empty() && !hosts.contains(&sc.name) {
            hosts.push(sc.name.clone());
        }
    }
    hosts
}

async fn start_service_stack(
    vm: &mut RunningVm,
    svc: &HttpServiceSpec,
    disks: &ResolvedServiceDisks,
    accel: VmAccel,
    probe_net_ip: bool,
) -> Result<()> {
    let pod_hosts = build_pod_hosts(svc);
    let upper_mb = (svc.memory_mb / 4).clamp(32, 128);
    let default_sidecar_ms = if accel.is_tcg() { 60_000 } else { 20_000 };
    let default_app_ms = if accel.is_tcg() { 45_000 } else { 15_000 };

    for (idx, sc) in svc.sidecars.iter().enumerate() {
        let ready_ms = sc.ready_timeout_ms.unwrap_or(default_sidecar_ms);
        if let Some(slot) = &disks.sidecar_slots[idx] {
            let mut argv = Vec::new();
            if !sc.program.is_empty() {
                argv.push(sc.program.clone());
            }
            argv.extend(sc.args.iter().cloned());
            let spec = ContainerSpec {
                name: sc.name.clone(),
                disk_slot: slot.clone(),
                argv,
                env: sc.env.clone(),
                working_dir: sc.working_dir.clone(),
                user: sc.user.clone(),
                volume_mounts: build_container_volume_mounts(&sc.name, &sc.data_mounts),
                pod_hosts: pod_hosts.clone(),
                upper_tmpfs_mb: upper_mb,
                ready_tcp: sc.ready_tcp.clone(),
                ready_http_path: None,
                ready_cmd: sc.ready_cmd.clone(),
                ready_timeout_ms: ready_ms,
            };
            vm.container_start(spec)
                .await
                .with_context(|| format!("failed to start container sidecar {}", sc.name))?;
        } else {
            vm.service_start(
                &sc.program,
                sc.args.clone(),
                sc.env.clone(),
                sc.ready_tcp.clone(),
                None,
                ready_ms,
            )
            .await
            .with_context(|| format!("failed to start sidecar {}", sc.name))?;
        }
    }

    let (_, health_path) = parse_method_path(&svc.health)?;
    let probe_host = if probe_net_ip { "10.77.0.1" } else { "127.0.0.1" };
    let ready_addr = format!("{probe_host}:{}", svc.port);
    let app_ready_ms = svc.ready_timeout_ms.unwrap_or(default_app_ms);

    let res = if let Some(slot) = &disks.app_slot {
        let mut argv = Vec::new();
        if !svc.program.is_empty() {
            argv.push(svc.program.clone());
        }
        argv.extend(svc.args.iter().cloned());
        let spec = ContainerSpec {
            name: svc.name.clone(),
            disk_slot: slot.clone(),
            argv,
            env: svc.env.clone(),
            working_dir: svc.working_dir.clone(),
            user: svc.user.clone(),
            volume_mounts: build_container_volume_mounts(&svc.name, &svc.data_mounts),
            pod_hosts,
            upper_tmpfs_mb: upper_mb,
            ready_tcp: Some(ready_addr.clone()),
            ready_http_path: Some(health_path),
            ready_cmd: svc.ready_cmd.clone(),
            ready_timeout_ms: app_ready_ms,
        };
        vm.container_start(spec).await
    } else {
        vm.service_start(
            &svc.program,
            svc.args.clone(),
            svc.env.clone(),
            Some(ready_addr.clone()),
            Some(health_path),
            app_ready_ms,
        )
        .await
    };
    res.with_context(|| {
        format!(
            "failed to start HTTP service {} (ready_addr={ready_addr}; ensure your app binds 0.0.0.0:{})",
            svc.name, svc.port
        )
    })?;
    Ok(())
}

async fn send_http_via_vm(
    vm: &mut RunningVm,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
    concurrent: usize,
    timeout_ms: u64,
) -> Result<(ClientOpOutcome, Option<GuestHttpResp>)> {
    let op_json = serde_json::json!({
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "concurrent": concurrent,
    })
    .to_string();
    let out = vm.client_op(0, "@http", &op_json, timeout_ms).await?;
    let parsed = serde_json::from_str::<GuestHttpResp>(&out.result_json).ok();
    Ok((out, parsed))
}

async fn query_ledger_snapshot(
    caller_vm: &mut RunningVm,
    base_url: &str,
    endpoints: &HttpEndpointsSpec,
    keys_to_lookup: &[String],
    snapshot_id: u64,
    phase: &str,
    clock_origin: Instant,
) -> Result<BalanceSnapshot> {
    let (bal_method, bal_path) = parse_method_path(&endpoints.balances)?;
    let url = format!("{base_url}{bal_path}");
    let (out, parsed) =
        send_http_via_vm(caller_vm, &bal_method, &url, &BTreeMap::new(), "", 1, 4_000).await?;
    let resp = parsed.ok_or_else(|| {
        anyhow::anyhow!(
            "GET balances failed (ok={} timed_out={} err={:?}): {:?}",
            out.ok,
            out.timed_out,
            out.error,
            out.result_json
        )
    })?;
    if !matches!(resp.status, Some(200..=299)) {
        bail!(
            "GET balances returned non-2xx {:?}: {}",
            resp.status,
            resp.body
        );
    }
    let balances = parse_balances_json(&resp.body)?;

    let committed_keys = if let Some(lookup_tpl) = &endpoints.transfer_lookup {
        let (lk_method, lk_path_tpl) = parse_method_path(lookup_tpl)?;
        let mut map = BTreeMap::new();
        for key in keys_to_lookup {
            let path = render_template(&lk_path_tpl, &[("idempotency_key", key.clone())]);
            let lk_url = format!("{base_url}{path}");
            let (lk_out, lk_parsed) = send_http_via_vm(
                caller_vm,
                &lk_method,
                &lk_url,
                &BTreeMap::new(),
                "",
                1,
                3_000,
            )
            .await?;
            let lr = lk_parsed.ok_or_else(|| {
                anyhow::anyhow!(
                    "transfer_lookup {lk_url} failed (ok={} timed_out={} err={:?})",
                    lk_out.ok,
                    lk_out.timed_out,
                    lk_out.error
                )
            })?;
            match lr.status {
                Some(200..=299) => {
                    // Pure standard HTTP presence (`count = 1`); double-charges are caught by
                    // black-box balance reconciliation in `ledger.rs` without custom fields!
                    map.insert(key.clone(), 1);
                }
                Some(404) => {}
                other => {
                    bail!(
                        "transfer_lookup {lk_url} returned unexpected status {other:?}: {}",
                        lr.body.trim()
                    );
                }
            }
        }
        Some(map)
    } else {
        None
    };

    Ok(BalanceSnapshot {
        snapshot_id,
        taken_at_ns: clock_origin.elapsed().as_nanos() as u64,
        node_id: 1,
        phase: phase.to_string(),
        balances,
        committed_keys,
    })
}

fn compute_http_digest(kinds: &[ViolationKind], phase: &str, msg: &str) -> String {
    let mut h = Sha256::new();
    for k in kinds {
        h.update(format!("{k:?}|").as_bytes());
    }
    h.update(format!("phase={phase}|").as_bytes());
    h.update(msg.as_bytes());
    let bytes = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct PlannedTransfer {
    key: String,
    from: String,
    to: String,
    amount: i64,
}

fn plan_transfers(spec: &HttpLedgerWorkloadSpec) -> Result<Vec<PlannedTransfer>> {
    anyhow::ensure!(
        spec.accounts.len() >= 2,
        "HTTP ledger workload requires at least 2 accounts"
    );
    let n_acct = spec.accounts.len();
    let mut out = Vec::with_capacity(spec.ops);
    for i in 0..spec.ops {
        let from_idx = i % n_acct;
        let to_idx = (i + 1 + ((i / n_acct) % (n_acct - 1))) % n_acct;
        // Distinct deterministic amounts per logical transfer so double-charges and lost
        // transfers can never cancel each other out under black-box balance reconciliation.
        let amount = 100 + ((i as i64) * 37);
        out.push(PlannedTransfer {
            key: format!("tx-{:04}", i + 1),
            from: spec.accounts[from_idx].clone(),
            to: spec.accounts[to_idx].clone(),
            amount,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
struct HttpReplayTarget {
    barrier_flush: Option<u64>,
    expect_barrier_phase: bool,
    require_torn_4k: bool,
    require_keep_all: bool,
}

/// Execute the full Zero-Adapter HTTP Service Merge Gate (supports both Payment Ledger
/// `[workload.http]` and unified Idempotent Webhook/CRUD `[workload.webhook]`, on static/musl
/// binaries OR rootless OCI container pods!).
pub async fn run_http_service_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
) -> Result<HttpGateReport> {
    run_http_service_gate_inner(assets, base_disk, cfg, None).await
}

async fn run_http_service_gate_inner(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
    replay_target: Option<&HttpReplayTarget>,
) -> Result<HttpGateReport> {
    if let Some(wh) = &cfg.webhook {
        return run_webhook_http_gate(assets, base_disk, cfg, wh, replay_target).await;
    }
    assets.validate()?;
    let resolved_disks = resolve_and_verify_service_disks(&cfg.service, None, true)?;
    let tools_sha256 = resolved_disks.tools_sha256.clone();
    let transfers = plan_transfers(&cfg.workload)?;
    let ledger_spec = LedgerSpec {
        initial_balances: cfg
            .workload
            .accounts
            .iter()
            .map(|a| (a.clone(), cfg.workload.initial_balance))
            .collect(),
        min_balance: cfg.workload.min_balance,
    };

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-http-gate")?;
    let work_root = tmp.path().to_path_buf();

    // Use 2-VM nemesis-net topology on KVM (true L2 asymmetric response blackhole!),
    // or lean 1-VM loopback mode on TCG so non-KVM CI runs finish fast.
    let use_two_vm_net = cfg.accel == VmAccel::Kvm && cfg.faults.network_chaos;
    let sw = if use_two_vm_net {
        Some(
            NetSwitchHandle::start(NetSwitchConfig {
                nodes: vec![1, 10],
                socket_dir: work_root.join("net"),
                seed: cfg.faults.base_seed,
            })
            .await?,
        )
    } else {
        None
    };

    let srv_dir = work_root.join("srv1");
    std::fs::create_dir_all(&srv_dir)?;
    let srv_nbd_sock = srv_dir.join("nbd.sock");
    // Defer barrier recording until AFTER startup + seeding to avoid cloning initdb sectors!
    let srv_store = BlockStore::new(base_disk.as_ref().clone()).with_barrier_recording(false);
    let srv_nbd = NbdServerHandle::start(
        srv_nbd_sock.clone(),
        srv_store,
        NbdServerOptions::default(),
    )
    .await?;

    let mut srv_vm_cfg = VmConfig::new(assets.clone(), srv_nbd_sock, &srv_dir, cfg.accel);
    srv_vm_cfg.memory_mb = cfg.service.memory_mb;
    srv_vm_cfg.tools_disk = resolved_disks.tools_disk.clone();
    srv_vm_cfg.container_disks = resolved_disks.container_disks.clone();
    if let Some(s) = sw.as_ref() {
        srv_vm_cfg.net = Some(VmNetConfig {
            node_id: 1,
            socket: s.socket_path(1).unwrap().to_path_buf(),
            mac: NetSwitchHandle::mac_for_node(1),
        });
    }

    let (mut srv_vm, mut client_vm_opt, client_nbd_opt) = if let Some(s) = sw.as_ref() {
        let cli_dir = work_root.join("cli10");
        std::fs::create_dir_all(&cli_dir)?;
        let cli_nbd_sock = cli_dir.join("nbd.sock");
        let cli_nbd = NbdServerHandle::start(
            cli_nbd_sock.clone(),
            BlockStore::new(base_disk.as_ref().clone()),
            NbdServerOptions::default(),
        )
        .await?;
        let mut cli_vm_cfg = VmConfig::new(assets.clone(), cli_nbd_sock, &cli_dir, cfg.accel);
        cli_vm_cfg.memory_mb = 128;
        cli_vm_cfg.net = Some(VmNetConfig {
            node_id: 10,
            socket: s.socket_path(10).unwrap().to_path_buf(),
            mac: NetSwitchHandle::mac_for_node(10),
        });
        let (srv_res, cli_res) = tokio::join!(RunningVm::boot(srv_vm_cfg), RunningVm::boot(cli_vm_cfg));
        match (srv_res, cli_res) {
            (Ok(sv), Ok(cv)) => (sv, Some(cv), Some(cli_nbd)),
            (Ok(sv), Err(e)) => {
                let _ = sv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed to boot HTTP client microVM");
            }
            (Err(e), Ok(cv)) => {
                let _ = cv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed to boot HTTP server microVM");
            }
            (Err(e), Err(_)) => {
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed to boot HTTP server & client microVMs");
            }
        }
    } else {
        match RunningVm::boot(srv_vm_cfg).await {
            Ok(sv) => (sv, None, None),
            Err(e) => {
                let _ = srv_nbd.shutdown().await;
                return Err(e).context("failed to boot HTTP server microVM");
            }
        }
    };

    let base_url = if client_vm_opt.is_some() {
        format!("http://10.77.0.1:{}", cfg.service.port)
    } else {
        format!("http://127.0.0.1:{}", cfg.service.port)
    };

    // Execute live phase inside a closure-equivalent async block so ANY early `?` error
    // tears down Server VM, Client VM, NBD servers, and net switch cleanly!
    let mut attempts: Vec<TransferAttempt> = Vec::new();
    let mut op_flush_milestones: Vec<(u64, u64, usize, usize)> = Vec::new();
    let mut post_seed_flush_epoch = 0u64;
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut live_violations = Vec::new();
    let mut live_budget_exceeded = false;

    let live_res: Result<()> = async {
        // Start unmodified HTTP service + optional sidecars on Server VM 1.
        start_service_stack(&mut srv_vm, &cfg.service, &resolved_disks, cfg.accel, use_two_vm_net)
            .await?;

        // Seed initial accounts cleanly before enabling NBD barrier recording.
        let (seed_method, seed_path) = parse_method_path(&cfg.workload.http.seed)?;
        let seed_url = format!("{base_url}{seed_path}");
        for acct in &cfg.workload.accounts {
            let body = render_template(
                &cfg.workload.http.seed_body,
                &[
                    ("account", acct.clone()),
                    ("initial_balance", cfg.workload.initial_balance.to_string()),
                ],
            );
            let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
            let (_, resp) =
                send_http_via_vm(caller, &seed_method, &seed_url, &BTreeMap::new(), &body, 1, 5_000)
                    .await?;
            let ok = resp.as_ref().is_some_and(|r| matches!(r.status, Some(200..=299)));
            if !ok {
                bail!("failed to seed account {acct:?}: {resp:?}");
            }
        }

        let _ = srv_vm.trigger_writeback().await;
        post_seed_flush_epoch = srv_nbd.flushes_seen();
        writes_before_workload = srv_nbd.writes_seen();
        if cfg.faults.power_cut {
            srv_nbd.set_barrier_recording(true);
        }

        // Execute transfers with network chaos (TCP-payload response blackhole + retry,
        // concurrent duplicate storm) and record flush-epoch progress per transfer.
        let (tx_method, tx_path) = parse_method_path(&cfg.workload.http.transfer)?;
        let tx_url = format!("{base_url}{tx_path}");
        let mut attempt_seq = 1u64;

        for (idx, pt) in transfers.iter().enumerate() {
            let body = render_template(
                &cfg.workload.http.transfer_body,
                &[
                    ("from", pt.from.clone()),
                    ("to", pt.to.clone()),
                    ("amount", pt.amount.to_string()),
                    ("idempotency_key", pt.key.clone()),
                ],
            );
            let mut headers = BTreeMap::new();
            headers.insert(cfg.workload.http.idempotency_header.clone(), pt.key.clone());

            let att_before = attempts.len();
            let flush_before = srv_nbd.flushes_seen();

            let do_enospc = cfg.faults.enospc && transfers.len() >= 3 && idx + 1 == transfers.len();
            if do_enospc {
                // Sample pre-ENOSPC disk writes BEFORE filling disk so ENOSPC filler never masks MisconfiguredDataMount!
                let _ = srv_vm.trigger_writeback().await;
                writes_after_workload = srv_nbd.writes_seen();
                srv_vm
                    .fill_disk(cfg.faults.enospc_leave_bytes)
                    .await
                    .context("ledger gate ENOSPC fill_disk failed")?;
            }

            let do_blackhole =
                !do_enospc && cfg.faults.network_chaos && (idx == 2 || (transfers.len() >= 8 && idx == 6));
            let do_concurrent_dup =
                !do_enospc && cfg.faults.network_chaos && (idx == 3 || (transfers.len() >= 8 && idx == 7));
            let do_lossy_link = !do_enospc && cfg.faults.network_chaos && idx == 4;

            if do_blackhole {
                if let Some(s) = sw.as_ref() {
                    // Real TCP-payload asymmetric response blackhole: TCP SYN/SYN-ACK completes,
                    // Client 10 delivers the HTTP POST payload to Server 1 (server commits!),
                    // and the switch atomically blocks Server 1 -> Client 10 HTTP 200 OK!
                    s.block_after_tcp_payload(10, 1, 1, 10);
                    let inv = start.elapsed().as_nanos() as u64;
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r1) =
                        send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 1, 900)
                            .await?;
                    let ret = start.elapsed().as_nanos() as u64;
                    let out1 = r1
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_http_attempt(&a))
                        .unwrap_or(TransferOutcome::Indeterminate {
                            reason: "response blackhole timeout".to_string(),
                        });
                    attempts.push(TransferAttempt {
                        attempt_id: attempt_seq,
                        idempotency_key: pt.key.clone(),
                        from_account: pt.from.clone(),
                        to_account: pt.to.clone(),
                        amount: pt.amount,
                        client_id: 10,
                        target_node: 1,
                        invoke_ns: inv,
                        return_ns: ret,
                        outcome: out1,
                    });
                    attempt_seq += 1;
                    s.heal_all();
                    // Retry identical POST + Idempotency-Key on a fresh TCP connection!
                    let inv2 = start.elapsed().as_nanos() as u64;
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r2) =
                        send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 1, 4_000)
                            .await?;
                    let ret2 = start.elapsed().as_nanos() as u64;
                    let out2 = r2
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_http_attempt(&a))
                        .unwrap_or(TransferOutcome::Indeterminate {
                            reason: "retry failed".to_string(),
                        });
                    attempts.push(TransferAttempt {
                        attempt_id: attempt_seq,
                        idempotency_key: pt.key.clone(),
                        from_account: pt.from.clone(),
                        to_account: pt.to.clone(),
                        amount: pt.amount,
                        client_id: 10,
                        target_node: 1,
                        invoke_ns: inv2,
                        return_ns: ret2,
                        outcome: out2,
                    });
                    attempt_seq += 1;
                } else {
                    // Single-VM TCG loopback fallback: sequential duplicate retry with identical Idempotency-Key.
                    for _ in 0..2 {
                        let inv = start.elapsed().as_nanos() as u64;
                        let (_, r) = send_http_via_vm(
                            &mut srv_vm,
                            &tx_method,
                            &tx_url,
                            &headers,
                            &body,
                            1,
                            5_000,
                        )
                        .await?;
                        let ret = start.elapsed().as_nanos() as u64;
                        let out = r
                            .and_then(|resp| resp.attempts.into_iter().next())
                            .map(|a| classify_http_attempt(&a))
                            .unwrap_or(TransferOutcome::Indeterminate {
                                reason: "loopback retry failed".to_string(),
                            });
                        attempts.push(TransferAttempt {
                            attempt_id: attempt_seq,
                            idempotency_key: pt.key.clone(),
                            from_account: pt.from.clone(),
                            to_account: pt.to.clone(),
                            amount: pt.amount,
                            client_id: 1,
                            target_node: 1,
                            invoke_ns: inv,
                            return_ns: ret,
                            outcome: out,
                        });
                        attempt_seq += 1;
                    }
                }
            } else if do_concurrent_dup {
                // Keep zero packet drop/delay during concurrent duplicate storms so TCP SYNs
                // never hit Linux's 1000ms RTO and de-synchronize the TOCTOU race window.
                if let Some(s) = sw.as_ref() {
                    s.set_duplicate_pct(15);
                }
                let inv = start.elapsed().as_nanos() as u64;
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) =
                    send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 3, 5_000)
                        .await?;
                let ret = start.elapsed().as_nanos() as u64;
                if let Some(s) = sw.as_ref() {
                    s.heal_all();
                }
                let sub_atts = r.map(|resp| resp.attempts).unwrap_or_default();
                if sub_atts.is_empty() {
                    attempts.push(TransferAttempt {
                        attempt_id: attempt_seq,
                        idempotency_key: pt.key.clone(),
                        from_account: pt.from.clone(),
                        to_account: pt.to.clone(),
                        amount: pt.amount,
                        client_id: 10,
                        target_node: 1,
                        invoke_ns: inv,
                        return_ns: ret,
                        outcome: TransferOutcome::Indeterminate {
                            reason: "concurrent dup storm failed".to_string(),
                        },
                    });
                    attempt_seq += 1;
                } else {
                    for a in sub_atts {
                        attempts.push(TransferAttempt {
                            attempt_id: attempt_seq,
                            idempotency_key: pt.key.clone(),
                            from_account: pt.from.clone(),
                            to_account: pt.to.clone(),
                            amount: pt.amount,
                            client_id: 10,
                            target_node: 1,
                            invoke_ns: inv,
                            return_ns: ret,
                            outcome: classify_http_attempt(&a),
                        });
                        attempt_seq += 1;
                    }
                }
            } else {
                if let Some(s) = sw.as_ref().filter(|_| do_lossy_link) {
                    s.set_drop_pct(5);
                    s.set_delay_ms(10);
                }
                let inv = start.elapsed().as_nanos() as u64;
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) =
                    send_http_via_vm(caller, &tx_method, &tx_url, &headers, &body, 1, 5_000)
                        .await?;
                let ret = start.elapsed().as_nanos() as u64;
                if let Some(s) = sw.as_ref().filter(|_| do_lossy_link) {
                    s.heal_all();
                }
                let out = r
                    .and_then(|resp| resp.attempts.into_iter().next())
                    .map(|a| classify_http_attempt(&a))
                    .unwrap_or(TransferOutcome::Indeterminate {
                        reason: "transfer HTTP call failed".to_string(),
                    });
                attempts.push(TransferAttempt {
                    attempt_id: attempt_seq,
                    idempotency_key: pt.key.clone(),
                    from_account: pt.from.clone(),
                    to_account: pt.to.clone(),
                    amount: pt.amount,
                    client_id: if client_vm_opt.is_some() { 10 } else { 1 },
                    target_node: 1,
                    invoke_ns: inv,
                    return_ns: ret,
                    outcome: out,
                });
                attempt_seq += 1;
            }

            if do_enospc {
                srv_vm
                    .release_disk()
                    .await
                    .context("ledger gate ENOSPC release_disk failed")?;
            }

            let flush_after = srv_nbd.flushes_seen();
            op_flush_milestones.push((flush_before, flush_after, att_before, attempts.len()));
        }

        let all_keys: Vec<String> = transfers.iter().map(|t| t.key.clone()).collect();
        let live_snap = {
            let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
            query_ledger_snapshot(
                caller,
                &base_url,
                &cfg.workload.http,
                &all_keys,
                1,
                "live",
                start,
            )
            .await
        };

        match live_snap {
            Ok(snap) => {
                let lv = evaluate_ledger_oracle(&ledger_spec, &attempts, &[], &[snap]);
                if lv.budget_exceeded {
                    live_budget_exceeded = true;
                }
                if !lv.violations.is_empty() {
                    live_violations = lv.violations;
                }
            }
            Err(e) => {
                live_violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("live balances query failed: {e:#}"),
                });
            }
        }

        let _ = srv_vm.trigger_writeback().await;
        if writes_after_workload == 0 {
            writes_after_workload = srv_nbd.writes_seen();
        }
        Ok(())
    }
    .await;

    // ALWAYS freeze NBD, SIGKILL VMs, and shut down switch cleanly (even on live_res Err!).
    srv_nbd.freeze();
    if let Some(cv) = client_vm_opt.take() {
        let _ = cv.kill_hard().await;
    }
    if let Some(cn) = client_nbd_opt {
        let _ = cn.shutdown().await;
    }
    let _ = srv_vm.kill_hard().await;
    let srv_store_res = srv_nbd.shutdown().await;
    if let Some(sw_h) = sw {
        sw_h.shutdown().await;
    }
    live_res?;
    let srv_store = srv_store_res?;

    let live_committed = attempts
        .iter()
        .filter(|a| matches!(a.outcome, TransferOutcome::Committed { .. }))
        .map(|a| a.idempotency_key.as_str())
        .collect::<BTreeSet<_>>()
        .len();

    if live_committed > 0
        && writes_after_workload == writes_before_workload
        && live_violations.is_empty()
    {
        live_violations.push(Violation {
            kind: ViolationKind::RecoveryHealthViolation,
            message: format!(
                "MisconfiguredDataMount: service committed {live_committed} transfers but wrote 0 sectors to the NBD ext4 data disk (ensure DB/state path is listed in `data_mounts`!)"
            ),
        });
    }

    if !live_violations.is_empty() {
        return finalize_http_failure(
            cfg,
            base_disk,
            &tools_sha256,
            live_violations,
            "live_network",
            None,
            false,
            false,
            None,
            None,
            &attempts,
            &[],
            attempts.len(),
            live_committed,
            0,
            0,
            srv_store.barriers().len(),
            start,
        );
    }

    if !cfg.faults.power_cut {
        let mut inconclusive_reason = None;
        if live_committed == 0 {
            live_budget_exceeded = true;
            inconclusive_reason = Some(format!(
                "0/{} live transfers committed (check endpoint routes/auth or pass --env KEY=VAL) — refusing vacuous PASS",
                attempts.len()
            ));
        } else if srv_store.barriers_dropped() > 0 {
            live_budget_exceeded = true;
            inconclusive_reason = Some(format!(
                "NBD dropped {} pre-flush barriers (exceeded cap) — refusing incomplete PASS",
                srv_store.barriers_dropped()
            ));
        } else if srv_store.volatile_bytes_evicted() > 0 {
            live_budget_exceeded = true;
            inconclusive_reason = Some(format!(
                "NBD evicted {} volatile write bytes (exceeded 128 MiB volatile cap) — refusing incomplete PASS",
                srv_store.volatile_bytes_evicted()
            ));
        }
        return Ok(HttpGateReport {
            passed: !live_budget_exceeded,
            budget_exceeded: live_budget_exceeded,
            inconclusive_reason,
            service_name: cfg.service.name.clone(),
            accel: cfg.accel,
            live_transfers_attempted: attempts.len(),
            live_transfers_committed: live_committed,
            crash_states_evaluated: 0,
            crash_states_failed: 0,
            barriers_captured: srv_store.barriers().len(),
            wall_ms: start.elapsed().as_millis() as u64,
            violations: Vec::new(),
            failure_signature: None,
            saved_seed: None,
            has_exact_disk_patch: false,
        });
    }

    // Coverage precondition (`RC-1 / O-1`): refuse vacuous PASS when 0 transfers committed!
    if live_committed == 0 {
        return Ok(HttpGateReport {
            passed: false,
            budget_exceeded: true,
            inconclusive_reason: Some(format!(
                "0/{} live transfers committed (check endpoint routes/auth or pass --env KEY=VAL) — refusing vacuous PASS",
                attempts.len()
            )),
            service_name: cfg.service.name.clone(),
            accel: cfg.accel,
            live_transfers_attempted: attempts.len(),
            live_transfers_committed: 0,
            crash_states_evaluated: 0,
            crash_states_failed: 0,
            barriers_captured: srv_store.barriers().len(),
            wall_ms: start.elapsed().as_millis() as u64,
            violations: Vec::new(),
            failure_signature: None,
            saved_seed: None,
            has_exact_disk_patch: false,
        });
    }

    // Phase 2: Build deduplicated post-seed crash disks from NBD PreFlushBarriers + final cut!
    struct CrashCandidate {
        label: String,
        flush_num: u64,
        is_torn_4k: bool,
        is_keep_all: bool,
        snapshot: DurableSnapshot,
        attempts_at_cut: Vec<TransferAttempt>,
        do_post_crash_retry: bool,
    }

    let mut candidates: Vec<CrashCandidate> = Vec::new();
    let mut seen_disks: BTreeSet<(String, String)> = BTreeSet::new();

    let post_seed_barriers: Vec<_> = srv_store
        .barriers()
        .iter()
        .filter(|b| b.flush_epoch_after > post_seed_flush_epoch)
        .collect();

    let max_barriers = if cfg.accel.is_tcg() {
        2usize
    } else {
        12usize
    };
    let mut selected_indices = select_evenly_spaced(post_seed_barriers.len(), max_barriers);
    // Replay fidelity (`RC-1 / B-2`): always include the recorded failing barrier index even under TCG!
    let mut replay_target_found = false;
    if let Some(target_f) = replay_target.and_then(|rt| rt.barrier_flush) {
        if let Some(pos) = post_seed_barriers
            .iter()
            .position(|b| b.flush_epoch_after == target_f)
        {
            replay_target_found = true;
            if !selected_indices.contains(&pos) {
                selected_indices.push(pos);
                selected_indices.sort_unstable();
            }
        }
    }

    let mut applied_torn_4k = false;
    let mut applied_keep_all = false;
    for &b_idx in &selected_indices {
        let bar = post_seed_barriers[b_idx];
        let flush_before_bar = bar.flush_epoch_after.saturating_sub(1);
        // Map barrier flush_epoch back to attempts already completed vs in-flight at that exact flush!
        let mut cut_attempts = Vec::new();
        for &(f_before, f_after, a_before, a_after) in &op_flush_milestones {
            if f_after <= flush_before_bar {
                // Fully completed BEFORE this flush barrier -> keep original outcomes!
                cut_attempts.extend(attempts[a_before..a_after].iter().cloned());
            } else if f_before <= flush_before_bar {
                // In-flight DURING this flush barrier -> mark Indeterminate so 0 or 1 is valid!
                for a in &attempts[a_before..a_after] {
                    let mut c = a.clone();
                    c.outcome = TransferOutcome::Indeterminate {
                        reason: format!("in-flight at NBD flush barrier #{}", bar.flush_epoch_after),
                    };
                    cut_attempts.push(c);
                }
            }
        }

        let require_torn = replay_target.is_some_and(|rt| rt.require_torn_4k);
        let require_keep_all = replay_target
            .is_some_and(|rt| rt.require_keep_all || cfg.faults.branches_per_barrier >= 3);
        let mut policies = vec![CrashPolicy::DropAllUnflushed];
        if (!cfg.accel.is_tcg() && cfg.faults.branches_per_barrier >= 2 && cfg.faults.torn_4k)
            || require_torn
        {
            policies.push(CrashPolicy::TornWrite4K {
                keep_prob_pct: 60,
                tear_prob_pct: 70,
                pattern: Tear4kPattern::Random,
            });
        }
        if (!cfg.accel.is_tcg() && cfg.faults.branches_per_barrier >= 3) || require_keep_all {
            policies.push(CrashPolicy::KeepAllUnflushed);
        }

        for (p_idx, policy) in policies.iter().enumerate() {
            let is_torn_4k = matches!(policy, CrashPolicy::TornWrite4K { .. });
            let is_keep_all = matches!(policy, CrashPolicy::KeepAllUnflushed);
            applied_torn_4k |= is_torn_4k;
            applied_keep_all |= is_keep_all;
            let policy_tag: u64 = match policy {
                CrashPolicy::DropAllUnflushed => 0,
                CrashPolicy::TornWrite4K { .. } => 1,
                CrashPolicy::KeepAllUnflushed => 2,
                _ => p_idx as u64,
            };
            // Key tear RNG on `bar.flush_epoch_after` + policy tag so KVM vs TCG sampling produces identical cuts (`B-2`).
            let seed = cfg.faults.base_seed ^ (bar.flush_epoch_after << 16) ^ policy_tag;
            let outcome = apply_crash(
                &bar.durable_before_flush,
                &bar.volatile_before_flush,
                policy,
                seed,
            );
            let sha = outcome.post_crash_disk_sha256;
            let outcome_digest = canonical_attempts_digest(&cut_attempts);
            if seen_disks.insert((sha, outcome_digest)) {
                candidates.push(CrashCandidate {
                    label: format!("barrier_flush_{}", bar.flush_epoch_after),
                    flush_num: bar.flush_epoch_after,
                    is_torn_4k,
                    is_keep_all,
                    snapshot: outcome.snapshot,
                    attempts_at_cut: cut_attempts.clone(),
                    do_post_crash_retry: false,
                });
            }
        }
    }

    // ALWAYS include the final post-workload cut (even if zero flushes happened -> catches sync-off!)
    // AND run post-crash reboot retry on it to kill in-memory idempotency caches!
    let final_outcome = apply_crash(
        srv_store.durable_snapshot(),
        srv_store.volatile_ops(),
        &CrashPolicy::DropAllUnflushed,
        cfg.faults.base_seed ^ 0xF1FA1,
    );
    candidates.push(CrashCandidate {
        label: "post_workload_cut".to_string(),
        flush_num: srv_store.metrics().flushes + 1,
        is_torn_4k: false,
        is_keep_all: false,
        snapshot: final_outcome.snapshot,
        attempts_at_cut: attempts.clone(),
        do_post_crash_retry: cfg.faults.network_chaos,
    });

    // Pick the last committed transfer for post-crash idempotency retry test.
    let last_committed_tx: Option<PlannedTransfer> = transfers
        .iter()
        .rev()
        .find(|pt| {
            attempts
                .iter()
                .any(|a| a.idempotency_key == pt.key && matches!(a.outcome, TransferOutcome::Committed { .. }))
        })
        .map(|pt| PlannedTransfer {
            key: pt.key.clone(),
            from: pt.from.clone(),
            to: pt.to.clone(),
            amount: pt.amount,
        });

    let total_candidates = candidates.len();
    let jobs = if cfg.accel.is_tcg() {
        1
    } else {
        cfg.jobs.max(1)
    };
    let sem = Arc::new(Semaphore::new(jobs));
    let mut join_set = JoinSet::new();
    let disks_arc = Arc::new(resolved_disks);

    for (idx, cand) in candidates.into_iter().enumerate() {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let assets_c = assets.clone();
        let svc_c = cfg.service.clone();
        let wl_c = cfg.workload.clone();
        let lspec_c = ledger_spec.clone();
        let disks_c = Arc::clone(&disks_arc);
        let sq_check_c = cfg.sqlite_integrity_check.clone();
        let accel_c = cfg.accel;
        let retry_tx_c = if cand.do_post_crash_retry {
            last_committed_tx.as_ref().map(|pt| PlannedTransfer {
                key: pt.key.clone(),
                from: pt.from.clone(),
                to: pt.to.clone(),
                amount: pt.amount,
            })
        } else {
            None
        };
        let work_dir = work_root.join(format!("rec-{idx}"));

        join_set.spawn(async move {
            let _permit = permit;
            let res = evaluate_http_recovery_candidate(
                &assets_c,
                &svc_c,
                &wl_c,
                &lspec_c,
                &disks_c,
                sq_check_c.as_deref(),
                accel_c,
                &work_dir,
                cand.snapshot.clone(),
                cand.attempts_at_cut.clone(),
                retry_tx_c.as_ref(),
                &cand.label,
            )
            .await;
            (idx, cand, retry_tx_c.map(|t| t.key), res)
        });
    }

    type RecoverySlot = (CrashCandidate, Option<String>, Vec<Violation>, bool);
    let mut ordered_results: Vec<Option<RecoverySlot>> =
        (0..total_candidates).map(|_| None).collect();
    let mut worker_err = None;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, cand, retry_key, Ok((viols, hit_budget)))) => {
                ordered_results[idx] = Some((cand, retry_key, viols, hit_budget));
            }
            Ok((_, _, _, Err(e))) => {
                worker_err = Some(e);
                join_set.shutdown().await;
                break;
            }
            Err(e) => {
                worker_err = Some(anyhow::anyhow!("recovery worker panicked: {e}"));
                join_set.shutdown().await;
                break;
            }
        }
    }
    if let Some(e) = worker_err {
        return Err(e);
    }

    let mut evaluated = 0usize;
    let mut failed = 0usize;
    let mut any_budget_exceeded = live_budget_exceeded;
    let mut first_fail: Option<(CrashCandidate, Option<String>, Vec<Violation>)> = None;

    for (cand, retry_key, viols, hit_budget) in ordered_results.into_iter().flatten() {
        evaluated += 1;
        any_budget_exceeded |= hit_budget;
        if !viols.is_empty() {
            failed += 1;
            if first_fail.is_none() {
                first_fail = Some((cand, retry_key, viols));
            }
        }
    }

    if let Some((cand, retry_key, viols)) = first_fail {
        let patch = if cand.snapshot.dirty_sector_count() <= 150_000 {
            Some(CowDiskPatch::from_snapshot(&cand.snapshot)?)
        } else {
            None
        };
        return finalize_http_failure(
            cfg,
            base_disk,
            &tools_sha256,
            viols,
            &cand.label,
            Some(cand.flush_num),
            cand.is_torn_4k,
            cand.is_keep_all,
            patch,
            retry_key,
            &cand.attempts_at_cut,
            &[],
            attempts.len(),
            live_committed,
            evaluated,
            failed,
            srv_store.barriers().len(),
            start,
        );
    }

    let mut inconclusive_reason = None;
    if srv_store.barriers_dropped() > 0 {
        any_budget_exceeded = true;
        inconclusive_reason = Some(format!(
            "NBD dropped {} pre-flush barriers (exceeded recording cap) — refusing incomplete PASS",
            srv_store.barriers_dropped()
        ));
    } else if srv_store.volatile_bytes_evicted() > 0 {
        any_budget_exceeded = true;
        inconclusive_reason = Some(format!(
            "NBD evicted {} volatile write bytes (exceeded 128 MiB volatile cap) — refusing incomplete PASS",
            srv_store.volatile_bytes_evicted()
        ));
    } else if let Some(rt) = replay_target {
        if rt.expect_barrier_phase && post_seed_barriers.is_empty() {
            any_budget_exceeded = true;
            inconclusive_reason = Some(
                "replay captured 0 post-seed NBD flush barriers — cannot verify barrier_flush_* fix"
                    .to_string(),
            );
        } else if let Some(target_f) = rt
            .barrier_flush
            .filter(|_| !replay_target_found && selected_indices.len() < post_seed_barriers.len())
        {
            any_budget_exceeded = true;
            inconclusive_reason = Some(format!(
                "replay did not observe recorded barrier flush #{target_f} and subsampled {}/{} barriers — cannot verify fix without full barrier coverage",
                selected_indices.len(),
                post_seed_barriers.len()
            ));
        } else if rt.require_torn_4k && !applied_torn_4k {
            any_budget_exceeded = true;
            inconclusive_reason = Some(
                "replay did not evaluate required TornWrite4K policy — refusing vacuous PASS"
                    .to_string(),
            );
        } else if rt.require_keep_all && !applied_keep_all {
            any_budget_exceeded = true;
            inconclusive_reason = Some(
                "replay did not evaluate required KeepAllUnflushed policy — refusing vacuous PASS"
                    .to_string(),
            );
        }
    }
    if inconclusive_reason.is_none() && any_budget_exceeded {
        inconclusive_reason = Some("ledger oracle subset-sum budget exceeded".to_string());
    }

    Ok(HttpGateReport {
        passed: !any_budget_exceeded,
        budget_exceeded: any_budget_exceeded,
        inconclusive_reason,
        service_name: cfg.service.name.clone(),
        accel: cfg.accel,
        live_transfers_attempted: attempts.len(),
        live_transfers_committed: live_committed,
        crash_states_evaluated: evaluated,
        crash_states_failed: failed,
        barriers_captured: srv_store.barriers().len(),
        wall_ms: start.elapsed().as_millis() as u64,
        violations: Vec::new(),
        failure_signature: None,
        saved_seed: None,
        has_exact_disk_patch: false,
    })
}

fn canonical_attempts_digest(cut_attempts: &[TransferAttempt]) -> String {
    let mut h = Sha256::new();
    for a in cut_attempts {
        let tag = match &a.outcome {
            TransferOutcome::Committed { .. } => "C",
            TransferOutcome::Rejected { .. } => "R",
            TransferOutcome::Indeterminate { .. } => "I",
        };
        h.update(
            format!(
                "{}:{}:{}:{}:{}|",
                a.idempotency_key, a.from_account, a.to_account, a.amount, tag
            )
            .as_bytes(),
        );
    }
    let bytes = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in &bytes[..16] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_http_recovery_candidate(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    wl: &HttpLedgerWorkloadSpec,
    ledger_spec: &LedgerSpec,
    disks: &ResolvedServiceDisks,
    sqlite_integrity_check: Option<&str>,
    accel: VmAccel,
    work_dir: &Path,
    crashed_snapshot: DurableSnapshot,
    mut cut_attempts: Vec<TransferAttempt>,
    post_crash_retry_tx: Option<&PlannedTransfer>,
    phase: &str,
) -> Result<(Vec<Violation>, bool)> {
    std::fs::create_dir_all(work_dir)?;
    let nbd_sock = work_dir.join("nbd.sock");
    let store = BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot());
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, work_dir, accel);
    vm_cfg.memory_mb = svc.memory_mb;
    vm_cfg.tools_disk = disks.tools_disk.clone();
    vm_cfg.container_disks = disks.container_disks.clone();
    vm_cfg.require_mount_ok = false;

    // Host/QEMU boot failure is a HARNESS error (exit 1), NEVER a target app violation (exit 2) (`RC-2 / O-12`)!
    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e.context(format!("recovery VM harness failed to boot at {phase}")));
        }
    };

    let mut violations = Vec::new();
    let mut budget_exceeded = false;

    let body_res: Result<()> = async {
        let ready = vm.ready_info().clone();
        if !ready.mount_ok {
            violations.push(Violation {
                kind: ViolationKind::MountFailure,
                message: format!(
                    "ext4 mount failed after power-cut at {phase}: {:?}",
                    ready.mount_err
                ),
            });
            return Ok(());
        }

        // Restart unmodified HTTP service / container pod on crashed disk BEFORE sqlite_verify
        // so UID-0 sqlite3 never creates root:root `-shm` files before non-root containers start!
        if let Err(e) = start_service_stack(&mut vm, svc, disks, accel, false).await {
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("HTTP service failed to restart at {phase}: {e:#}"),
            });
            return Ok(());
        }

        let base_url = format!("http://127.0.0.1:{}", svc.port);
        let keys: Vec<String> = cut_attempts
            .iter()
            .map(|a| a.idempotency_key.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let t0 = Instant::now();

        match query_ledger_snapshot(&mut vm, &base_url, &wl.http, &keys, 2, phase, t0).await {
            Ok(snap) => {
                let v = evaluate_ledger_oracle(ledger_spec, &cut_attempts, &[], &[snap]);
                budget_exceeded |= v.budget_exceeded;
                if !v.violations.is_empty() {
                    violations.extend(v.violations);
                }
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("post-crash balances query failed at {phase}: {e:#}"),
                });
            }
        }

        // Post-crash reboot retry killer (kills in-memory HashMap/LRU idempotency caches!).
        if violations.is_empty() {
            if let Some(retry_tx) = post_crash_retry_tx {
                let (tx_method, tx_path) = parse_method_path(&wl.http.transfer)?;
                let tx_url = format!("{base_url}{tx_path}");
                let body = render_template(
                    &wl.http.transfer_body,
                    &[
                        ("from", retry_tx.from.clone()),
                        ("to", retry_tx.to.clone()),
                        ("amount", retry_tx.amount.to_string()),
                        ("idempotency_key", retry_tx.key.clone()),
                    ],
                );
                let mut headers = BTreeMap::new();
                headers.insert(wl.http.idempotency_header.clone(), retry_tx.key.clone());
                let (_, r) =
                    send_http_via_vm(&mut vm, &tx_method, &tx_url, &headers, &body, 1, 5_000)
                        .await?;
                let out = r
                    .and_then(|resp| resp.attempts.into_iter().next())
                    .map(|a| classify_http_attempt(&a))
                    .unwrap_or(TransferOutcome::Indeterminate {
                        reason: "post-crash retry failed".to_string(),
                    });
                cut_attempts.push(TransferAttempt {
                    attempt_id: (cut_attempts.len() as u64) + 1000,
                    idempotency_key: retry_tx.key.clone(),
                    from_account: retry_tx.from.clone(),
                    to_account: retry_tx.to.clone(),
                    amount: retry_tx.amount,
                    client_id: 1,
                    target_node: 1,
                    invoke_ns: t0.elapsed().as_nanos() as u64,
                    return_ns: t0.elapsed().as_nanos() as u64,
                    outcome: out,
                });

                match query_ledger_snapshot(
                    &mut vm,
                    &base_url,
                    &wl.http,
                    &keys,
                    3,
                    "post_crash_retry",
                    t0,
                )
                .await
                {
                    Ok(snap2) => {
                        let v2 = evaluate_ledger_oracle(ledger_spec, &cut_attempts, &[], &[snap2]);
                        budget_exceeded |= v2.budget_exceeded;
                        if !v2.violations.is_empty() {
                            violations.extend(v2.violations);
                        }
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("post-crash-retry balances query failed: {e:#}"),
                        });
                    }
                }
            }
        }

        // Stop service cleanly before optional SQLite integrity_check so UID-0 sqlite3
        // never races live connections or leaves root:root `-shm` files for non-root containers!
        let _ = vm.service_stop().await;
        if let Some(db_path) = sqlite_integrity_check {
            let db_rel = translate_sqlite_path_for_guest(db_path, svc);
            let has_committed = cut_attempts
                .iter()
                .any(|a| matches!(a.outcome, TransferOutcome::Committed { .. }));
            match vm.sqlite_verify_integrity_only(&db_rel).await {
                Ok(sv) => {
                    if (has_committed && !sv.db_exists)
                        || !sv.integrity_ok
                        || sv.remounted_ro
                        || sv.ext4_errors_count > 0
                    {
                        violations.push(Violation {
                            kind: ViolationKind::IntegrityCorruption,
                            message: format!(
                                "sqlite PRAGMA integrity_check failed for {db_rel:?} at {phase}: db_exists={} out={} remounted_ro={} ext4_errs={}",
                                sv.db_exists, sv.integrity_output, sv.remounted_ro, sv.ext4_errors_count
                            ),
                        });
                    }
                }
                Err(e) => {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!(
                            "sqlite_verify RPC failed for {db_rel:?} at {phase}: {e:#}"
                        ),
                    });
                }
            }
        }

        match vm.ext4_health().await {
            Ok((ro, errs)) => {
                if ro || errs > 0 {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!(
                            "ext4 health degraded at {phase}: remounted_ro={ro}, ext4_errors_count={errs}"
                        ),
                    });
                }
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("ext4_health RPC failed at {phase}: {e:#}"),
                });
            }
        }

        Ok(())
    }
    .await;

    if body_res.is_err() || !violations.is_empty() {
        let _ = vm.kill_hard().await;
    } else {
        let _ = vm.shutdown_graceful().await;
    }
    let _ = nbd.shutdown().await;
    body_res?;
    Ok((violations, budget_exceeded))
}

#[allow(clippy::too_many_arguments)]
fn finalize_http_failure(
    cfg: &HttpGateConfig,
    base_disk: &Arc<BaseDisk>,
    tools_sha256: &str,
    violations: Vec<Violation>,
    phase: &str,
    failing_barrier_flush: Option<u64>,
    failing_policy_torn_4k: bool,
    failing_policy_keep_all: bool,
    cow_patch: Option<CowDiskPatch>,
    post_crash_replay_key: Option<String>,
    cut_attempts: &[TransferAttempt],
    cut_webhook_attempts: &[WebhookAttempt],
    live_attempted: usize,
    live_committed: usize,
    evaluated: usize,
    failed: usize,
    barriers_captured: usize,
    start: Instant,
) -> Result<HttpGateReport> {
    let mut kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
    kinds.sort();
    kinds.dedup();
    let first_msg = violations
        .first()
        .map(|v| v.message.as_str())
        .unwrap_or("");
    let sig = HttpFailureSignature {
        violation_kinds: kinds.clone(),
        phase: phase.to_string(),
        failing_barrier_flush,
        failing_policy_torn_4k,
        failing_policy_keep_all,
        digest_sha256: compute_http_digest(&kinds, phase, first_msg),
    };

    let mut saved_seed = None;
    let mut has_exact_disk_patch = false;
    if let Some(out_dir) = &cfg.out_dir {
        std::fs::create_dir_all(out_dir)?;
        let seed_path = out_dir.join("bug.seed");
        let patch_file = if let Some(patch) = cow_patch {
            let name = "bug.seed.cow.json".to_string();
            std::fs::write(out_dir.join(&name), serde_json::to_string(&patch)?)?;
            has_exact_disk_patch = true;
            Some(name)
        } else {
            None
        };
        let (mut svc_spec, needs_env) = redact_service_for_seed(&cfg.service);
        if !tools_sha256.is_empty() {
            svc_spec.tools_sha256 = Some(tools_sha256.to_string());
        }
        let exact_disk_attempts: Vec<TransferAttempt> = if patch_file.is_some() {
            cut_attempts
                .iter()
                .map(sanitize_transfer_attempt_for_seed)
                .collect()
        } else {
            Vec::new()
        };
        let exact_disk_webhook_attempts: Vec<WebhookAttempt> = if patch_file.is_some() {
            cut_webhook_attempts
                .iter()
                .map(sanitize_webhook_attempt_for_seed)
                .collect()
        } else {
            Vec::new()
        };
        let mut seed = HttpServiceSeed {
            schema_version: SCHEMA_VERSION,
            kind: "http_service_seed".to_string(),
            nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
            service: svc_spec,
            workload: redact_ledger_workload_for_seed(&cfg.workload),
            webhook: cfg.webhook.as_ref().map(redact_webhook_for_seed),
            faults: cfg.faults.clone(),
            sqlite_integrity_check: cfg.sqlite_integrity_check.clone(),
            accel: cfg.accel,
            base_disk_sha256: base_disk.sha256().to_string(),
            expected_failure: sig.clone(),
            post_crash_replay_key,
            exact_disk_patch_file: patch_file,
            exact_disk_attempts,
            exact_disk_webhook_attempts,
            needs_env,
        };
        let pretty = serde_json::to_string_pretty(&seed)?;
        let mut encoded = if pretty.len() <= 4800 {
            pretty
        } else {
            serde_json::to_string(&seed)?
        };
        // Enforce `<5 KB` seed contract cleanly if an oversized attempt list ever exceeded 5120 B (`RC-3 / O-9`).
        if encoded.len() > 5120 {
            seed.exact_disk_attempts.clear();
            seed.exact_disk_webhook_attempts.clear();
            seed.exact_disk_patch_file = None;
            has_exact_disk_patch = false;
            encoded = serde_json::to_string(&seed)?;
        }
        std::fs::write(&seed_path, encoded)?;
        saved_seed = Some(seed_path.display().to_string());
    }

    Ok(HttpGateReport {
        passed: false,
        budget_exceeded: false,
        inconclusive_reason: None,
        service_name: cfg.service.name.clone(),
        accel: cfg.accel,
        live_transfers_attempted: live_attempted,
        live_transfers_committed: live_committed,
        crash_states_evaluated: evaluated,
        crash_states_failed: failed,
        barriers_captured,
        wall_ms: start.elapsed().as_millis() as u64,
        violations,
        failure_signature: Some(sig),
        saved_seed,
        has_exact_disk_patch,
    })
}

/// Replay a saved `http_service_seed` (`nemesis replay bug.seed [--exact-disk]`).
pub async fn replay_http_service_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    exact_disk: bool,
    accel_override: Option<VmAccel>,
    service_override: Option<HttpServiceSpec>,
) -> Result<HttpReplayResult> {
    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed to read HTTP service seed {}", seed_path.display()))?;
    let seed: HttpServiceSeed = serde_json::from_str(&raw)?;
    anyhow::ensure!(
        seed.kind == "http_service_seed",
        "expected http_service_seed, got {:?}",
        seed.kind
    );
    anyhow::ensure!(
        seed.schema_version == SCHEMA_VERSION,
        "unsupported http_service_seed schema_version {} (expected {})",
        seed.schema_version,
        SCHEMA_VERSION
    );

    // Auto-select matching base disk (checks caller disk, 32m base_ext4, and 256m base_ext4_256m).
    let effective_base_disk = if !seed.base_disk_sha256.is_empty()
        && base_disk.sha256() != seed.base_disk_sha256
    {
        let mut matched = None;
        let d32 = Arc::new(BaseDisk::from_file(&assets.base_ext4)?);
        if d32.sha256() == seed.base_disk_sha256 {
            matched = Some(d32);
        }
        if matched.is_none() {
            if let Some(p256) = assets.base_ext4_256m() {
                let d256 = Arc::new(BaseDisk::from_file(&p256)?);
                if d256.sha256() == seed.base_disk_sha256 {
                    matched = Some(d256);
                }
            }
        }
        matched.ok_or_else(|| {
            anyhow::anyhow!(
                "base disk SHA-256 mismatch: http_service_seed expects {}, does not match local 32m or 256m base disks",
                seed.base_disk_sha256
            )
        })?
    } else {
        Arc::clone(base_disk)
    };

    let accel = accel_override.unwrap_or(seed.accel);
    let mut service = service_override.unwrap_or_else(|| seed.service.clone());
    let seed_dir = seed_path.parent().unwrap_or_else(|| Path::new("."));
    // Always verify SHA-256 on ALL disks (callers update the overridden binary/image SHA while
    // keeping unchanged sidecar EROFS tamper checks strictly enforced!).
    let resolved_disks = resolve_and_verify_service_disks(&service, Some(seed_dir), true)?;
    if let Some(tp) = &resolved_disks.tools_disk {
        service.tools_img = tp.display().to_string();
    }
    for (idx, slot_opt) in resolved_disks.sidecar_slots.iter().enumerate() {
        if let Some(slot) = slot_opt {
            if let Some(cidx) = slot.strip_prefix('c').and_then(|s| s.parse::<usize>().ok()) {
                if let Some(ep) = resolved_disks.container_disks.get(cidx) {
                    service.sidecars[idx].erofs_img = Some(ep.display().to_string());
                }
            }
        }
    }
    if let Some(slot) = &resolved_disks.app_slot {
        if let Some(cidx) = slot.strip_prefix('c').and_then(|s| s.parse::<usize>().ok()) {
            if let Some(ep) = resolved_disks.container_disks.get(cidx) {
                service.erofs_img = Some(ep.display().to_string());
            }
        }
    }

    let start = Instant::now();
    if exact_disk {
        let patch_rel = seed.exact_disk_patch_file.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "HTTP seed {} has no exact_disk_patch_file (live-only or oversized DB disk); replay without --exact-disk",
                seed_path.display()
            )
        })?;
        let patch_path = resolve_confined_rel_path(seed_dir, patch_rel)?;
        let patch: CowDiskPatch = serde_json::from_str(&std::fs::read_to_string(&patch_path)?)?;
        let snap = patch.apply_to_base(effective_base_disk.as_ref().clone())?;
        let tmp = TempDirGuard::new("nemesis-http-exact")?;
        let (viols, inconclusive) = if let Some(wh) = &seed.webhook {
            let retry_evt = seed.post_crash_replay_key.as_deref().and_then(|rk| {
                plan_webhook_events(seed.workload.ops, wh)
                    .into_iter()
                    .find(|e| e.event_id == rk)
            });
            evaluate_webhook_recovery_candidate(
                assets,
                &service,
                wh,
                &resolved_disks,
                seed.sqlite_integrity_check.as_deref(),
                accel,
                tmp.path(),
                snap,
                seed.exact_disk_webhook_attempts.clone(),
                retry_evt.as_ref(),
                &seed.expected_failure.phase,
            )
            .await?
        } else {
            let ledger_spec = LedgerSpec {
                initial_balances: seed
                    .workload
                    .accounts
                    .iter()
                    .map(|a| (a.clone(), seed.workload.initial_balance))
                    .collect(),
                min_balance: seed.workload.min_balance,
            };
            let retry_tx = seed.post_crash_replay_key.as_deref().and_then(|rk| {
                plan_transfers(&seed.workload)
                    .ok()?
                    .into_iter()
                    .find(|t| t.key == rk)
            });
            evaluate_http_recovery_candidate(
                assets,
                &service,
                &seed.workload,
                &ledger_spec,
                &resolved_disks,
                seed.sqlite_integrity_check.as_deref(),
                accel,
                tmp.path(),
                snap,
                seed.exact_disk_attempts.clone(),
                retry_tx.as_ref(),
                &seed.expected_failure.phase,
            )
            .await?
        };
        let reproduced = !viols.is_empty();
        let mut kinds: Vec<ViolationKind> = viols.iter().map(|v| v.kind).collect();
        kinds.sort();
        kinds.dedup();
        let kinds_match = reproduced && kinds == seed.expected_failure.violation_kinds;
        return Ok(HttpReplayResult {
            reproduced_failure: reproduced,
            kinds_match,
            inconclusive,
            inconclusive_reason: if inconclusive {
                Some("oracle budget or pagination truncation exceeded during exact-disk replay".to_string())
            } else {
                None
            },
            wall_ms: start.elapsed().as_millis() as u64,
            violations: viols,
        });
    }

    // Refuse live replay if executable request payloads/URLs still contain `<REDACTED>` placeholders (`RC-1 / O-3`).
    if has_redacted_request_fields(&seed.workload, seed.webhook.as_ref()) {
        return Ok(HttpReplayResult {
            reproduced_failure: false,
            kinds_match: false,
            inconclusive: true,
            inconclusive_reason: Some(
                "seed contains <REDACTED> in executable HTTP request path/body; cannot verify live replay cleanly"
                    .to_string(),
            ),
            wall_ms: start.elapsed().as_millis() as u64,
            violations: Vec::new(),
        });
    }

    let safe_jobs = cap_jobs_for_memory(2, service.memory_mb);
    let expect_barrier_phase = seed.expected_failure.phase.starts_with("barrier_flush_");
    // Refuse cross-accelerator verify-fix on `barrier_flush_*` seeds (KVM samples up to 12 barriers
    // while TCG samples 2, so timing/sampling drift can hide an unfixed bug -> `P1-1`).
    if expect_barrier_phase && seed.accel.is_tcg() != accel.is_tcg() {
        return Ok(HttpReplayResult {
            reproduced_failure: false,
            kinds_match: false,
            inconclusive: true,
            inconclusive_reason: Some(format!(
                "seed failed at {} under {:?} but replay is running under {:?} (KVM vs TCG barrier sampling mismatch); re-run on matching accelerator or use --exact-disk",
                seed.expected_failure.phase, seed.accel, accel
            )),
            wall_ms: start.elapsed().as_millis() as u64,
            violations: Vec::new(),
        });
    }
    let replay_target = HttpReplayTarget {
        barrier_flush: if expect_barrier_phase {
            seed.expected_failure.failing_barrier_flush
        } else {
            None
        },
        expect_barrier_phase,
        require_torn_4k: seed.expected_failure.failing_policy_torn_4k
            || seed.expected_failure.phase.contains("torn"),
        require_keep_all: seed.expected_failure.failing_policy_keep_all,
    };
    let cfg = HttpGateConfig {
        service,
        workload: seed.workload,
        webhook: seed.webhook,
        faults: seed.faults,
        sqlite_integrity_check: seed.sqlite_integrity_check,
        accel,
        jobs: safe_jobs,
        out_dir: None,
    };
    let report = run_http_service_gate_inner(
        assets,
        &effective_base_disk,
        &cfg,
        Some(&replay_target),
    )
    .await?;
    let actual_kinds = report
        .failure_signature
        .as_ref()
        .map(|s| s.violation_kinds.clone())
        .unwrap_or_default();
    let reproduced = !report.violations.is_empty();
    let kinds_match = reproduced && actual_kinds == seed.expected_failure.violation_kinds;
    let mut inconclusive = report.budget_exceeded;
    let mut inconclusive_reason = report.inconclusive_reason;
    if !reproduced && !inconclusive && report.live_transfers_committed == 0 {
        inconclusive = true;
        inconclusive_reason = Some(format!(
            "0 live operations committed during replay (needs_env={:?}) — refusing vacuous FIX VERIFIED",
            seed.needs_env
        ));
    }
    Ok(HttpReplayResult {
        reproduced_failure: reproduced,
        kinds_match,
        inconclusive,
        inconclusive_reason,
        wall_ms: start.elapsed().as_millis() as u64,
        violations: report.violations,
    })
}

// ============================================================================
// Unified Generic Idempotent Webhook / CRUD Gate (`[workload.webhook]`)
// ============================================================================

#[derive(Debug, Clone)]
struct PlannedWebhookEvent {
    event_id: String,
    seq: u64,
    body: String,
    expected_fields: BTreeMap<String, serde_json::Value>,
}

fn plan_webhook_events(ops: usize, wh: &HttpWebhookWorkloadSpec) -> Vec<PlannedWebhookEvent> {
    let mut out = Vec::with_capacity(ops);
    for i in 0..ops {
        let seq = (i as u64) + 1;
        let event_id = format!("evt-{seq:04}");
        let body = render_template(
            &wh.body,
            &[
                ("event_id", event_id.clone()),
                ("key", event_id.clone()),
                ("idempotency_key", event_id.clone()),
                ("seq", seq.to_string()),
            ],
        );
        let mut expected_fields = BTreeMap::new();
        if !wh.check_fields.is_empty() {
            if let Ok(parsed_body) = serde_json::from_str::<serde_json::Value>(&body) {
                for f in &wh.check_fields {
                    if let Some(v) = json_get_path(&parsed_body, f) {
                        expected_fields.insert(f.clone(), v.clone());
                    }
                }
            }
        }
        out.push(PlannedWebhookEvent {
            event_id,
            seq,
            body,
            expected_fields,
        });
    }
    out
}

async fn query_webhook_observation(
    caller_vm: &mut RunningVm,
    base_url: &str,
    wh: &HttpWebhookWorkloadSpec,
    event_ids: &[String],
) -> Result<WebhookListObservation> {
    if let Some(list_ep) = &wh.list {
        let (method, path) = parse_method_path(list_ep)?;
        let url = format!("{base_url}{path}");
        let (out, parsed) =
            send_http_via_vm(caller_vm, &method, &url, &BTreeMap::new(), "", 1, 5_000).await?;
        let resp = parsed.ok_or_else(|| {
            anyhow::anyhow!(
                "webhook list GET {url} failed (ok={} timed_out={} err={:?})",
                out.ok,
                out.timed_out,
                out.error
            )
        })?;
        if !matches!(resp.status, Some(200..=299)) {
            bail!(
                "webhook list {url} returned non-2xx {:?}: {}",
                resp.status,
                resp.body.trim()
            );
        }
        return parse_webhook_list_json(&resp.body, &wh.list_path, &wh.match_field);
    }

    if let Some(lookup_tpl) = &wh.lookup {
        let (method, path_tpl) = parse_method_path(lookup_tpl)?;
        let mut items_by_key: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
        for eid in event_ids {
            let path = render_template(
                &path_tpl,
                &[
                    ("event_id", eid.clone()),
                    ("key", eid.clone()),
                    ("idempotency_key", eid.clone()),
                ],
            );
            let url = format!("{base_url}{path}");
            let (out, parsed) =
                send_http_via_vm(caller_vm, &method, &url, &BTreeMap::new(), "", 1, 4_000).await?;
            let resp = parsed.ok_or_else(|| {
                anyhow::anyhow!(
                    "webhook lookup {url} failed (ok={} timed_out={} err={:?})",
                    out.ok,
                    out.timed_out,
                    out.error
                )
            })?;
            match resp.status {
                Some(200..=299) => {
                    let val = if resp.body.trim().is_empty() {
                        serde_json::json!({ &wh.match_field: eid })
                    } else {
                        serde_json::from_str::<serde_json::Value>(&resp.body).with_context(|| {
                            format!(
                                "webhook lookup {url} returned HTTP 2xx with corrupt non-JSON body: {:?}",
                                resp.body.trim()
                            )
                        })?
                    };
                    items_by_key.entry(eid.clone()).or_default().push(val);
                }
                Some(404) => {}
                other => {
                    bail!(
                        "webhook lookup {url} returned unexpected status {other:?}: {}",
                        resp.body.trim()
                    );
                }
            }
        }
        return Ok(WebhookListObservation {
            items_by_key,
            truncated: false,
        });
    }

    bail!("[workload.webhook] must configure at least one of `list` or `lookup`")
}

fn canonical_webhook_attempts_digest(cut_attempts: &[WebhookAttempt]) -> String {
    let mut h = Sha256::new();
    for a in cut_attempts {
        let tag = match &a.outcome {
            WebhookOutcome::Committed => "C",
            WebhookOutcome::Rejected { .. } => "R",
            WebhookOutcome::Indeterminate { .. } => "I",
        };
        h.update(format!("{}:{}:{}|", a.event_id, a.seq, tag).as_bytes());
    }
    let bytes = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in &bytes[..16] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

async fn run_webhook_http_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
    wh: &HttpWebhookWorkloadSpec,
    replay_target: Option<&HttpReplayTarget>,
) -> Result<HttpGateReport> {
    assets.validate()?;
    let resolved_disks = resolve_and_verify_service_disks(&cfg.service, None, true)?;
    let tools_sha256 = resolved_disks.tools_sha256.clone();
    let events = plan_webhook_events(cfg.workload.ops.max(1), wh);
    let can_test_idempotency = wh.idempotent
        && (!wh.idempotency_header.trim().is_empty()
            || wh.body.contains("{{event_id}}")
            || wh.body.contains("{{key}}")
            || wh.body.contains("{{idempotency_key}}")
            || wh.mutate.contains("{{event_id}}")
            || wh.mutate.contains("{{key}}")
            || wh.mutate.contains("{{idempotency_key}}"));

    let start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-webhook-gate")?;
    let work_root = tmp.path().to_path_buf();

    let use_two_vm_net = cfg.accel == VmAccel::Kvm && cfg.faults.network_chaos;
    let sw = if use_two_vm_net {
        Some(
            NetSwitchHandle::start(NetSwitchConfig {
                nodes: vec![1, 10],
                socket_dir: work_root.join("net"),
                seed: cfg.faults.base_seed,
            })
            .await?,
        )
    } else {
        None
    };

    let srv_dir = work_root.join("srv1");
    std::fs::create_dir_all(&srv_dir)?;
    let srv_nbd_sock = srv_dir.join("nbd.sock");
    let srv_store = BlockStore::new(base_disk.as_ref().clone()).with_barrier_recording(false);
    let srv_nbd = NbdServerHandle::start(
        srv_nbd_sock.clone(),
        srv_store,
        NbdServerOptions::default(),
    )
    .await?;

    let mut srv_vm_cfg = VmConfig::new(assets.clone(), srv_nbd_sock, &srv_dir, cfg.accel);
    srv_vm_cfg.memory_mb = cfg.service.memory_mb;
    srv_vm_cfg.tools_disk = resolved_disks.tools_disk.clone();
    srv_vm_cfg.container_disks = resolved_disks.container_disks.clone();
    if let Some(s) = sw.as_ref() {
        srv_vm_cfg.net = Some(VmNetConfig {
            node_id: 1,
            socket: s.socket_path(1).unwrap().to_path_buf(),
            mac: NetSwitchHandle::mac_for_node(1),
        });
    }

    let (mut srv_vm, mut client_vm_opt, client_nbd_opt) = if let Some(s) = sw.as_ref() {
        let cli_dir = work_root.join("cli10");
        std::fs::create_dir_all(&cli_dir)?;
        let cli_nbd_sock = cli_dir.join("nbd.sock");
        let cli_nbd = NbdServerHandle::start(
            cli_nbd_sock.clone(),
            BlockStore::new(base_disk.as_ref().clone()),
            NbdServerOptions::default(),
        )
        .await?;
        let mut cli_vm_cfg = VmConfig::new(assets.clone(), cli_nbd_sock, &cli_dir, cfg.accel);
        cli_vm_cfg.memory_mb = 128;
        cli_vm_cfg.net = Some(VmNetConfig {
            node_id: 10,
            socket: s.socket_path(10).unwrap().to_path_buf(),
            mac: NetSwitchHandle::mac_for_node(10),
        });
        let (srv_res, cli_res) = tokio::join!(RunningVm::boot(srv_vm_cfg), RunningVm::boot(cli_vm_cfg));
        match (srv_res, cli_res) {
            (Ok(sv), Ok(cv)) => (sv, Some(cv), Some(cli_nbd)),
            (Ok(sv), Err(e)) => {
                let _ = sv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting webhook client microVM");
            }
            (Err(e), Ok(cv)) => {
                let _ = cv.kill_hard().await;
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting webhook server microVM");
            }
            (Err(e), Err(_)) => {
                let _ = srv_nbd.shutdown().await;
                let _ = cli_nbd.shutdown().await;
                if let Some(sw_h) = sw {
                    sw_h.shutdown().await;
                }
                return Err(e).context("failed booting webhook microVMs");
            }
        }
    } else {
        match RunningVm::boot(srv_vm_cfg).await {
            Ok(sv) => (sv, None, None),
            Err(e) => {
                let _ = srv_nbd.shutdown().await;
                return Err(e).context("failed booting webhook server microVM");
            }
        }
    };

    let base_url = if client_vm_opt.is_some() {
        format!("http://10.77.0.1:{}", cfg.service.port)
    } else {
        format!("http://127.0.0.1:{}", cfg.service.port)
    };

    let mut attempts: Vec<WebhookAttempt> = Vec::new();
    let mut op_flush_milestones: Vec<(u64, u64, usize, usize)> = Vec::new();
    let mut post_init_flush_epoch = 0u64;
    let mut writes_before_workload = 0u64;
    let mut writes_after_workload = 0u64;
    let mut live_violations = Vec::new();
    let mut live_inconclusive = false;

    let live_res: Result<()> = async {
        start_service_stack(
            &mut srv_vm,
            &cfg.service,
            &resolved_disks,
            cfg.accel,
            use_two_vm_net,
        )
        .await?;

        let _ = srv_vm.trigger_writeback().await;
        post_init_flush_epoch = srv_nbd.flushes_seen();
        writes_before_workload = srv_nbd.writes_seen();
        if cfg.faults.power_cut {
            srv_nbd.set_barrier_recording(true);
        }

        let (mut_method, mut_path_tpl) = parse_method_path(&wh.mutate)?;
        let mut attempt_seq = 1u64;

        for (idx, ev) in events.iter().enumerate() {
            let mut_path = render_template(
                &mut_path_tpl,
                &[
                    ("event_id", ev.event_id.clone()),
                    ("key", ev.event_id.clone()),
                    ("idempotency_key", ev.event_id.clone()),
                    ("seq", ev.seq.to_string()),
                ],
            );
            let mut_url = format!("{base_url}{mut_path}");
            let mut headers = BTreeMap::new();
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            if !wh.idempotency_header.trim().is_empty() {
                headers.insert(wh.idempotency_header.clone(), ev.event_id.clone());
            }

            // Optional true guest `-ENOSPC` injection on the final event (when ops >= 3).
            let do_enospc = cfg.faults.enospc && events.len() >= 3 && idx + 1 == events.len();
            if do_enospc {
                // Sample pre-ENOSPC disk writes BEFORE filling disk so filler I/O never defeats MisconfiguredDataMount!
                let _ = srv_vm.trigger_writeback().await;
                writes_after_workload = srv_nbd.writes_seen();
                srv_vm
                    .fill_disk(cfg.faults.enospc_leave_bytes)
                    .await
                    .context("webhook gate ENOSPC fill_disk failed")?;
            }

            let att_before = attempts.len();
            let flush_before = srv_nbd.flushes_seen();

            let do_blackhole =
                !do_enospc && can_test_idempotency && cfg.faults.network_chaos && idx == 1;
            let do_concurrent_dup =
                !do_enospc && can_test_idempotency && cfg.faults.network_chaos && idx == 2;

            if do_blackhole {
                if let Some(s) = sw.as_ref() {
                    s.block_after_tcp_payload(10, 1, 1, 10);
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r1) = send_http_via_vm(
                        caller,
                        &mut_method,
                        &mut_url,
                        &headers,
                        &ev.body,
                        1,
                        900,
                    )
                    .await?;
                    let out1 = r1
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_webhook_attempt(&a))
                        .unwrap_or(WebhookOutcome::Indeterminate {
                            reason: "response blackhole timeout".to_string(),
                        });
                    attempts.push(WebhookAttempt {
                        attempt_id: attempt_seq,
                        event_id: ev.event_id.clone(),
                        seq: ev.seq,
                        expected_fields: ev.expected_fields.clone(),
                        outcome: out1,
                    });
                    attempt_seq += 1;
                    s.heal_all();
                    let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                    let (_, r2) = send_http_via_vm(
                        caller,
                        &mut_method,
                        &mut_url,
                        &headers,
                        &ev.body,
                        1,
                        5_000,
                    )
                    .await?;
                    let out2 = r2
                        .and_then(|r| r.attempts.into_iter().next())
                        .map(|a| classify_webhook_retry_attempt(&a, &wh.duplicate_statuses))
                        .unwrap_or(WebhookOutcome::Indeterminate {
                            reason: "blackhole retry failed".to_string(),
                        });
                    attempts.push(WebhookAttempt {
                        attempt_id: attempt_seq,
                        event_id: ev.event_id.clone(),
                        seq: ev.seq,
                        expected_fields: ev.expected_fields.clone(),
                        outcome: out2,
                    });
                    attempt_seq += 1;
                } else {
                    for retry_i in 0..2 {
                        let (_, r) = send_http_via_vm(
                            &mut srv_vm,
                            &mut_method,
                            &mut_url,
                            &headers,
                            &ev.body,
                            1,
                            5_000,
                        )
                        .await?;
                        let out = r
                            .and_then(|resp| resp.attempts.into_iter().next())
                            .map(|a| {
                                if retry_i > 0 {
                                    classify_webhook_retry_attempt(&a, &wh.duplicate_statuses)
                                } else {
                                    classify_webhook_attempt(&a)
                                }
                            })
                            .unwrap_or(WebhookOutcome::Indeterminate {
                                reason: "loopback retry failed".to_string(),
                            });
                        attempts.push(WebhookAttempt {
                            attempt_id: attempt_seq,
                            event_id: ev.event_id.clone(),
                            seq: ev.seq,
                            expected_fields: ev.expected_fields.clone(),
                            outcome: out,
                        });
                        attempt_seq += 1;
                    }
                }
            } else if do_concurrent_dup {
                if let Some(s) = sw.as_ref() {
                    s.set_duplicate_pct(15);
                }
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) = send_http_via_vm(
                    caller,
                    &mut_method,
                    &mut_url,
                    &headers,
                    &ev.body,
                    3,
                    5_000,
                )
                .await?;
                if let Some(s) = sw.as_ref() {
                    s.heal_all();
                }
                let sub_atts = r.map(|resp| resp.attempts).unwrap_or_default();
                if sub_atts.is_empty() {
                    attempts.push(WebhookAttempt {
                        attempt_id: attempt_seq,
                        event_id: ev.event_id.clone(),
                        seq: ev.seq,
                        expected_fields: ev.expected_fields.clone(),
                        outcome: WebhookOutcome::Indeterminate {
                            reason: "concurrent dup storm failed".to_string(),
                        },
                    });
                    attempt_seq += 1;
                } else {
                    for a in sub_atts {
                        attempts.push(WebhookAttempt {
                            attempt_id: attempt_seq,
                            event_id: ev.event_id.clone(),
                            seq: ev.seq,
                            expected_fields: ev.expected_fields.clone(),
                            outcome: classify_webhook_attempt(&a),
                        });
                        attempt_seq += 1;
                    }
                }
            } else {
                let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
                let (_, r) = send_http_via_vm(
                    caller,
                    &mut_method,
                    &mut_url,
                    &headers,
                    &ev.body,
                    1,
                    5_000,
                )
                .await?;
                let out = r
                    .and_then(|resp| resp.attempts.into_iter().next())
                    .map(|a| classify_webhook_attempt(&a))
                    .unwrap_or(WebhookOutcome::Indeterminate {
                        reason: "webhook HTTP call failed".to_string(),
                    });
                attempts.push(WebhookAttempt {
                    attempt_id: attempt_seq,
                    event_id: ev.event_id.clone(),
                    seq: ev.seq,
                    expected_fields: ev.expected_fields.clone(),
                    outcome: out,
                });
                attempt_seq += 1;
            }

            if do_enospc {
                srv_vm
                    .release_disk()
                    .await
                    .context("webhook gate ENOSPC release_disk failed")?;
            }

            let flush_after = srv_nbd.flushes_seen();
            op_flush_milestones.push((flush_before, flush_after, att_before, attempts.len()));
        }

        let all_ids: Vec<String> = events.iter().map(|e| e.event_id.clone()).collect();
        let obs_res = {
            let caller = client_vm_opt.as_mut().unwrap_or(&mut srv_vm);
            query_webhook_observation(caller, &base_url, wh, &all_ids).await
        };
        match obs_res {
            Ok(obs) => {
                let verdict =
                    evaluate_webhook_oracle(&attempts, &obs, &wh.check_fields, wh.idempotent, "live");
                live_inconclusive |= verdict.inconclusive;
                live_violations.extend(verdict.violations);
            }
            Err(e) => {
                live_violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("live webhook observation failed: {e:#}"),
                });
            }
        }

        let _ = srv_vm.trigger_writeback().await;
        if writes_after_workload == 0 {
            writes_after_workload = srv_nbd.writes_seen();
        }
        Ok(())
    }
    .await;

    srv_nbd.freeze();
    if let Some(cv) = client_vm_opt.take() {
        let _ = cv.kill_hard().await;
    }
    if let Some(cn) = client_nbd_opt {
        let _ = cn.shutdown().await;
    }
    let _ = srv_vm.kill_hard().await;
    let srv_store_res = srv_nbd.shutdown().await;
    if let Some(sw_h) = sw {
        sw_h.shutdown().await;
    }
    live_res?;
    let srv_store = srv_store_res?;

    let live_committed = attempts
        .iter()
        .filter(|a| matches!(a.outcome, WebhookOutcome::Committed))
        .map(|a| a.event_id.as_str())
        .collect::<BTreeSet<_>>()
        .len();

    // Zero-Write Blindspot Guard: if the app acknowledged >=1 write yet wrote 0 blocks to NBD ext4,
    // fail loudly instead of giving a false green (catches apps writing SQLite/state into volatile tmpfs!).
    if live_committed > 0
        && writes_after_workload == writes_before_workload
        && live_violations.is_empty()
    {
        live_violations.push(Violation {
            kind: ViolationKind::RecoveryHealthViolation,
            message: format!(
                "MisconfiguredDataMount: service committed {live_committed} writes but wrote 0 sectors to the NBD ext4 data disk (ensure DB/state path is listed in `data_mounts`!)"
            ),
        });
    }

    if !live_violations.is_empty() {
        return finalize_http_failure(
            cfg,
            base_disk,
            &tools_sha256,
            live_violations,
            "live_network",
            None,
            false,
            false,
            None,
            None,
            &[],
            &attempts,
            attempts.len(),
            live_committed,
            0,
            0,
            srv_store.barriers().len(),
            start,
        );
    }

    if !cfg.faults.power_cut {
        let mut inconclusive_reason = None;
        if live_committed == 0 {
            live_inconclusive = true;
            inconclusive_reason = Some(format!(
                "0/{} live webhook events committed (check endpoint routes/auth or pass --env KEY=VAL) — refusing vacuous PASS",
                attempts.len()
            ));
        } else if srv_store.barriers_dropped() > 0 {
            live_inconclusive = true;
            inconclusive_reason = Some(format!(
                "NBD dropped {} pre-flush barriers (exceeded recording cap) — refusing incomplete PASS",
                srv_store.barriers_dropped()
            ));
        } else if srv_store.volatile_bytes_evicted() > 0 {
            live_inconclusive = true;
            inconclusive_reason = Some(format!(
                "NBD evicted {} volatile write bytes (exceeded 128 MiB volatile cap) — refusing incomplete PASS",
                srv_store.volatile_bytes_evicted()
            ));
        }
        return Ok(HttpGateReport {
            passed: !live_inconclusive,
            budget_exceeded: live_inconclusive,
            inconclusive_reason,
            service_name: cfg.service.name.clone(),
            accel: cfg.accel,
            live_transfers_attempted: attempts.len(),
            live_transfers_committed: live_committed,
            crash_states_evaluated: 0,
            crash_states_failed: 0,
            barriers_captured: srv_store.barriers().len(),
            wall_ms: start.elapsed().as_millis() as u64,
            violations: Vec::new(),
            failure_signature: None,
            saved_seed: None,
            has_exact_disk_patch: false,
        });
    }

    // Coverage precondition (`RC-1 / O-1`): refuse vacuous PASS when 0 webhook events committed!
    if live_committed == 0 {
        return Ok(HttpGateReport {
            passed: false,
            budget_exceeded: true,
            inconclusive_reason: Some(format!(
                "0/{} live webhook events committed (check endpoint routes/auth or pass --env KEY=VAL) — refusing vacuous PASS",
                attempts.len()
            )),
            service_name: cfg.service.name.clone(),
            accel: cfg.accel,
            live_transfers_attempted: attempts.len(),
            live_transfers_committed: 0,
            crash_states_evaluated: 0,
            crash_states_failed: 0,
            barriers_captured: srv_store.barriers().len(),
            wall_ms: start.elapsed().as_millis() as u64,
            violations: Vec::new(),
            failure_signature: None,
            saved_seed: None,
            has_exact_disk_patch: false,
        });
    }

    struct WebhookCrashCandidate {
        label: String,
        flush_num: u64,
        is_torn_4k: bool,
        is_keep_all: bool,
        snapshot: DurableSnapshot,
        attempts_at_cut: Vec<WebhookAttempt>,
        do_post_crash_retry: bool,
    }

    let mut candidates: Vec<WebhookCrashCandidate> = Vec::new();
    let mut seen_disks: BTreeSet<(String, String)> = BTreeSet::new();

    let post_init_barriers: Vec<_> = srv_store
        .barriers()
        .iter()
        .filter(|b| b.flush_epoch_after > post_init_flush_epoch)
        .collect();

    let max_barriers = if cfg.accel.is_tcg() { 2usize } else { 8usize };
    let mut selected_indices = select_evenly_spaced(post_init_barriers.len(), max_barriers);
    let mut replay_target_found = false;
    if let Some(target_f) = replay_target.and_then(|rt| rt.barrier_flush) {
        if let Some(pos) = post_init_barriers
            .iter()
            .position(|b| b.flush_epoch_after == target_f)
        {
            replay_target_found = true;
            if !selected_indices.contains(&pos) {
                selected_indices.push(pos);
                selected_indices.sort_unstable();
            }
        }
    }

    let mut applied_torn_4k = false;
    let mut applied_keep_all = false;
    for &b_idx in &selected_indices {
        let bar = post_init_barriers[b_idx];
        let flush_before_bar = bar.flush_epoch_after.saturating_sub(1);
        let mut cut_attempts = Vec::new();
        for &(f_before, f_after, a_before, a_after) in &op_flush_milestones {
            if f_after <= flush_before_bar {
                cut_attempts.extend(attempts[a_before..a_after].iter().cloned());
            } else if f_before <= flush_before_bar {
                for a in &attempts[a_before..a_after] {
                    let mut c = a.clone();
                    c.outcome = WebhookOutcome::Indeterminate {
                        reason: format!("in-flight at NBD flush barrier #{}", bar.flush_epoch_after),
                    };
                    cut_attempts.push(c);
                }
            }
        }

        let require_torn = replay_target.is_some_and(|rt| rt.require_torn_4k);
        let require_keep_all = replay_target
            .is_some_and(|rt| rt.require_keep_all || cfg.faults.branches_per_barrier >= 3);
        let mut policies = vec![CrashPolicy::DropAllUnflushed];
        if (!cfg.accel.is_tcg() && cfg.faults.branches_per_barrier >= 2 && cfg.faults.torn_4k)
            || require_torn
        {
            policies.push(CrashPolicy::TornWrite4K {
                keep_prob_pct: 60,
                tear_prob_pct: 70,
                pattern: Tear4kPattern::Random,
            });
        }
        if (!cfg.accel.is_tcg() && cfg.faults.branches_per_barrier >= 3) || require_keep_all {
            policies.push(CrashPolicy::KeepAllUnflushed);
        }

        for (p_idx, policy) in policies.iter().enumerate() {
            let is_torn_4k = matches!(policy, CrashPolicy::TornWrite4K { .. });
            let is_keep_all = matches!(policy, CrashPolicy::KeepAllUnflushed);
            applied_torn_4k |= is_torn_4k;
            applied_keep_all |= is_keep_all;
            let policy_tag: u64 = match policy {
                CrashPolicy::DropAllUnflushed => 0,
                CrashPolicy::TornWrite4K { .. } => 1,
                CrashPolicy::KeepAllUnflushed => 2,
                _ => p_idx as u64,
            };
            let seed = cfg.faults.base_seed ^ (bar.flush_epoch_after << 16) ^ policy_tag;
            let outcome = apply_crash(
                &bar.durable_before_flush,
                &bar.volatile_before_flush,
                policy,
                seed,
            );
            let sha = outcome.post_crash_disk_sha256;
            let digest = canonical_webhook_attempts_digest(&cut_attempts);
            if seen_disks.insert((sha, digest)) {
                candidates.push(WebhookCrashCandidate {
                    label: format!("barrier_flush_{}", bar.flush_epoch_after),
                    flush_num: bar.flush_epoch_after,
                    is_torn_4k,
                    is_keep_all,
                    snapshot: outcome.snapshot,
                    attempts_at_cut: cut_attempts.clone(),
                    do_post_crash_retry: false,
                });
            }
        }
    }

    let final_outcome = apply_crash(
        srv_store.durable_snapshot(),
        srv_store.volatile_ops(),
        &CrashPolicy::DropAllUnflushed,
        cfg.faults.base_seed ^ 0xF1FA1,
    );
    candidates.push(WebhookCrashCandidate {
        label: "post_workload_cut".to_string(),
        flush_num: srv_store.metrics().flushes + 1,
        is_torn_4k: false,
        is_keep_all: false,
        snapshot: final_outcome.snapshot,
        attempts_at_cut: attempts.clone(),
        do_post_crash_retry: can_test_idempotency,
    });

    let last_committed_evt: Option<PlannedWebhookEvent> = events
        .iter()
        .rev()
        .find(|ev| {
            attempts
                .iter()
                .any(|a| a.event_id == ev.event_id && matches!(a.outcome, WebhookOutcome::Committed))
        })
        .cloned();

    let total_candidates = candidates.len();
    let jobs = if cfg.accel.is_tcg() {
        1
    } else {
        cfg.jobs.max(1)
    };
    let sem = Arc::new(Semaphore::new(jobs));
    let mut join_set = JoinSet::new();
    let disks_arc = Arc::new(resolved_disks);

    for (idx, cand) in candidates.into_iter().enumerate() {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let assets_c = assets.clone();
        let svc_c = cfg.service.clone();
        let wh_c = wh.clone();
        let disks_c = Arc::clone(&disks_arc);
        let sq_check_c = cfg.sqlite_integrity_check.clone();
        let accel_c = cfg.accel;
        let retry_c = if cand.do_post_crash_retry {
            last_committed_evt.clone()
        } else {
            None
        };
        let work_dir = work_root.join(format!("rec-{idx}"));

        join_set.spawn(async move {
            let _permit = permit;
            let res = evaluate_webhook_recovery_candidate(
                &assets_c,
                &svc_c,
                &wh_c,
                &disks_c,
                sq_check_c.as_deref(),
                accel_c,
                &work_dir,
                cand.snapshot.clone(),
                cand.attempts_at_cut.clone(),
                retry_c.as_ref(),
                &cand.label,
            )
            .await;
            (idx, cand, retry_c.map(|e| e.event_id), res)
        });
    }

    type WhSlot = (WebhookCrashCandidate, Option<String>, Vec<Violation>, bool);
    let mut ordered: Vec<Option<WhSlot>> = (0..total_candidates).map(|_| None).collect();
    let mut worker_err = None;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, cand, retry_key, Ok((viols, inconc)))) => {
                ordered[idx] = Some((cand, retry_key, viols, inconc));
            }
            Ok((_, _, _, Err(e))) => {
                worker_err = Some(e);
                join_set.shutdown().await;
                break;
            }
            Err(e) => {
                worker_err = Some(anyhow::anyhow!("webhook recovery worker panicked: {e}"));
                join_set.shutdown().await;
                break;
            }
        }
    }
    if let Some(e) = worker_err {
        return Err(e);
    }

    let mut evaluated = 0usize;
    let mut failed = 0usize;
    let mut any_inconc = live_inconclusive;
    let mut first_fail: Option<(WebhookCrashCandidate, Option<String>, Vec<Violation>)> = None;

    for (cand, retry_key, viols, inconc) in ordered.into_iter().flatten() {
        evaluated += 1;
        any_inconc |= inconc;
        if !viols.is_empty() {
            failed += 1;
            if first_fail.is_none() {
                first_fail = Some((cand, retry_key, viols));
            }
        }
    }

    if let Some((cand, retry_key, viols)) = first_fail {
        let patch = if cand.snapshot.dirty_sector_count() <= 150_000 {
            Some(CowDiskPatch::from_snapshot(&cand.snapshot)?)
        } else {
            None
        };
        return finalize_http_failure(
            cfg,
            base_disk,
            &tools_sha256,
            viols,
            &cand.label,
            Some(cand.flush_num),
            cand.is_torn_4k,
            cand.is_keep_all,
            patch,
            retry_key,
            &[],
            &cand.attempts_at_cut,
            attempts.len(),
            live_committed,
            evaluated,
            failed,
            srv_store.barriers().len(),
            start,
        );
    }

    let mut inconclusive_reason = None;
    if srv_store.barriers_dropped() > 0 {
        any_inconc = true;
        inconclusive_reason = Some(format!(
            "NBD dropped {} pre-flush barriers (exceeded recording cap) — refusing incomplete PASS",
            srv_store.barriers_dropped()
        ));
    } else if srv_store.volatile_bytes_evicted() > 0 {
        any_inconc = true;
        inconclusive_reason = Some(format!(
            "NBD evicted {} volatile write bytes (exceeded 128 MiB volatile cap) — refusing incomplete PASS",
            srv_store.volatile_bytes_evicted()
        ));
    } else if let Some(rt) = replay_target {
        if rt.expect_barrier_phase && post_init_barriers.is_empty() {
            any_inconc = true;
            inconclusive_reason = Some(
                "replay captured 0 post-init NBD flush barriers — cannot verify barrier_flush_* fix"
                    .to_string(),
            );
        } else if let Some(target_f) = rt
            .barrier_flush
            .filter(|_| !replay_target_found && selected_indices.len() < post_init_barriers.len())
        {
            any_inconc = true;
            inconclusive_reason = Some(format!(
                "replay did not observe recorded barrier flush #{target_f} and subsampled {}/{} barriers — cannot verify fix without full barrier coverage",
                selected_indices.len(),
                post_init_barriers.len()
            ));
        } else if rt.require_torn_4k && !applied_torn_4k {
            any_inconc = true;
            inconclusive_reason = Some(
                "replay did not evaluate required TornWrite4K policy — refusing vacuous PASS"
                    .to_string(),
            );
        } else if rt.require_keep_all && !applied_keep_all {
            any_inconc = true;
            inconclusive_reason = Some(
                "replay did not evaluate required KeepAllUnflushed policy — refusing vacuous PASS"
                    .to_string(),
            );
        }
    }
    if inconclusive_reason.is_none() && any_inconc {
        inconclusive_reason = Some("webhook list endpoint pagination truncated".to_string());
    }

    Ok(HttpGateReport {
        passed: !any_inconc,
        budget_exceeded: any_inconc,
        inconclusive_reason,
        service_name: cfg.service.name.clone(),
        accel: cfg.accel,
        live_transfers_attempted: attempts.len(),
        live_transfers_committed: live_committed,
        crash_states_evaluated: evaluated,
        crash_states_failed: failed,
        barriers_captured: srv_store.barriers().len(),
        wall_ms: start.elapsed().as_millis() as u64,
        violations: Vec::new(),
        failure_signature: None,
        saved_seed: None,
        has_exact_disk_patch: false,
    })
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_webhook_recovery_candidate(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    wh: &HttpWebhookWorkloadSpec,
    disks: &ResolvedServiceDisks,
    sqlite_integrity_check: Option<&str>,
    accel: VmAccel,
    work_dir: &Path,
    crashed_snapshot: DurableSnapshot,
    mut cut_attempts: Vec<WebhookAttempt>,
    post_crash_retry_evt: Option<&PlannedWebhookEvent>,
    phase: &str,
) -> Result<(Vec<Violation>, bool)> {
    std::fs::create_dir_all(work_dir)?;
    let nbd_sock = work_dir.join("nbd.sock");
    let store = BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot());
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, work_dir, accel);
    vm_cfg.memory_mb = svc.memory_mb;
    vm_cfg.tools_disk = disks.tools_disk.clone();
    vm_cfg.container_disks = disks.container_disks.clone();
    vm_cfg.require_mount_ok = false;

    // Host/QEMU boot failure is a HARNESS error (exit 1), NEVER a target app violation (exit 2) (`RC-2 / O-12`)!
    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e.context(format!("recovery VM harness failed to boot at {phase}")));
        }
    };

    let mut violations = Vec::new();
    let mut inconclusive = false;

    let body_res: Result<()> = async {
        let ready = vm.ready_info().clone();
        if !ready.mount_ok {
            violations.push(Violation {
                kind: ViolationKind::MountFailure,
                message: format!(
                    "ext4 mount failed after power-cut at {phase}: {:?}",
                    ready.mount_err
                ),
            });
            return Ok(());
        }

        if let Err(e) = start_service_stack(&mut vm, svc, disks, accel, false).await {
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("HTTP service failed to restart at {phase}: {e:#}"),
            });
            return Ok(());
        }

        let base_url = format!("http://127.0.0.1:{}", svc.port);
        let ids: Vec<String> = cut_attempts
            .iter()
            .map(|a| a.event_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        match query_webhook_observation(&mut vm, &base_url, wh, &ids).await {
            Ok(obs) => {
                let v = evaluate_webhook_oracle(
                    &cut_attempts,
                    &obs,
                    &wh.check_fields,
                    wh.idempotent,
                    phase,
                );
                inconclusive |= v.inconclusive;
                violations.extend(v.violations);
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("post-crash webhook observation failed at {phase}: {e:#}"),
                });
            }
        }

        // Post-crash reboot redelivery killer (catches in-memory dict/Set/LRU idempotency caches!).
        if violations.is_empty() {
            if let Some(ev) = post_crash_retry_evt {
                let (mut_method, mut_path_tpl) = parse_method_path(&wh.mutate)?;
                let mut_path = render_template(
                    &mut_path_tpl,
                    &[
                        ("event_id", ev.event_id.clone()),
                        ("key", ev.event_id.clone()),
                        ("idempotency_key", ev.event_id.clone()),
                        ("seq", ev.seq.to_string()),
                    ],
                );
                let mut_url = format!("{base_url}{mut_path}");
                let mut headers = BTreeMap::new();
                headers.insert("Content-Type".to_string(), "application/json".to_string());
                if !wh.idempotency_header.trim().is_empty() {
                    headers.insert(wh.idempotency_header.clone(), ev.event_id.clone());
                }
                let (_, r) = send_http_via_vm(
                    &mut vm,
                    &mut_method,
                    &mut_url,
                    &headers,
                    &ev.body,
                    1,
                    5_000,
                )
                .await?;
                let retry_att = r.and_then(|resp| resp.attempts.into_iter().next());
                if let Some(att) = &retry_att {
                    if let Some(code) = att.status {
                        // Exempt transient overload/timeout statuses (408/429/499/5xx) to maintain 0-FP!
                        let is_transient = matches!(code, 408 | 429 | 499 | 500..=599);
                        if !is_transient && !wh.duplicate_statuses.contains(&code) {
                            violations.push(Violation {
                                kind: ViolationKind::IdempotencyViolation,
                                message: format!(
                                    "post-crash redelivery of {:?} returned HTTP {code} (allowed duplicate_statuses={:?}): {}",
                                    ev.event_id,
                                    wh.duplicate_statuses,
                                    att.body.trim()
                                ),
                            });
                        }
                    }
                }
                let out = retry_att
                    .as_ref()
                    .map(|a| classify_webhook_retry_attempt(a, &wh.duplicate_statuses))
                    .unwrap_or(WebhookOutcome::Indeterminate {
                        reason: "post-crash retry failed".to_string(),
                    });
                cut_attempts.push(WebhookAttempt {
                    attempt_id: (cut_attempts.len() as u64) + 1000,
                    event_id: ev.event_id.clone(),
                    seq: ev.seq,
                    expected_fields: ev.expected_fields.clone(),
                    outcome: out,
                });

                match query_webhook_observation(&mut vm, &base_url, wh, &ids).await {
                    Ok(obs2) => {
                        let v2 = evaluate_webhook_oracle(
                            &cut_attempts,
                            &obs2,
                            &wh.check_fields,
                            wh.idempotent,
                            "post_crash_retry",
                        );
                        inconclusive |= v2.inconclusive;
                        violations.extend(v2.violations);
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("post-crash-retry webhook observation failed: {e:#}"),
                        });
                    }
                }
            }
        }

        // Stop containers cleanly BEFORE sqlite_verify (non-root safe!).
        let _ = vm.service_stop().await;
        if let Some(db_path) = sqlite_integrity_check {
            let db_rel = translate_sqlite_path_for_guest(db_path, svc);
            let has_committed = cut_attempts
                .iter()
                .any(|a| matches!(a.outcome, WebhookOutcome::Committed));
            match vm.sqlite_verify_integrity_only(&db_rel).await {
                Ok(sv) => {
                    if (has_committed && !sv.db_exists)
                        || !sv.integrity_ok
                        || sv.remounted_ro
                        || sv.ext4_errors_count > 0
                    {
                        violations.push(Violation {
                            kind: ViolationKind::IntegrityCorruption,
                            message: format!(
                                "sqlite PRAGMA integrity_check failed for {db_rel:?} at {phase}: db_exists={} out={} remounted_ro={} ext4_errs={}",
                                sv.db_exists, sv.integrity_output, sv.remounted_ro, sv.ext4_errors_count
                            ),
                        });
                    }
                }
                Err(e) => {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!(
                            "sqlite_verify RPC failed for {db_rel:?} at {phase}: {e:#}"
                        ),
                    });
                }
            }
        }

        match vm.ext4_health().await {
            Ok((ro, errs)) => {
                if ro || errs > 0 {
                    violations.push(Violation {
                        kind: ViolationKind::IntegrityCorruption,
                        message: format!(
                            "ext4 health degraded at {phase}: remounted_ro={ro}, ext4_errors_count={errs}"
                        ),
                    });
                }
            }
            Err(e) => {
                violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("ext4_health RPC failed at {phase}: {e:#}"),
                });
            }
        }

        Ok(())
    }
    .await;

    if body_res.is_err() || !violations.is_empty() {
        let _ = vm.kill_hard().await;
    } else {
        let _ = vm.shutdown_graceful().await;
    }
    let _ = nbd.shutdown().await;
    body_res?;
    Ok((violations, inconclusive))
}

fn select_evenly_spaced(len: usize, max_count: usize) -> Vec<usize> {
    if len == 0 || max_count == 0 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redaction_scrubs_urls_short_passwords_args_and_webhook_bodies() {
        let mut env = BTreeMap::new();
        env.insert(
            "DATABASE_URL".into(),
            "postgres://admin:SuperSecret123!@db:5432/prod".into(),
        );
        env.insert("REDIS_URL".into(), "redis://:mysecret@redis:6379".into());
        env.insert("PGPASSWORD".into(), "shortpw".into());
        env.insert("STRIPE_KEY".into(), "sk_live_abc123".into());
        env.insert("POSTGRES_PASSWORD".into(), "dev".into());
        env.insert("POSTGRES_HOST_AUTH_METHOD".into(), "trust".into());

        let redacted = redact_env_map(&env);
        assert_eq!(
            redacted.get("DATABASE_URL").unwrap(),
            "postgres://admin:<REDACTED>@db:5432/prod"
        );
        assert_eq!(
            redacted.get("REDIS_URL").unwrap(),
            "redis://:<REDACTED>@redis:6379"
        );
        assert_eq!(redacted.get("PGPASSWORD").unwrap(), "<REDACTED>");
        assert_eq!(redacted.get("STRIPE_KEY").unwrap(), "<REDACTED>");
        // Safe local dev fixtures preserved for zero-friction replay
        assert_eq!(redacted.get("POSTGRES_PASSWORD").unwrap(), "dev");
        assert_eq!(redacted.get("POSTGRES_HOST_AUTH_METHOD").unwrap(), "trust");

        let args = redact_args_vec(&[
            "--api-key=sk-live-999".into(),
            "--password".into(),
            "hunter2".into(),
            "--requirepass".into(),
            "redis_super_secret".into(),
            "-H".into(),
            "Authorization: Bearer tok_live_987654".into(),
            "--dsn".into(),
            "host=db user=app password=libpq_pw dbname=prod".into(),
            "--conn".into(),
            "host=db user=app password=libpq_pw dbname=prod".into(),
            "--url".into(),
            "postgres://app@db/?sslmode=require&password=query_pw".into(),
            "--peers".into(),
            "postgres://u1:pw1@h1/d1,postgres://u2:pw2@h2/d2".into(),
            "--addr".into(),
            "0.0.0.0:8080".into(),
        ]);
        assert_eq!(
            args,
            vec![
                "--api-key=<REDACTED>",
                "--password",
                "<REDACTED>",
                "--requirepass",
                "<REDACTED>",
                "-H",
                "Authorization: Bearer <REDACTED>",
                "--dsn",
                "<REDACTED>",
                "--conn",
                "host=db user=app password=<REDACTED> dbname=prod",
                "--url",
                "postgres://app@db/?sslmode=require&password=<REDACTED>",
                "--peers",
                "postgres://u1:<REDACTED>@h1/d1,postgres://u2:<REDACTED>@h2/d2",
                "--addr",
                "0.0.0.0:8080"
            ]
        );

        let wh = HttpWebhookWorkloadSpec {
            mutate: "POST /v1/webhooks?api_key=sk-live-query&id={{event_id}}".into(),
            body: r#"{"event_id":"{{event_id}}","api_key":"sk-live-xyz","seq":{{seq}}}"#.into(),
            ..Default::default()
        };
        let wh_r = redact_webhook_for_seed(&wh);
        assert!(!wh_r.body.contains("sk-live-xyz"));
        assert!(wh_r.body.contains("{{event_id}}"));
        assert!(wh_r.body.contains("{{seq}}"));
        assert!(!wh_r.mutate.contains("sk-live-query"));
        assert!(wh_r.mutate.contains("api_key=<REDACTED>"));
        assert!(wh_r.mutate.contains("id={{event_id}}"));

        // Generic JSON string redaction (used for cluster & generic packs)
        let cfg_redacted = redact_json_string_secrets(
            r#"{"dsn":"postgres://admin:topsecret@db/app","api_token":"tok_abc","url":"https://a:b@x,https://c:d@y"}"#,
        );
        assert!(!cfg_redacted.contains("topsecret"));
        assert!(!cfg_redacted.contains("tok_abc"));
        assert!(!cfg_redacted.contains(":b@"));
        assert!(!cfg_redacted.contains(":d@"));

        // Reason truncation caps verbose HTTP error bodies to <= 120 bytes
        let long_reason = format!("HTTP 500: {}", "x".repeat(400));
        let capped = cap_outcome_reason(&long_reason);
        assert!(capped.len() <= 120);
        assert!(capped.ends_with("..."));
    }

    #[test]
    fn sqlite_path_translation_uses_longest_prefix_with_slash_boundary() {
        let svc = HttpServiceSpec {
            name: "app".into(),
            tools_img: String::new(),
            tools_sha256: None,
            program: "python3".into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            port: 8080,
            health: "GET /healthz".into(),
            memory_mb: 512,
            sidecars: Vec::new(),
            erofs_img: Some("/tmp/app.erofs".into()),
            erofs_sha256: None,
            working_dir: "/app".into(),
            user: String::new(),
            data_mounts: vec!["/app/data".into(), "/app/data2".into(), "/mnt".into()],
            ready_cmd: None,
            ready_timeout_ms: None,
        };
        // Must NOT match `/app/data` and produce `vol-app-0/2/events.db`!
        assert_eq!(
            translate_sqlite_path_for_guest("/app/data2/events.db", &svc),
            "vol-app-1/events.db"
        );
        // Must pick deeper `/mnt/data` (`vol-app-data`) over shallower `/mnt` (`vol-app-2`)!
        assert_eq!(
            translate_sqlite_path_for_guest("/mnt/data/events.db", &svc),
            "vol-app-data/events.db"
        );
    }

    #[test]
    fn http_failure_signature_persists_torn_4k_and_keep_all_with_backcompat() {
        let legacy_json = r#"{"violation_kinds":["lost_acknowledged_write"],"phase":"barrier_flush_7","failing_barrier_flush":7,"digest_sha256":"abc"}"#;
        let legacy: HttpFailureSignature = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy.failing_policy_torn_4k);
        assert!(!legacy.failing_policy_keep_all);

        let torn = HttpFailureSignature {
            violation_kinds: vec![ViolationKind::IntegrityCorruption],
            phase: "barrier_flush_11".into(),
            failing_barrier_flush: Some(11),
            failing_policy_torn_4k: true,
            failing_policy_keep_all: false,
            digest_sha256: "def".into(),
        };
        let encoded = serde_json::to_string(&torn).unwrap();
        assert!(encoded.contains("\"failing_policy_torn_4k\":true"));
        assert!(!encoded.contains("failing_policy_keep_all"));
        let decoded: HttpFailureSignature = serde_json::from_str(&encoded).unwrap();
        assert!(decoded.failing_policy_torn_4k);
        assert!(!decoded.failing_policy_keep_all);
    }
}
