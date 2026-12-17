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
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashPolicy, DurableSnapshot, NbdServerHandle,
    NbdServerOptions, Tear4kPattern,
};
use nemesis_net::{NetSwitchConfig, NetSwitchHandle};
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
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_tcp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpServiceSpec {
    pub name: String,
    pub tools_img: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_sha256: Option<String>,
    /// Binary path inside `/mnt/tools/` (e.g. `bin/app`) or absolute guest path.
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
    #[serde(default = "default_branches")]
    pub branches_per_barrier: usize,
    #[serde(default = "default_base_seed")]
    pub base_seed: u64,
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
            branches_per_barrier: 2,
            base_seed: 4000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpGateConfig {
    pub service: HttpServiceSpec,
    pub workload: HttpLedgerWorkloadSpec,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpGateReport {
    pub passed: bool,
    #[serde(default)]
    pub budget_exceeded: bool,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReplayResult {
    pub reproduced_failure: bool,
    pub kinds_match: bool,
    pub wall_ms: u64,
    pub violations: Vec<Violation>,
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

async fn start_service_stack(vm: &mut RunningVm, svc: &HttpServiceSpec) -> Result<()> {
    for sc in &svc.sidecars {
        vm.service_start(
            &sc.program,
            sc.args.clone(),
            sc.env.clone(),
            sc.ready_tcp.clone(),
            None,
            10_000,
        )
        .await
        .with_context(|| format!("failed to start sidecar {}", sc.name))?;
    }
    let (_, health_path) = parse_method_path(&svc.health)?;
    vm.service_start(
        &svc.program,
        svc.args.clone(),
        svc.env.clone(),
        Some(format!("127.0.0.1:{}", svc.port)),
        Some(health_path),
        12_000,
    )
    .await
    .with_context(|| format!("failed to start HTTP service {}", svc.name))?;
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

/// Execute the full Zero-Adapter HTTP Service / Payment Ledger Merge Gate.
pub async fn run_http_service_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &HttpGateConfig,
) -> Result<HttpGateReport> {
    assets.validate()?;
    let tools_path = PathBuf::from(&cfg.service.tools_img);
    if !tools_path.is_file() {
        bail!("missing service tools_img at {}", tools_path.display());
    }
    let tools_sha256 = compute_file_sha256(&tools_path)?;
    if let Some(expected) = &cfg.service.tools_sha256 {
        anyhow::ensure!(
            &tools_sha256 == expected,
            "tools_sha256 mismatch for {}: expected {expected}, got {tools_sha256}",
            tools_path.display()
        );
    }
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
    // or lean 1-VM loopback mode on TCG so free GitHub Actions runs finish in <14s.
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
    let srv_store =
        BlockStore::new(base_disk.as_ref().clone()).with_barrier_recording(cfg.faults.power_cut);
    let srv_nbd = NbdServerHandle::start(
        srv_nbd_sock.clone(),
        srv_store,
        NbdServerOptions::default(),
    )
    .await?;

    let mut srv_vm_cfg = VmConfig::new(assets.clone(), srv_nbd_sock, &srv_dir, cfg.accel);
    srv_vm_cfg.memory_mb = cfg.service.memory_mb;
    srv_vm_cfg.tools_disk = Some(tools_path.clone());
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
    let mut live_violations = Vec::new();
    let mut live_budget_exceeded = false;

    let live_res: Result<()> = async {
        // Start unmodified HTTP service + optional sidecars on Server VM 1.
        start_service_stack(&mut srv_vm, &cfg.service).await?;

        // Seed initial accounts cleanly before recording workload barriers.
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

        post_seed_flush_epoch = srv_nbd.flushes_seen();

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

            let do_blackhole =
                cfg.faults.network_chaos && (idx == 2 || (transfers.len() >= 8 && idx == 6));
            let do_concurrent_dup =
                cfg.faults.network_chaos && (idx == 3 || (transfers.len() >= 8 && idx == 7));
            let do_lossy_link = cfg.faults.network_chaos && idx == 4;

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

    if !live_violations.is_empty() {
        return finalize_http_failure(
            cfg,
            base_disk,
            &tools_sha256,
            live_violations,
            "live_network",
            None,
            None,
            None,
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
        return Ok(HttpGateReport {
            passed: !live_budget_exceeded,
            budget_exceeded: live_budget_exceeded,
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
        });
    }

    // Phase 2: Build deduplicated post-seed crash disks from NBD PreFlushBarriers + final cut!
    struct CrashCandidate {
        label: String,
        flush_num: u64,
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

    let max_barriers = if cfg.accel == VmAccel::TcgIcount {
        2usize
    } else {
        12usize
    };
    let selected_indices = select_evenly_spaced(post_seed_barriers.len(), max_barriers);

    for (b_order, &b_idx) in selected_indices.iter().enumerate() {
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

        let policies: Vec<CrashPolicy> = if cfg.accel == VmAccel::TcgIcount {
            vec![CrashPolicy::DropAllUnflushed]
        } else {
            let mut ps = vec![CrashPolicy::DropAllUnflushed];
            if cfg.faults.branches_per_barrier >= 2 && cfg.faults.torn_4k {
                ps.push(CrashPolicy::TornWrite4K {
                    keep_prob_pct: 60,
                    tear_prob_pct: 70,
                    pattern: Tear4kPattern::Random,
                });
            }
            if cfg.faults.branches_per_barrier >= 3 {
                ps.push(CrashPolicy::KeepAllUnflushed);
            }
            ps
        };

        for (p_idx, policy) in policies.iter().enumerate() {
            let seed = cfg.faults.base_seed ^ ((b_order as u64) << 16) ^ (p_idx as u64);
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
    let jobs = if cfg.accel == VmAccel::TcgIcount {
        1
    } else {
        cfg.jobs.max(1)
    };
    let sem = Arc::new(Semaphore::new(jobs));
    let mut join_set = JoinSet::new();

    for (idx, cand) in candidates.into_iter().enumerate() {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let assets_c = assets.clone();
        let svc_c = cfg.service.clone();
        let wl_c = cfg.workload.clone();
        let lspec_c = ledger_spec.clone();
        let tools_c = tools_path.clone();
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
                &tools_c,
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
        let patch = CowDiskPatch::from_snapshot(&cand.snapshot)?;
        return finalize_http_failure(
            cfg,
            base_disk,
            &tools_sha256,
            viols,
            &cand.label,
            Some(cand.flush_num),
            Some(patch),
            retry_key,
            &cand.attempts_at_cut,
            attempts.len(),
            live_committed,
            evaluated,
            failed,
            srv_store.barriers().len(),
            start,
        );
    }

    Ok(HttpGateReport {
        passed: !any_budget_exceeded,
        budget_exceeded: any_budget_exceeded,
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
    tools_path: &Path,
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
    vm_cfg.tools_disk = Some(tools_path.to_path_buf());
    vm_cfg.require_mount_ok = false;

    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Ok((
                vec![Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("recovery VM failed to boot at {phase}: {e:#}"),
                }],
                false,
            ));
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

        // Optional SQLite integrity_check before restarting service (preserving subpaths under /mnt/data!).
        if let Some(db_path) = sqlite_integrity_check {
            let db_rel = db_path
                .strip_prefix("/mnt/data/")
                .unwrap_or(db_path)
                .trim_start_matches('/');
            match vm.sqlite_verify(db_rel).await {
                Ok(sv) => {
                    if !sv.db_exists || !sv.integrity_ok || sv.remounted_ro || sv.ext4_errors_count > 0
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

        // Restart unmodified HTTP service on crashed disk!
        if let Err(e) = start_service_stack(&mut vm, svc).await {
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
    cow_patch: Option<CowDiskPatch>,
    post_crash_replay_key: Option<String>,
    cut_attempts: &[TransferAttempt],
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
        digest_sha256: compute_http_digest(&kinds, phase, first_msg),
    };

    let mut saved_seed = None;
    if let Some(out_dir) = &cfg.out_dir {
        std::fs::create_dir_all(out_dir)?;
        let seed_path = out_dir.join("bug.seed");
        let patch_file = if let Some(patch) = cow_patch {
            let name = "bug.seed.cow.json".to_string();
            std::fs::write(out_dir.join(&name), serde_json::to_string(&patch)?)?;
            Some(name)
        } else {
            None
        };
        let mut svc_spec = cfg.service.clone();
        svc_spec.tools_sha256 = Some(tools_sha256.to_string());
        let exact_disk_attempts = if patch_file.is_some() {
            cut_attempts.to_vec()
        } else {
            Vec::new()
        };
        let seed = HttpServiceSeed {
            schema_version: SCHEMA_VERSION,
            kind: "http_service_seed".to_string(),
            nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
            service: svc_spec,
            workload: cfg.workload.clone(),
            faults: cfg.faults.clone(),
            sqlite_integrity_check: cfg.sqlite_integrity_check.clone(),
            accel: cfg.accel,
            base_disk_sha256: base_disk.sha256().to_string(),
            expected_failure: sig.clone(),
            post_crash_replay_key,
            exact_disk_patch_file: patch_file,
            exact_disk_attempts,
        };
        let pretty = serde_json::to_string_pretty(&seed)?;
        let encoded = if pretty.len() <= 4800 {
            pretty
        } else {
            serde_json::to_string(&seed)?
        };
        std::fs::write(&seed_path, encoded)?;
        saved_seed = Some(seed_path.display().to_string());
    }

    Ok(HttpGateReport {
        passed: false,
        budget_exceeded: false,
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
    if !seed.base_disk_sha256.is_empty() && base_disk.sha256() != seed.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: http_service_seed expects {}, local base disk is {}",
            seed.base_disk_sha256,
            base_disk.sha256()
        );
    }
    let accel = accel_override.unwrap_or(seed.accel);
    let has_override = service_override.is_some();
    let mut service = service_override.unwrap_or_else(|| seed.service.clone());
    let resolved_img = {
        let p = PathBuf::from(&service.tools_img);
        if p.is_absolute() || p.is_file() {
            p
        } else {
            seed_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(p)
        }
    };
    if !resolved_img.is_file() {
        bail!("missing HTTP service tools_img at {}", resolved_img.display());
    }
    if !has_override {
        if let Some(expected_sha) = &service.tools_sha256 {
            let actual_sha = compute_file_sha256(&resolved_img)?;
            anyhow::ensure!(
                &actual_sha == expected_sha,
                "tools_sha256 mismatch for {}: expected {expected_sha}, got {actual_sha}",
                resolved_img.display()
            );
        }
    }
    service.tools_img = resolved_img.display().to_string();

    let start = Instant::now();
    if exact_disk {
        let patch_rel = seed.exact_disk_patch_file.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "HTTP seed {} was caught live (no exact_disk_patch_file); replay without --exact-disk",
                seed_path.display()
            )
        })?;
        let seed_dir = seed_path.parent().unwrap_or_else(|| Path::new("."));
        let patch_path = resolve_confined_rel_path(seed_dir, patch_rel)?;
        let patch: CowDiskPatch = serde_json::from_str(&std::fs::read_to_string(&patch_path)?)?;
        let snap = patch.apply_to_base(base_disk.as_ref().clone())?;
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
        let tmp = TempDirGuard::new("nemesis-http-exact")?;
        let (viols, _budget_exceeded) = evaluate_http_recovery_candidate(
            assets,
            &service,
            &seed.workload,
            &ledger_spec,
            &resolved_img,
            seed.sqlite_integrity_check.as_deref(),
            accel,
            tmp.path(),
            snap,
            seed.exact_disk_attempts.clone(),
            retry_tx.as_ref(),
            &seed.expected_failure.phase,
        )
        .await?;
        let reproduced = !viols.is_empty();
        let mut kinds: Vec<ViolationKind> = viols.iter().map(|v| v.kind).collect();
        kinds.sort();
        kinds.dedup();
        let kinds_match = reproduced && kinds == seed.expected_failure.violation_kinds;
        return Ok(HttpReplayResult {
            reproduced_failure: reproduced,
            kinds_match,
            wall_ms: start.elapsed().as_millis() as u64,
            violations: viols,
        });
    }

    let cfg = HttpGateConfig {
        service,
        workload: seed.workload,
        faults: seed.faults,
        sqlite_integrity_check: seed.sqlite_integrity_check,
        accel,
        jobs: 4,
        out_dir: None,
    };
    let report = run_http_service_gate(assets, base_disk, &cfg).await?;
    let actual_kinds = report
        .failure_signature
        .as_ref()
        .map(|s| s.violation_kinds.clone())
        .unwrap_or_default();
    let reproduced = !report.violations.is_empty();
    let kinds_match = reproduced && actual_kinds == seed.expected_failure.violation_kinds;
    Ok(HttpReplayResult {
        reproduced_failure: reproduced,
        kinds_match,
        wall_ms: start.elapsed().as_millis() as u64,
        violations: report.violations,
    })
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
