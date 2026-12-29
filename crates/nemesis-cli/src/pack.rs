use anyhow::{bail, Context, Result};
use nemesis_oci::{
    import_oci_tar_file, load_cached_oci_image, load_oci_tag, pull_oci_image, ImportedOciImage,
};
use nemesis_oracle::{
    compute_file_sha256, resolve_confined_rel_path, ByoWorkloadSpec, ClusterByoScheduledFault,
    FsType, HttpEndpointsSpec, HttpFaultsSpec, HttpSidecarSpec, HttpStatefulFuzzSpec,
    HttpWebhookWorkloadSpec, MultiverseConfig, PropertyConfig,
};
use nemesis_vm::{MockCallMatcher, MockFaultSpec, MockRuleSpec, MockServerSpec};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const PACK_EPOCH_I64: i64 = 1_765_929_600;
const PACK_EPOCH: &str = "1765929600";
const PACK_UUID: &str = "44444444-5555-4666-8777-888888888888";
const PACK_HASH_SEED: &str = "44444444-5555-4666-8777-888888888889";
const MAX_PACK_DEPTH: usize = 64;

static PACK_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn random_u64_os() -> u64 {
    let mut buf = [0u8; 8];
    let rc = unsafe { libc::getrandom(buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if rc == 8 {
        u64::from_le_bytes(buf)
    } else {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        t ^ (std::process::id() as u64).wrapping_mul(0x9e3779b97f4a7c15)
    }
}

pub(crate) fn create_private_temp_dir(prefix: &str) -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = PACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let rnd = random_u64_os();
        let dir = base.join(format!("nemesis-{prefix}-{pid}-{seq}-{rnd:08x}"));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("failed to create unique 0o700 temp directory for {prefix:?}")
}

#[derive(Debug, Deserialize)]
pub struct NemesisToml {
    /// Legacy GenericPack target (`[target]`). Mutually exclusive with `[service]` and `[cluster]`.
    #[serde(default)]
    pub target: Option<TomlTarget>,
    /// Zero-Adapter HTTP Service target (`[service]`). Mutually exclusive with `[target]` and `[cluster]`.
    #[serde(default)]
    pub service: Option<TomlService>,
    /// Zero-Adapter Multi-Node BYO & OCI Cluster (`[cluster]` + `[[cluster.nodes]]`).
    /// Mutually exclusive with `[service]` and `[target]`.
    #[serde(default)]
    pub cluster: Option<TomlCluster>,
    #[serde(default)]
    pub workload: TomlWorkload,
    #[serde(default)]
    pub sweep: TomlSweep,
    #[serde(default)]
    pub faults: HttpFaultsSpec,
    #[serde(default)]
    pub oracle: TomlOracle,
    /// Antithesis-style `always` / `sometimes` / `reachable` property expectations (`[properties]`).
    #[serde(default)]
    pub properties: PropertyConfig,
    /// Depth-1 Golden VM RAM Snapshot & CoW Multiverse exploration settings (`[multiverse]`).
    #[serde(default)]
    pub multiverse: MultiverseConfig,
    #[serde(default)]
    pub regressions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct TomlService {
    pub name: String,
    /// Single static/musl Linux binary auto-staged as `/mnt/tools/bin/app`.
    #[serde(default)]
    pub binary: Option<String>,
    /// Optional multi-file directory packed into `/mnt/tools/`.
    #[serde(default)]
    pub pack_dir: Option<String>,
    /// Optional OCI / Docker container image (`./path/to/app.tar`, `oci:<tag>`, or `sha256:<hex>`).
    #[serde(default)]
    pub image: Option<String>,
    /// Relative binary path inside `/mnt/tools/` (for `pack_dir`, default `bin/app`) or argv[0] override (for `image`).
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub setup_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub data_mounts: Vec<String>,
    #[serde(default)]
    pub ready_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub ready_timeout_ms: Option<u64>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub health: Option<String>,
    /// When true, target is a one-shot CLI / embedded DB (not a persistent network daemon).
    #[serde(default)]
    pub oneshot: bool,
    /// Guest RAM in MiB. If omitted: auto-defaults to 256 (binary/pack), 512 (single container), 1024 (with DB sidecar).
    #[serde(default)]
    pub memory_mb: Option<u32>,
    /// Guest vCPU count (`1..=4`, default `1`; unlocks multi-core Go/Tokio concurrency on KVM).
    #[serde(default)]
    pub vcpus: Option<u8>,
    #[serde(default)]
    pub size_mb: Option<u64>,
    #[serde(default)]
    pub sidecars: Vec<HttpSidecarSpec>,
    /// Declarative guest loopback HTTP/1.1 + SSE chaos mock servers (`[[service.mocks]]`).
    #[serde(default)]
    pub mocks: Vec<TomlMockServer>,
    /// Data filesystem type (`ext4` default, or `xfs`).
    #[serde(default)]
    pub fs: FsType,
    /// Optional target-scoped Linux `CLONE_NEWTIME` monotonic/boottime clock offset (ms).
    #[serde(default)]
    pub monotonic_offset_ms: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TomlCluster {
    pub name: String,
    #[serde(default)]
    pub nodes: Vec<TomlClusterNode>,
    /// Optional explicit client node ID (1..=254, distinct from server nodes; auto-selected if omitted).
    #[serde(default)]
    pub client_node: Option<u8>,
    /// Client microVM RAM in MiB (default 192, or 384 when `client_image` is set).
    #[serde(default)]
    pub client_memory_mb: Option<u32>,
    /// Optional OCI image for the client microVM (for running python/go/curl BYO test harnesses).
    #[serde(default)]
    pub client_image: Option<String>,
    #[serde(default)]
    pub client_working_dir: Option<String>,
    #[serde(default)]
    pub client_user: Option<String>,
    /// Default per-node server RAM in MiB (overridable per `[[cluster.nodes]]`).
    #[serde(default)]
    pub memory_mb: Option<u32>,
    /// Default per-node guest vCPUs `1..=4` (overridable per `[[cluster.nodes]]`).
    #[serde(default)]
    pub vcpus: Option<u8>,
    /// Milliseconds to wait after all nodes report ready before starting `workload_cmd` (default 2000).
    #[serde(default)]
    pub settle_ms: Option<u64>,
    /// Data filesystem type (`ext4` default, or `xfs`).
    #[serde(default)]
    pub fs: FsType,
    /// Optional data disk size (`"32m"` default or `"256m"`, or explicit path to a base disk image).
    #[serde(default)]
    pub data_disk_size: Option<String>,
    /// Optional built-in cluster fault preset (`split-brain`, `clock-spike-360s`, `power-cut-leader`, etc.).
    #[serde(default)]
    pub preset: Option<String>,
    /// Deterministic PRNG seed for `nemesis-net` and fault schedule (default 42).
    #[serde(default)]
    pub net_seed: Option<u64>,
    /// Explicit scheduled faults (`[[cluster.faults]]`). Cannot be combined with `preset`.
    #[serde(default)]
    pub faults: Vec<ClusterByoScheduledFault>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TomlClusterNode {
    /// Starting node ID (`1..=254`; IP is `10.77.0.<id>`). Auto-assigned sequentially if omitted.
    #[serde(default)]
    pub id: Option<u8>,
    /// Optional homogeneous replica count (`1..=16`): expands into `count` consecutive node IDs!
    #[serde(default)]
    pub count: Option<u8>,
    /// Optional node label (defaults to `node<id>` or `<name>-<id>` when `count > 1`).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub binary: Option<String>,
    #[serde(default)]
    pub pack_dir: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub data_mounts: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub health: Option<String>,
    #[serde(default)]
    pub ready_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub ready_timeout_ms: Option<u64>,
    #[serde(default)]
    pub memory_mb: Option<u32>,
    #[serde(default)]
    pub vcpus: Option<u8>,
    #[serde(default)]
    pub size_mb: Option<u64>,
    /// Optional target-scoped Linux `CLONE_NEWTIME` monotonic/boottime clock offset (ms).
    #[serde(default)]
    pub monotonic_offset_ms: Option<i64>,
    #[serde(default)]
    pub mocks: Vec<TomlMockServer>,
}

#[derive(Debug, Clone)]
pub struct ExpandedTomlClusterNode {
    pub id: u8,
    pub name: String,
    pub binary: Option<String>,
    pub pack_dir: Option<String>,
    pub image: Option<String>,
    pub program: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<String>,
    pub user: Option<String>,
    pub data_mounts: Vec<String>,
    pub port: Option<u16>,
    pub health: Option<String>,
    pub ready_cmd: Option<Vec<String>>,
    pub ready_timeout_ms: Option<u64>,
    pub memory_mb: Option<u32>,
    pub vcpus: Option<u8>,
    pub size_mb: Option<u64>,
    pub monotonic_offset_ms: Option<i64>,
    pub mocks: Vec<TomlMockServer>,
}

/// Expand `[[cluster.nodes]]` entries (supporting optional `count = N` homogeneous shorthand)
/// into concrete per-node specifications with validated unique IDs (`1..=254`) and names.
pub fn expand_toml_cluster_nodes(cluster: &TomlCluster) -> Result<Vec<ExpandedTomlClusterNode>> {
    if cluster.nodes.is_empty() {
        bail!("[cluster] must define at least one [[cluster.nodes]] entry");
    }
    let mut out = Vec::new();
    let mut used_ids = BTreeSet::new();
    let mut used_names = BTreeSet::new();

    for raw in &cluster.nodes {
        let count = raw.count.unwrap_or(1);
        if count == 0 || count > 16 {
            bail!("[[cluster.nodes]].count must be in 1..=16 (got {count})");
        }
        let start_id = match raw.id {
            Some(id) => id,
            None => (1u8..=254)
                .find(|&cand| {
                    (0..count).all(|off| {
                        cand.checked_add(off)
                            .is_some_and(|v| (1..=254).contains(&v) && !used_ids.contains(&v))
                    })
                })
                .ok_or_else(|| {
                    anyhow::anyhow!("no contiguous range of {count} free node IDs in 1..=254")
                })?,
        };
        for offset in 0..count {
            let id = start_id
                .checked_add(offset)
                .ok_or_else(|| anyhow::anyhow!("[[cluster.nodes]] id overflowed u8"))?;
            if id == 0 || id == 255 {
                bail!("invalid [[cluster.nodes]] id {id}: must be in 1..=254");
            }
            if !used_ids.insert(id) {
                bail!("duplicate [[cluster.nodes]] id {id}");
            }
            let name = match &raw.name {
                Some(base) if count > 1 => format!("{base}-{id}"),
                Some(base) => base.clone(),
                None => format!("node{id}"),
            };
            validate_target_name(&name)?;
            if !used_names.insert(name.clone()) {
                bail!("duplicate [[cluster.nodes]] name {name:?}");
            }
            out.push(ExpandedTomlClusterNode {
                id,
                name,
                binary: raw.binary.clone(),
                pack_dir: raw.pack_dir.clone(),
                image: raw.image.clone(),
                program: raw.program.clone(),
                args: raw.args.clone(),
                env: raw.env.clone(),
                working_dir: raw.working_dir.clone(),
                user: raw.user.clone(),
                data_mounts: raw.data_mounts.clone(),
                port: raw.port,
                health: raw.health.clone(),
                ready_cmd: raw.ready_cmd.clone(),
                ready_timeout_ms: raw.ready_timeout_ms,
                memory_mb: raw.memory_mb.or(cluster.memory_mb),
                vcpus: raw.vcpus.or(cluster.vcpus),
                size_mb: raw.size_mb,
                monotonic_offset_ms: raw.monotonic_offset_ms,
                mocks: raw.mocks.clone(),
            });
        }
    }
    if out.len() > 16 {
        bail!("[[cluster.nodes]] total expanded node count ({}) exceeds maximum 16", out.len());
    }
    Ok(out)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TomlMockServer {
    pub name: String,
    /// Optional pure-data preset (`"stripe"`, `"openai-sse"`, `"anthropic-sse"`) expanding into
    /// generic [`MockRuleSpec`] entries (custom `rules` run first and can inject faults/overrides).
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub side_effect: Option<bool>,
    #[serde(default)]
    pub dedup_by_effect_id: Option<bool>,
    #[serde(default)]
    pub effect_id_header: Option<String>,
    #[serde(default)]
    pub effect_id_json: Option<String>,
    #[serde(default = "default_mock_status_404")]
    pub default_status: u16,
    #[serde(default)]
    pub max_effects_per_op: Option<usize>,
    #[serde(default)]
    pub rules: Vec<TomlMockRule>,
}

fn default_mock_status_404() -> u16 {
    404
}

fn default_mock_star() -> String {
    "*".to_string()
}

fn default_mock_200() -> u16 {
    200
}

fn default_mock_on_call() -> String {
    "all".to_string()
}

fn default_mock_fault() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TomlMockRule {
    pub id: String,
    #[serde(default = "default_mock_star")]
    pub method: String,
    #[serde(default = "default_mock_star")]
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json_match: BTreeMap<String, String>,
    /// `"all" | "first" | "nth:N" | "every:N" | "range:A..=B"`
    #[serde(default = "default_mock_on_call")]
    pub on_call: String,
    #[serde(default = "default_mock_200")]
    pub status: u16,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub sse_chunks: Vec<String>,
    #[serde(default)]
    pub commit_before_fault: bool,
    /// `"none" | "status:C" | "delay_ms:M" | "timeout_hang" | "reset_before_headers" | "drop_after_bytes:N" | "sse_drop_after_chunk:N"`
    #[serde(default = "default_mock_fault")]
    pub fault: String,
}

pub fn parse_mock_call_matcher(raw: &str) -> Result<MockCallMatcher> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "all" {
        return Ok(MockCallMatcher::All);
    }
    if s == "first" {
        return Ok(MockCallMatcher::First);
    }
    if let Some(rest) = s.strip_prefix("nth:") {
        let n: u64 = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid on_call {raw:?}"))?;
        if n == 0 {
            bail!("on_call {raw:?} must be >= 1");
        }
        return Ok(MockCallMatcher::Nth { n });
    }
    if let Some(rest) = s.strip_prefix("every:") {
        let n: u64 = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid on_call {raw:?}"))?;
        if n == 0 {
            bail!("on_call {raw:?} must be >= 1");
        }
        return Ok(MockCallMatcher::Every { n });
    }
    if let Some(rest) = s.strip_prefix("range:") {
        let (a_s, b_s) = rest
            .split_once("..=")
            .ok_or_else(|| anyhow::anyhow!("invalid range syntax in on_call {raw:?} (expected range:A..=B)"))?;
        let start: u64 = a_s.trim().parse().with_context(|| format!("invalid range start in {raw:?}"))?;
        let end: u64 = b_s.trim().parse().with_context(|| format!("invalid range end in {raw:?}"))?;
        if start == 0 || end < start {
            bail!("invalid range bounds in on_call {raw:?} (must satisfy 1 <= A <= B)");
        }
        return Ok(MockCallMatcher::Range { start, end });
    }
    bail!("unsupported mock rule on_call {raw:?} (expected all|first|nth:N|every:N|range:A..=B)")
}

pub fn parse_mock_fault_spec(raw: &str) -> Result<MockFaultSpec> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "none" {
        return Ok(MockFaultSpec::None);
    }
    if s == "timeout_hang" {
        return Ok(MockFaultSpec::TimeoutHang);
    }
    if s == "reset_before_headers" {
        return Ok(MockFaultSpec::ResetBeforeHeaders);
    }
    if let Some(rest) = s.strip_prefix("status:") {
        let code: u16 = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid mock fault {raw:?}"))?;
        return Ok(MockFaultSpec::Status { code });
    }
    if let Some(rest) = s.strip_prefix("delay_ms:") {
        let ms: u64 = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid mock fault {raw:?}"))?;
        return Ok(MockFaultSpec::DelayMs { ms });
    }
    if let Some(rest) = s.strip_prefix("drop_after_bytes:") {
        let bytes: usize = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid mock fault {raw:?}"))?;
        return Ok(MockFaultSpec::DropAfterBytes { bytes });
    }
    if let Some(rest) = s.strip_prefix("sse_drop_after_chunk:") {
        let chunk: usize = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid mock fault {raw:?}"))?;
        if chunk == 0 {
            bail!("sse_drop_after_chunk must be >= 1 (got {raw:?})");
        }
        return Ok(MockFaultSpec::SseDropAfterChunk { chunk });
    }
    if let Some(rest) = s.strip_prefix("drip_bytes:") {
        let (chunk_s, delay_s) = rest
            .trim()
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid drip_bytes fault {raw:?} (expected drip_bytes:CHUNK:DELAY_MS)"))?;
        let chunk_bytes: usize = chunk_s
            .trim()
            .parse()
            .with_context(|| format!("invalid drip_bytes chunk_bytes in {raw:?}"))?;
        let delay_ms: u64 = delay_s
            .trim()
            .parse()
            .with_context(|| format!("invalid drip_bytes delay_ms in {raw:?}"))?;
        if chunk_bytes == 0 {
            bail!("drip_bytes chunk_bytes must be >= 1 (got {raw:?})");
        }
        return Ok(MockFaultSpec::DripBytes {
            chunk_bytes,
            delay_ms,
        });
    }
    if let Some(rest) = s.strip_prefix("half_close_after_bytes:") {
        let bytes: usize = rest
            .trim()
            .parse()
            .with_context(|| format!("invalid mock fault {raw:?}"))?;
        return Ok(MockFaultSpec::HalfCloseAfterBytes { bytes });
    }
    bail!(
        "unsupported mock rule fault {raw:?} (expected none|status:C|delay_ms:M|timeout_hang|reset_before_headers|drop_after_bytes:N|sse_drop_after_chunk:N|drip_bytes:CHUNK:DELAY_MS|half_close_after_bytes:N)"
    )
}

/// Expand a `[[service.mocks]]` TOML entry (including optional pure-data `preset`) into a
/// 100% generic [`MockServerSpec`]. Custom rules evaluate before preset fallback rules.
pub fn expand_toml_mock_server(raw: &TomlMockServer) -> Result<MockServerSpec> {
    validate_target_name(&raw.name)?;
    let mut rules: Vec<MockRuleSpec> = Vec::with_capacity(raw.rules.len() + 4);
    for r in &raw.rules {
        rules.push(MockRuleSpec {
            id: r.id.clone(),
            method: r.method.clone(),
            path: r.path.clone(),
            headers: r.headers.clone(),
            json_match: r.json_match.clone(),
            on_call: parse_mock_call_matcher(&r.on_call)?,
            status: r.status,
            response_headers: r.response_headers.clone(),
            body: r.body.clone(),
            sse_chunks: r.sse_chunks.clone(),
            commit_before_fault: r.commit_before_fault,
            fault: parse_mock_fault_spec(&r.fault)?,
        });
    }

    let mut hosts = raw.hosts.clone();
    let mut side_effect = raw.side_effect;
    let mut dedup_by_effect_id = raw.dedup_by_effect_id;
    let mut effect_id_header = raw.effect_id_header.clone();

    if let Some(preset_raw) = raw.preset.as_deref() {
        match preset_raw.trim().to_ascii_lowercase().as_str() {
            "stripe" => {
                if hosts.is_empty() {
                    hosts.push("api.stripe.com".to_string());
                }
                side_effect.get_or_insert(true);
                dedup_by_effect_id.get_or_insert(true);
                if effect_id_header.is_none() {
                    effect_id_header = Some("Idempotency-Key".to_string());
                }
                for (id, path, prefix, obj) in [
                    ("preset_stripe_charges", "/v1/charges*", "ch", "charge"),
                    (
                        "preset_stripe_payment_intents",
                        "/v1/payment_intents*",
                        "pi",
                        "payment_intent",
                    ),
                    ("preset_stripe_refunds", "/v1/refunds*", "re", "refund"),
                ] {
                    rules.push(MockRuleSpec {
                        id: id.to_string(),
                        method: "POST".to_string(),
                        path: path.to_string(),
                        headers: BTreeMap::new(),
                        json_match: BTreeMap::new(),
                        on_call: MockCallMatcher::All,
                        status: 200,
                        response_headers: BTreeMap::new(),
                        body: format!(
                            r#"{{"id":"{prefix}_{{{{seq}}}}","object":"{obj}","status":"succeeded","idempotency_key":"{{{{effect_id}}}}"}}"#
                        ),
                        sse_chunks: Vec::new(),
                        commit_before_fault: false,
                        fault: MockFaultSpec::None,
                    });
                }
            }
            "openai-sse" => {
                if hosts.is_empty() {
                    hosts.push("api.openai.com".to_string());
                }
                side_effect.get_or_insert(true);
                if effect_id_header.is_none() {
                    effect_id_header = Some("X-Request-ID".to_string());
                }
                let mut stream_match = BTreeMap::new();
                stream_match.insert("stream".to_string(), "true".to_string());
                rules.push(MockRuleSpec {
                    id: "preset_openai_chat_sse".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/chat/completions*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: stream_match,
                    on_call: MockCallMatcher::All,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: String::new(),
                    sse_chunks: vec![
                        "data: {\"id\":\"chatcmpl-{{seq}}\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n".to_string(),
                        "data: [DONE]\n\n".to_string(),
                    ],
                    commit_before_fault: false,
                    fault: MockFaultSpec::None,
                });
                rules.push(MockRuleSpec {
                    id: "preset_openai_chat_ok".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/chat/completions*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: BTreeMap::new(),
                    on_call: MockCallMatcher::All,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: r#"{"id":"chatcmpl-{{seq}}","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"total_tokens":16}}"#.to_string(),
                    sse_chunks: Vec::new(),
                    commit_before_fault: false,
                    fault: MockFaultSpec::None,
                });
                rules.push(MockRuleSpec {
                    id: "preset_openai_responses_ok".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/responses*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: BTreeMap::new(),
                    on_call: MockCallMatcher::All,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: r#"{"id":"resp_{{seq}}","status":"completed","output_text":"ok"}"#.to_string(),
                    sse_chunks: Vec::new(),
                    commit_before_fault: false,
                    fault: MockFaultSpec::None,
                });
            }
            "anthropic-sse" => {
                if hosts.is_empty() {
                    hosts.push("api.anthropic.com".to_string());
                }
                side_effect.get_or_insert(true);
                if effect_id_header.is_none() {
                    effect_id_header = Some("X-Request-ID".to_string());
                }
                let mut stream_match = BTreeMap::new();
                stream_match.insert("stream".to_string(), "true".to_string());
                rules.push(MockRuleSpec {
                    id: "preset_anthropic_messages_sse".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: stream_match,
                    on_call: MockCallMatcher::All,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: String::new(),
                    sse_chunks: vec![
                        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_{{seq}}\"}}\n\n".to_string(),
                        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n".to_string(),
                        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
                    ],
                    commit_before_fault: false,
                    fault: MockFaultSpec::None,
                });
                rules.push(MockRuleSpec {
                    id: "preset_anthropic_messages_ok".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: BTreeMap::new(),
                    on_call: MockCallMatcher::All,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: r#"{"id":"msg_{{seq}}","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}]}"#.to_string(),
                    sse_chunks: Vec::new(),
                    commit_before_fault: false,
                    fault: MockFaultSpec::None,
                });
            }
            other => {
                bail!(
                    "unsupported [[service.mocks]] preset {other:?} (supported: \"stripe\", \"openai-sse\", \"anthropic-sse\")"
                );
            }
        }
    }

    Ok(MockServerSpec {
        name: raw.name.clone(),
        port: raw.port,
        hosts,
        side_effect: side_effect.unwrap_or(false),
        dedup_by_effect_id: dedup_by_effect_id.unwrap_or(false),
        effect_id_header,
        effect_id_json: raw.effect_id_json.clone(),
        default_status: raw.default_status,
        max_effects_per_op: raw.max_effects_per_op,
        rules,
    })
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct TomlOracle {
    #[serde(default)]
    pub sqlite_integrity_check: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TomlTarget {
    pub name: String,
    pub pack_dir: String,
    #[serde(default = "default_adapter")]
    pub adapter: String,
    #[serde(default)]
    pub config_json: String,
    #[serde(default)]
    pub mix_deletes: bool,
    #[serde(default = "default_mem_mb")]
    pub memory_mb: u32,
    #[serde(default)]
    pub size_mb: Option<u64>,
    /// Data filesystem type (`ext4` default, or `xfs`).
    #[serde(default)]
    pub fs: FsType,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TomlWorkload {
    #[serde(default = "default_ops")]
    pub ops: u64,
    #[serde(default = "default_val_bytes")]
    pub value_bytes: usize,
    #[serde(default = "default_wl_seed")]
    pub workload_seed: u64,
    #[serde(default = "default_true")]
    pub trigger_writeback: bool,
    // Optional HTTP ledger fields (used when `[service]` is present)
    #[serde(default = "default_accounts")]
    pub accounts: Vec<String>,
    #[serde(default = "default_initial_balance")]
    pub initial_balance: i64,
    #[serde(default)]
    pub min_balance: i64,
    #[serde(default)]
    pub http: HttpEndpointsSpec,
    /// Optional generic idempotent webhook / CRUD durability workload (`[workload.webhook]`).
    #[serde(default)]
    pub webhook: Option<HttpWebhookWorkloadSpec>,
    /// Optional zero-hardcoded Bring-Your-Own workload & verifier (`[workload.byo]`).
    #[serde(default)]
    pub byo: Option<ByoWorkloadSpec>,
    /// Optional built-in concurrent `@http-stateful` / S3 ETag CAS fuzzer (`[workload.fuzz]`).
    #[serde(default)]
    pub fuzz: Option<HttpStatefulFuzzSpec>,
}

fn default_accounts() -> Vec<String> {
    vec![
        "acct_alice".to_string(),
        "acct_bob".to_string(),
        "acct_carol".to_string(),
        "acct_dave".to_string(),
    ]
}

fn default_initial_balance() -> i64 {
    10_000
}

impl Default for TomlWorkload {
    fn default() -> Self {
        Self {
            ops: default_ops(),
            value_bytes: default_val_bytes(),
            workload_seed: default_wl_seed(),
            trigger_writeback: true,
            accounts: default_accounts(),
            initial_balance: default_initial_balance(),
            min_balance: 0,
            http: HttpEndpointsSpec::default(),
            webhook: None,
            byo: None,
            fuzz: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TomlSweep {
    #[serde(default = "default_base_seed")]
    pub base_seed: u64,
    #[serde(default = "default_branches")]
    pub branches_per_barrier: usize,
    #[serde(default = "default_true")]
    pub torn_4k: bool,
    #[serde(default)]
    pub nested_crash: bool,
    #[serde(default = "default_nested")]
    pub max_nested_barriers: usize,
}

impl Default for TomlSweep {
    fn default() -> Self {
        Self {
            base_seed: default_base_seed(),
            branches_per_barrier: default_branches(),
            torn_4k: true,
            nested_crash: false,
            max_nested_barriers: default_nested(),
        }
    }
}

fn default_adapter() -> String {
    "bin/nemesis-adapter".to_string()
}
fn default_mem_mb() -> u32 {
    384
}
fn default_ops() -> u64 {
    8
}
fn default_val_bytes() -> usize {
    512
}
fn default_wl_seed() -> u64 {
    1
}
fn default_base_seed() -> u64 {
    2000
}
fn default_branches() -> usize {
    3
}
fn default_nested() -> usize {
    2
}
fn default_true() -> bool {
    true
}

impl NemesisToml {
    /// Compute canonical SHA-256 over all **invariant** `nemesis.toml` fields (workload, sweep,
    /// faults, oracle, service/target topology, data_mounts, header keys, sidecar names, fs),
    /// strictly excluding mutable artifact paths (`binary`/`image`/`pack_dir`) and secret
    /// env/header values so `nemesis verify-fix --config` blocks reward-hacking config edits
    /// while permitting binary/image rebuilds and secret rotation.
    pub fn compute_canonical_config_sha256(&self) -> Result<String> {
        let svc_inv = match self.service.as_ref() {
            Some(s) => {
                let mut header_keys: Vec<&str> = s.headers.keys().map(String::as_str).collect();
                header_keys.sort_unstable();
                let mut sidecar_names: Vec<&str> =
                    s.sidecars.iter().map(|sc| sc.name.as_str()).collect();
                sidecar_names.sort_unstable();
                let mut data_mounts = s.data_mounts.clone();
                data_mounts.sort();
                let mut expanded_mocks: Vec<MockServerSpec> = Vec::with_capacity(s.mocks.len());
                for m in &s.mocks {
                    expanded_mocks.push(expand_toml_mock_server(m)?);
                }
                expanded_mocks.sort_by(|a, b| a.name.cmp(&b.name));
                let mut obj = serde_json::json!({
                    "name": &s.name,
                    "port": s.port,
                    "health": &s.health,
                    "oneshot": s.oneshot,
                    "args": &s.args,
                    "data_mounts": data_mounts,
                    "setup_cmd": &s.setup_cmd,
                    "ready_cmd": &s.ready_cmd,
                    "header_keys": header_keys,
                    "sidecar_names": sidecar_names,
                    "fs": s.fs,
                });
                if !expanded_mocks.is_empty() {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert("mocks".to_string(), serde_json::to_value(&expanded_mocks)?);
                    }
                }
                if let Some(vc) = s.vcpus.filter(|&v| v > 1) {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert("vcpus".to_string(), serde_json::Value::from(vc.clamp(1, 4)));
                    }
                }
                if let Some(off) = s.monotonic_offset_ms.filter(|&m| m != 0) {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert(
                            "monotonic_offset_ms".to_string(),
                            serde_json::Value::from(off),
                        );
                    }
                }
                Some(obj)
            }
            None => None,
        };
        let cluster_inv = match self.cluster.as_ref() {
            Some(c) => {
                let expanded = expand_toml_cluster_nodes(c)?;
                let mut nodes_json = Vec::with_capacity(expanded.len());
                for n in &expanded {
                    let mut env_keys: Vec<&str> = n.env.keys().map(String::as_str).collect();
                    env_keys.sort_unstable();
                    let mut mounts = n.data_mounts.clone();
                    mounts.sort();
                    let mut expanded_mocks: Vec<MockServerSpec> =
                        Vec::with_capacity(n.mocks.len());
                    for m in &n.mocks {
                        expanded_mocks.push(expand_toml_mock_server(m)?);
                    }
                    expanded_mocks.sort_by(|a, b| a.name.cmp(&b.name));
                    nodes_json.push(serde_json::json!({
                        "id": n.id,
                        "name": &n.name,
                        "program": &n.program,
                        "args": &n.args,
                        "env_keys": env_keys,
                        "working_dir": &n.working_dir,
                        "user": &n.user,
                        "data_mounts": mounts,
                        "port": n.port,
                        "health": &n.health,
                        "ready_cmd": &n.ready_cmd,
                        "ready_timeout_ms": n.ready_timeout_ms,
                        "memory_mb": n.memory_mb,
                        "vcpus": n.vcpus.unwrap_or(1).clamp(1, 4),
                        "monotonic_offset_ms": n.monotonic_offset_ms.filter(|&m| m != 0),
                        "mocks": expanded_mocks,
                    }));
                }
                Some(serde_json::json!({
                    "name": &c.name,
                    "client_node": c.client_node,
                    "client_memory_mb": c.client_memory_mb,
                    "client_image": &c.client_image,
                    "client_working_dir": &c.client_working_dir,
                    "client_user": &c.client_user,
                    "memory_mb": c.memory_mb,
                    "fs": c.fs,
                    "settle_ms": c.settle_ms,
                    "data_disk_size": &c.data_disk_size,
                    "preset": &c.preset,
                    "net_seed": c.net_seed,
                    "faults": &c.faults,
                    "nodes": nodes_json,
                }))
            }
            None => None,
        };
        let target_inv = self.target.as_ref().map(|t| {
            serde_json::json!({
                "name": &t.name,
                "adapter": &t.adapter,
                "config_json": &t.config_json,
                "mix_deletes": t.mix_deletes,
                "fs": t.fs,
            })
        });
        let mut workload_val = serde_json::to_value(&self.workload)?;
        // Match `[service].headers`: hash only sorted `[workload.fuzz].headers` keys so secret
        // rotation does not break `verify-fix --config` while keeping `payload_profile` locked.
        if let Some(fuzz_obj) = workload_val
            .get_mut("fuzz")
            .and_then(|v| v.as_object_mut())
        {
            if let Some(hdrs) = fuzz_obj.remove("headers").and_then(|v| v.as_object().cloned()) {
                let mut keys: Vec<String> = hdrs.keys().cloned().collect();
                keys.sort_unstable();
                fuzz_obj.insert("header_keys".to_string(), serde_json::to_value(keys)?);
            }
        }
        let mut canonical = serde_json::json!({
            "service": svc_inv,
            "target": target_inv,
            "workload": workload_val,
            "sweep": &self.sweep,
            "faults": &self.faults,
            "oracle": &self.oracle,
        });
        if let Some(ci) = cluster_inv {
            if let Some(map) = canonical.as_object_mut() {
                map.insert("cluster".to_string(), ci);
            }
        }
        if !self.properties.expect.is_empty()
            || self.properties.on_unmet_sometimes != nemesis_oracle::PropertySeverity::Inconclusive
        {
            if let Some(map) = canonical.as_object_mut() {
                map.insert("properties".to_string(), serde_json::to_value(&self.properties)?);
            }
        }
        let bytes = serde_json::to_vec(&canonical)?;
        let digest = Sha256::digest(&bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }
}

/// Validate a gate `target.name` so it cannot perform path traversal when constructing `*.tools.img`.
pub fn validate_target_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name == "."
        || name == ".."
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!(
            "invalid target.name {name:?}: must be 1..=64 ASCII [A-Za-z0-9_.-] without path separators or `..`"
        );
    }
    Ok(())
}

/// RAII temp directory cleanup guard so staging directories can never leak on `?` errors.
struct DirCleanupGuard(PathBuf);
impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// RAII temp file cleanup guard disarmed only after atomic `fs::rename` succeeds.
struct FileCleanupGuard {
    path: PathBuf,
    disarmed: bool,
}
impl FileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            disarmed: false,
        }
    }
    fn disarm(&mut self) {
        self.disarmed = true;
    }
}
impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Measure BOTH 4 KiB-rounded data blocks AND inode count without following symlinks,
/// rejecting FIFOs, sockets, or device nodes before staging.
fn measure_tree(path: &Path, depth: usize) -> Result<(u64, u64)> {
    if depth > MAX_PACK_DEPTH {
        bail!(
            "pack directory nesting depth exceeded {MAX_PACK_DEPTH} at {}",
            path.display()
        );
    }
    let mut rounded_bytes = 4096u64; // root dir block
    let mut inodes = 1u64;
    let mut entries: Vec<_> = fs::read_dir(path)
        .with_context(|| format!("failed reading directory {}", path.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .with_context(|| format!("failed lstat on {}", p.display()))?;
        let ft = meta.file_type();
        if ft.is_dir() {
            let (sub_bytes, sub_inodes) = measure_tree(&p, depth + 1)?;
            rounded_bytes = rounded_bytes.saturating_add(sub_bytes);
            inodes = inodes.saturating_add(sub_inodes);
        } else if ft.is_symlink() {
            // Fast symlink <= 60B uses inline inode space, longer symlink uses 1 x 4 KiB block
            let target = fs::read_link(&p)?;
            if target.as_os_str().as_bytes().len() > 60 {
                rounded_bytes = rounded_bytes.saturating_add(4096);
            }
            inodes = inodes.saturating_add(1);
        } else if ft.is_file() {
            let blocks_bytes = meta.len().div_ceil(4096).saturating_mul(4096);
            rounded_bytes = rounded_bytes.saturating_add(blocks_bytes);
            inodes = inodes.saturating_add(1);
        } else {
            bail!(
                "unsupported special file (FIFO/socket/device) in pack directory: {}",
                p.display()
            );
        }
    }
    Ok((rounded_bytes, inodes))
}

/// Set deterministic atime & mtime (`PACK_EPOCH_I64`) via `utimensat(..., AT_SYMLINK_NOFOLLOW)`
/// without depending on external GNU `find`/`touch`.
fn set_fixed_mtime_nofollow(path: &Path) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("interior NUL byte in path {}", path.display()))?;
    let times = [
        libc::timespec {
            tv_sec: PACK_EPOCH_I64,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: PACK_EPOCH_I64,
            tv_nsec: 0,
        },
    ];
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        bail!(
            "utimensat failed on {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Validate that a symlink inside `rel_dir` (e.g. `"/lib"`) does not use an absolute target
/// or traverse above the pack root via `..`.
fn validate_pack_symlink(link_rel: &str, rel_dir: &str, target: &Path) -> Result<()> {
    if target.is_absolute() {
        bail!(
            "pack symlink {link_rel:?} -> {} rejected (absolute symlink targets are forbidden)",
            target.display()
        );
    }
    let mut stack: Vec<&str> = rel_dir.split('/').filter(|s| !s.is_empty()).collect();
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                stack.push(seg.to_str().unwrap_or(""));
            }
            Component::ParentDir => {
                if stack.pop().is_none() {
                    bail!(
                        "pack symlink {link_rel:?} -> {} escapes pack root directory",
                        target.display()
                    );
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "pack symlink {link_rel:?} -> {} rejected (absolute target)",
                    target.display()
                );
            }
        }
    }
    Ok(())
}

/// Copy `src` into `dst` in sorted order with deterministic umask-immune POSIX modes
/// (`0o755` for dirs & executable files, `0o644` for non-executable files) and pinned mtimes.
/// Records ext4 paths (e.g. `"/bin"`, `"/bin/app"`) into `ext4_paths` for `debugfs` normalization.
fn copy_dir_normalized(
    src: &Path,
    dst: &Path,
    rel_prefix: &str,
    depth: usize,
    ext4_paths: &mut Vec<String>,
) -> Result<()> {
    if depth > MAX_PACK_DEPTH {
        bail!(
            "pack directory nesting depth exceeded {MAX_PACK_DEPTH} at {}",
            src.display()
        );
    }
    fs::create_dir_all(dst)?;
    fs::set_permissions(dst, Permissions::from_mode(0o755))?;

    let mut entries: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let from = entry.path();
        let meta = fs::symlink_metadata(&from)?;
        let ft = meta.file_type();
        let fname = entry.file_name();
        let fname_str = fname.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "non-UTF-8 filename in pack directory is not supported: {}",
                from.display()
            )
        })?;
        let to = dst.join(&fname);
        let rel = if rel_prefix.is_empty() {
            format!("/{fname_str}")
        } else {
            format!("{rel_prefix}/{fname_str}")
        };
        ext4_paths.push(rel.clone());

        if ft.is_dir() {
            copy_dir_normalized(&from, &to, &rel, depth + 1, ext4_paths)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&from)?;
            validate_pack_symlink(&rel, rel_prefix, &target)?;
            std::os::unix::fs::symlink(target, &to)?;
            set_fixed_mtime_nofollow(&to)?;
        } else if ft.is_file() {
            fs::copy(&from, &to)?;
            let is_exec = (meta.permissions().mode() & 0o100) != 0;
            let norm_mode = if is_exec { 0o755 } else { 0o644 };
            fs::set_permissions(&to, Permissions::from_mode(norm_mode))?;
            set_fixed_mtime_nofollow(&to)?;
        } else {
            bail!(
                "unsupported special file (FIFO/socket/device) in pack directory: {}",
                from.display()
            );
        }
    }

    // Set directory mtime AFTER populating its children so child creation doesn't bump parent mtime!
    set_fixed_mtime_nofollow(dst)?;
    Ok(())
}

fn escape_debugfs_path(p: &str) -> Result<String> {
    if p.bytes()
        .any(|b| b == b'"' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        bail!("pack filename contains unsupported quote/backslash/control character: {p:?}");
    }
    Ok(format!("\"{p}\""))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    compute_file_sha256(path)
}

/// Resolve an OCI image specifier (`docker://<ref>`, `sha256:<hex>`, `oci:<tag>`, `.oci.json`, or a `.tar` archive path)
/// into a cached `.erofs` image + parsed OCI runtime metadata.
pub fn resolve_oci_spec(
    cache_dir: &Path,
    cfg_dir: Option<&Path>,
    image_spec: &str,
) -> Result<ImportedOciImage> {
    let trimmed = image_spec.trim();
    if trimmed.is_empty() {
        bail!("empty OCI image specifier");
    }
    if trimmed.starts_with("docker://") {
        return pull_oci_image(cache_dir, trimmed);
    }
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        return load_cached_oci_image(cache_dir, hex);
    }
    if let Some(tag) = trimmed.strip_prefix("oci:") {
        return load_oci_tag(cache_dir, tag);
    }
    let resolved_path = match cfg_dir {
        Some(base) => resolve_confined_rel_path(base, trimmed)?,
        None => PathBuf::from(trimmed),
    };
    if resolved_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".oci.json"))
    {
        let raw = fs::read_to_string(&resolved_path).with_context(|| {
            format!("failed reading OCI pointer {}", resolved_path.display())
        })?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let digest = val
            .get("digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "corrupt OCI pointer {}: missing `digest`",
                    resolved_path.display()
                )
            })?;
        let expected_erofs_sha = val
            .get("erofs_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let imported = load_cached_oci_image(cache_dir, digest)?;
        if let Some(expected) = expected_erofs_sha {
            anyhow::ensure!(
                imported.erofs_sha256 == expected,
                "OCI pointer {} erofs_sha256 mismatch: pointer expects {}, cached image is {}",
                resolved_path.display(),
                expected,
                imported.erofs_sha256
            );
        }
        return Ok(imported);
    }
    import_oci_tar_file(cache_dir, &resolved_path)
}

#[derive(Debug, Clone)]
pub struct MergedContainerConfig {
    pub erofs_img: String,
    pub erofs_sha256: String,
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: String,
    pub user: String,
    pub data_mounts: Vec<String>,
}

fn normalize_mount_path(raw: &str) -> String {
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

/// Merge OCI `Config.{Entrypoint, Cmd, Env, User, WorkingDir, Volumes}` with explicit `nemesis.toml` overrides.
#[allow(clippy::too_many_arguments)]
pub fn merge_oci_container_config(
    imported: &ImportedOciImage,
    toml_program: Option<&str>,
    toml_args: &[String],
    toml_env: &BTreeMap<String, String>,
    toml_working_dir: Option<&str>,
    toml_user: Option<&str>,
    toml_data_mounts: &[String],
) -> Result<MergedContainerConfig> {
    merge_oci_container_config_opts(
        imported,
        toml_program,
        toml_args,
        toml_env,
        toml_working_dir,
        toml_user,
        toml_data_mounts,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn merge_oci_container_config_opts(
    imported: &ImportedOciImage,
    toml_program: Option<&str>,
    toml_args: &[String],
    toml_env: &BTreeMap<String, String>,
    toml_working_dir: Option<&str>,
    toml_user: Option<&str>,
    toml_data_mounts: &[String],
    allow_empty_cmd: bool,
) -> Result<MergedContainerConfig> {
    // 1. Merge Env (OCI defaults first, explicit TOML overrides win).
    let mut env = BTreeMap::new();
    for kv in &imported.meta.env {
        if let Some((k, v)) = kv.split_once('=') {
            env.insert(k.to_string(), v.to_string());
        }
    }
    for (k, v) in toml_env {
        env.insert(k.clone(), v.clone());
    }

    // 2. Merge Entrypoint + Cmd + TOML overrides (Docker `run` semantics).
    let (program, args) = if let Some(prog) = toml_program.filter(|s| !s.trim().is_empty()) {
        (prog.to_string(), toml_args.to_vec())
    } else if !toml_args.is_empty() {
        if !imported.meta.entrypoint.is_empty() {
            let mut full = imported.meta.entrypoint.clone();
            full.extend(toml_args.iter().cloned());
            (full[0].clone(), full[1..].to_vec())
        } else {
            (toml_args[0].clone(), toml_args[1..].to_vec())
        }
    } else {
        let mut full = imported.meta.entrypoint.clone();
        full.extend(imported.meta.cmd.iter().cloned());
        if full.is_empty() {
            if allow_empty_cmd {
                (String::new(), Vec::new())
            } else {
                bail!(
                    "OCI image {} has no Entrypoint or Cmd; specify `program` or `args` in nemesis.toml",
                    imported.digest
                );
            }
        } else {
            (full[0].clone(), full[1..].to_vec())
        }
    };

    // 3. Working dir & User.
    let working_dir = toml_working_dir
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
        .or_else(|| {
            let wd = imported.meta.working_dir.trim();
            if wd.is_empty() {
                None
            } else {
                Some(wd.to_string())
            }
        })
        .unwrap_or_else(|| "/".to_string());

    let user = toml_user
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| imported.meta.user.clone());

    // 4. Deduplicated data mounts = OCI Volumes + $PGDATA (from image OR overridden env) + explicit TOML data_mounts.
    let mut raw_mounts = BTreeSet::new();
    for m in imported.meta.inferred_data_mounts() {
        raw_mounts.insert(m);
    }
    if let Some(pgdata) = env.get("PGDATA") {
        let norm = normalize_mount_path(pgdata);
        if !norm.is_empty() && norm != "/" {
            raw_mounts.insert(norm);
        }
    }
    for m in toml_data_mounts {
        let norm = normalize_mount_path(m);
        if !norm.is_empty() && norm != "/" {
            raw_mounts.insert(norm);
        }
    }
    let ordered: Vec<String> = raw_mounts.into_iter().collect();
    let mut data_mounts: Vec<String> = Vec::new();
    for p in ordered {
        let covered = data_mounts.iter().any(|parent| {
            p == *parent
                || (p.starts_with(parent.as_str())
                    && p.as_bytes().get(parent.len()) == Some(&b'/'))
        });
        if !covered {
            data_mounts.push(p);
        }
    }

    Ok(MergedContainerConfig {
        erofs_img: imported.erofs_path.to_string_lossy().into_owned(),
        erofs_sha256: imported.erofs_sha256.clone(),
        program,
        args,
        env,
        working_dir,
        user,
        data_mounts,
    })
}

/// Heuristic to identify heavy DB sidecars (Postgres, Mongo, Qdrant, MySQL, ClickHouse) so Nemesis
/// auto-selects `base-ext4-256m.img` and `1024 MiB` guest RAM when not explicitly configured.
pub fn is_db_sidecar(sc: &HttpSidecarSpec) -> bool {
    let hay = format!(
        "{} {} {}",
        sc.name.to_ascii_lowercase(),
        sc.image.as_deref().unwrap_or("").to_ascii_lowercase(),
        sc.program.to_ascii_lowercase()
    );
    ["postgres", "mongo", "qdrant", "mysql", "mariadb", "clickhouse"]
        .iter()
        .any(|kw| hay.contains(kw))
}

/// Post-merge OCI container DB detector: inspects merged `program`, `args`, AND OCI `env` keys
/// (`PGDATA`, `POSTGRES_*`, `MYSQL_*`, `MARIADB_*`, `MONGO_*`, `CLICKHOUSE_*`, `QDRANT_*`) so
/// digest-pinned images (`image = "sha256:..."`) still auto-size to 256 MiB ext4 + 1024 MiB RAM!
pub fn is_db_container_merged(
    name: &str,
    image: Option<&str>,
    merged: &MergedContainerConfig,
) -> bool {
    let mut hay = format!(
        "{} {} {}",
        name.to_ascii_lowercase(),
        image.unwrap_or("").to_ascii_lowercase(),
        merged.program.to_ascii_lowercase()
    );
    for a in &merged.args {
        hay.push(' ');
        hay.push_str(&a.to_ascii_lowercase());
    }
    if ["postgres", "mongo", "qdrant", "mysql", "mariadb", "clickhouse"]
        .iter()
        .any(|kw| hay.contains(kw))
    {
        return true;
    }
    merged.env.keys().any(|k| {
        let ku = k.to_ascii_uppercase();
        ku == "PGDATA"
            || ku.starts_with("POSTGRES_")
            || ku.starts_with("MYSQL_")
            || ku.starts_with("MARIADB_")
            || ku.starts_with("MONGO_")
            || ku.starts_with("CLICKHOUSE_")
            || ku.starts_with("QDRANT_")
    })
}

/// Build a 100% rootless, cross-host byte-reproducible read-only ext4 `tools.img` from `src_dir`
/// using the pinned Alpine `mke2fs 1.47.4` + `debugfs 1.47.4` staged in `<cache_dir>/host-tools/`.
pub fn build_tools_pack(
    cache_dir: &Path,
    src_dir: &Path,
    out_img: &Path,
    size_mb: Option<u64>,
) -> Result<(PathBuf, String, u64)> {
    if !src_dir.is_dir() {
        bail!("pack source directory does not exist: {}", src_dir.display());
    }
    let host_tools = cache_dir.join("host-tools");
    let loader = host_tools.join("lib/ld-musl-x86_64.so.1");
    let mke2fs = host_tools.join("sbin/mke2fs");
    let debugfs = host_tools.join("sbin/debugfs");
    let lib_dir = host_tools.join("lib");
    let conf = host_tools.join("etc/mke2fs.conf");
    if !loader.is_file() || !mke2fs.is_file() {
        bail!(
            "missing pinned mke2fs host-tools in {} — run `./scripts/build-guest.sh` first",
            host_tools.display()
        );
    }

    let (rounded_bytes, inode_count) = measure_tree(src_dir, 0)?;
    // Account for BOTH 4 KiB-rounded data blocks AND default ext4 inode ratio (16 KiB/inode = 64 inodes/MiB)
    let data_mb = rounded_bytes
        .div_ceil(1024 * 1024)
        .checked_mul(13)
        .ok_or_else(|| anyhow::anyhow!("pack size overflow for {}", src_dir.display()))?
        / 10
        + 12;
    let inode_mb = (inode_count.saturating_add(256).saturating_mul(16_384)).div_ceil(1024 * 1024);
    let auto_mb = data_mb.max(inode_mb).max(16);

    let final_mb = match size_mb {
        Some(mb) => {
            if mb < 8 {
                bail!("--size-mb ({mb}) must be >= 8 MiB");
            }
            mb
        }
        None => auto_mb,
    };
    let final_bytes = final_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow::anyhow!("--size-mb ({final_mb}) overflows u64 byte size"))?;

    let seq = PACK_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();

    // Stage into a unique private 0o700 RAII-guarded temp dir with deterministic modes & timestamps
    let stage_path = create_private_temp_dir("pack-stage")?;
    let _stage_guard = DirCleanupGuard(stage_path.clone());
    let mut ext4_paths = Vec::new();
    copy_dir_normalized(src_dir, &stage_path, "", 0, &mut ext4_paths)?;
    ext4_paths.sort();

    if let Some(parent) = out_img.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let out_file_name = out_img
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid output image filename: {}", out_img.display()))?;
    let tmp_img = out_img.with_file_name(format!("{out_file_name}.{pid}.{seq}.tmp"));
    let mut tmp_guard = FileCleanupGuard::new(tmp_img.clone());
    {
        let f = fs::File::create(&tmp_img)?;
        f.set_len(final_bytes)?;
    }

    let out = Command::new(&loader)
        .arg("--library-path")
        .arg(&lib_dir)
        .arg(&mke2fs)
        .args([
            "-t",
            "ext4",
            "-b",
            "4096",
            "-O",
            "^has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum",
            "-E",
            &format!("lazy_itable_init=0,lazy_journal_init=0,nodiscard,no_copy_xattrs,hash_seed={PACK_HASH_SEED},root_owner=0:0"),
            "-U",
            PACK_UUID,
            "-d",
        ])
        .arg(&stage_path)
        .args(["-F", "-q"])
        .arg(&tmp_img)
        .env("MKE2FS_CONFIG", &conf)
        .env("SOURCE_DATE_EPOCH", PACK_EPOCH)
        .env("E2FSPROGS_FAKE_TIME", PACK_EPOCH)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .output()
        .context("failed running pinned Alpine mke2fs")?;

    if !out.status.success() {
        bail!(
            "mke2fs pack failed ({:?}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    // Normalize EVERY populated inode's uid=0, gid=0, ctime/crtime/mtime/atime=@PACK_EPOCH & super wtime
    // via pinned Alpine debugfs 1.47.4 so images are 100% bit-identical across hosts, UIDs, and build times!
    if !debugfs.is_file() {
        bail!(
            "missing pinned debugfs in {} — re-run `./scripts/build-guest.sh`",
            host_tools.display()
        );
    }
    let mut script = String::with_capacity(ext4_paths.len() * 320 + 64);
    for p in &ext4_paths {
        let qp = escape_debugfs_path(p)?;
        script.push_str(&format!(
            "set_inode_field {qp} uid 0\n\
             set_inode_field {qp} gid 0\n\
             set_inode_field {qp} uid_hi 0\n\
             set_inode_field {qp} gid_hi 0\n\
             set_inode_field {qp} ctime @{PACK_EPOCH}\n\
             set_inode_field {qp} crtime @{PACK_EPOCH}\n\
             set_inode_field {qp} mtime @{PACK_EPOCH}\n\
             set_inode_field {qp} atime @{PACK_EPOCH}\n\
             set_inode_field {qp} ctime_extra 0\n\
             set_inode_field {qp} crtime_extra 0\n\
             set_inode_field {qp} mtime_extra 0\n\
             set_inode_field {qp} atime_extra 0\n"
        ));
    }
    script.push_str(&format!("set_super_value wtime @{PACK_EPOCH}\n"));

    // Write debugfs command script to a private sibling O_EXCL 0o600 temp file OUTSIDE `stage_path`
    // so untrusted files/symlinks inside `src_dir` can NEVER redirect the host write!
    let script_dir = create_private_temp_dir("debugfs-cmd")?;
    let _script_dir_guard = DirCleanupGuard(script_dir.clone());
    let script_path = script_dir.join("normalize.cmd");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&script_path)
            .with_context(|| format!("failed creating debugfs script {}", script_path.display()))?;
        f.write_all(script.as_bytes())
            .with_context(|| format!("failed writing debugfs script {}", script_path.display()))?;
    }

    let dbg_out = Command::new(&loader)
        .arg("--library-path")
        .arg(&lib_dir)
        .arg(&debugfs)
        .args(["-w", "-f"])
        .arg(&script_path)
        .arg(&tmp_img)
        .env("SOURCE_DATE_EPOCH", PACK_EPOCH)
        .env("E2FSPROGS_FAKE_TIME", PACK_EPOCH)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .context("failed running pinned Alpine debugfs")?;
    let dbg_stderr = String::from_utf8_lossy(&dbg_out.stderr);
    let unexpected_dbg_stderr: Vec<&str> = dbg_stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("debugfs "))
        .collect();
    if !dbg_out.status.success() || !unexpected_dbg_stderr.is_empty() {
        bail!(
            "pinned debugfs normalization failed ({:?}): {}",
            dbg_out.status,
            dbg_stderr.trim()
        );
    }

    fs::rename(&tmp_img, out_img)?;
    tmp_guard.disarm();
    let sha = sha256_file(out_img)?;
    Ok((out_img.to_path_buf(), sha, final_mb))
}

/// Auto-stage a single Linux binary into an ephemeral `bin/app` directory and pack it into `out_img`.
pub fn build_single_binary_pack(
    cache_dir: &Path,
    binary_path: &Path,
    out_img: &Path,
    size_mb: Option<u64>,
) -> Result<(PathBuf, String, u64)> {
    if !binary_path.is_file() {
        bail!("service binary not found: {}", binary_path.display());
    }
    let stage = create_private_temp_dir("bin-stage")?;
    let _stage_guard = DirCleanupGuard(stage.clone());
    let bin_dir = stage.join("bin");
    fs::create_dir_all(&bin_dir)?;
    let dst = bin_dir.join("app");
    fs::copy(binary_path, &dst).with_context(|| {
        format!(
            "failed staging binary {} into {}",
            binary_path.display(),
            dst.display()
        )
    })?;
    fs::set_permissions(&dst, Permissions::from_mode(0o755))?;
    build_tools_pack(cache_dir, &stage, out_img, size_mb)
}

/// Compute a deterministic, cross-host content SHA-256 over a directory tree (sorted relative paths,
/// executable bit, file bytes / symlink target; rejects symlinks escaping `root` and special files).
/// Used to anti-cheat lock `[workload.byo].scripts_dir` into `byo_scripts_sha256`.
pub fn compute_dir_content_sha256(root: &Path) -> Result<String> {
    if !root.is_dir() {
        bail!("scripts_dir does not exist or is not a directory: {}", root.display());
    }
    let mut hasher = Sha256::new();
    hash_dir_recursive(root, "", 0, &mut hasher)?;
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn hash_dir_recursive(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    hasher: &mut Sha256,
) -> Result<()> {
    if depth > MAX_PACK_DEPTH {
        bail!("scripts_dir nesting exceeded {MAX_PACK_DEPTH} at {}", dir.display());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        let ft = meta.file_type();
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            anyhow::anyhow!("non-UTF-8 filename in scripts_dir: {}", p.display())
        })?;
        let rel = if rel_prefix.is_empty() {
            format!("/{name_str}")
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        if ft.is_dir() {
            hasher.update(b"D:");
            hasher.update(rel.as_bytes());
            hasher.update(b"\n");
            hash_dir_recursive(&p, &rel, depth + 1, hasher)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&p)?;
            validate_pack_symlink(&rel, rel_prefix, &target)?;
            hasher.update(b"L:");
            hasher.update(rel.as_bytes());
            hasher.update(b"->");
            hasher.update(target.as_os_str().as_bytes());
            hasher.update(b"\n");
        } else if ft.is_file() {
            let is_exec = (meta.permissions().mode() & 0o100) != 0;
            let bytes = fs::read(&p)?;
            hasher.update(if is_exec { b"X:" } else { b"F:" });
            hasher.update(rel.as_bytes());
            hasher.update(b":");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            hasher.update(b"\n");
        } else {
            bail!("unsupported special file in scripts_dir: {}", p.display());
        }
    }
    Ok(())
}

/// Stage optional `binary_path` (`bin/app`), optional `pack_dir`, and/or optional `[workload.byo].scripts_dir`
/// (`scripts/`) into one deterministic read-only `tools.img`, returning `(out_img, tools_sha256, scripts_sha256, size_mb)`.
pub fn build_service_and_scripts_pack(
    cache_dir: &Path,
    binary_path: Option<&Path>,
    pack_dir: Option<&Path>,
    scripts_dir: Option<&Path>,
    out_img: &Path,
    size_mb: Option<u64>,
) -> Result<(PathBuf, String, Option<String>, u64)> {
    let stage = create_private_temp_dir("svc-scripts-stage")?;
    let _stage_guard = DirCleanupGuard(stage.clone());
    let mut dummy = Vec::new();
    if let Some(pdir) = pack_dir {
        if scripts_dir.is_some() && fs::symlink_metadata(pdir.join("scripts")).is_ok() {
            bail!(
                "BYO_SCRIPTS_SMUGGLE: candidate --pack-dir {} must not contain a top-level `scripts/` directory when [workload.byo].scripts_dir is locked",
                pdir.display()
            );
        }
        copy_dir_normalized(pdir, &stage, "", 0, &mut dummy)?;
    }
    if let Some(bpath) = binary_path {
        if !bpath.is_file() {
            bail!("service binary not found: {}", bpath.display());
        }
        let bin_dir = stage.join("bin");
        fs::create_dir_all(&bin_dir)?;
        let dst = bin_dir.join("app");
        fs::copy(bpath, &dst)?;
        fs::set_permissions(&dst, Permissions::from_mode(0o755))?;
    }
    let scripts_sha = if let Some(sdir) = scripts_dir {
        let dst_scripts = stage.join("scripts");
        copy_dir_normalized(sdir, &dst_scripts, "", 0, &mut dummy)?;
        // Hash the FINAL staged `stage/scripts` tree so no smuggled extra file can survive unchecked!
        let sha = compute_dir_content_sha256(&dst_scripts)?;
        Some(sha)
    } else {
        None
    };
    let (img, tools_sha, mb) = build_tools_pack(cache_dir, &stage, out_img, size_mb)?;
    Ok((img, tools_sha, scripts_sha, mb))
}

/// Expand `${VAR_NAME}` placeholders in header or config values using the host environment.
/// Rejects unset/empty referenced variables and unclosed `${` syntax so secrets are never silently
/// sent as literal `"${API_TOKEN}"`.
pub fn expand_env_placeholders(
    map: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    expand_env_placeholders_with(map, |k| std::env::var(k).ok())
}

/// Same as [`expand_env_placeholders`], checking CLI `--env KEY=VAL` overrides before process env.
pub fn expand_env_placeholders_with_overrides(
    map: &BTreeMap<String, String>,
    overrides: &[(String, String)],
) -> Result<BTreeMap<String, String>> {
    expand_env_placeholders_with(map, |k| {
        overrides
            .iter()
            .rev()
            .find(|(ok, _)| ok == k)
            .map(|(_, v)| v.clone())
            .or_else(|| std::env::var(k).ok())
    })
}

fn expand_env_placeholders_with<F>(
    map: &BTreeMap<String, String>,
    lookup: F,
) -> Result<BTreeMap<String, String>>
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let mut expanded = String::with_capacity(v.len());
        let mut rest = v.as_str();
        while let Some(idx) = rest.find("${") {
            expanded.push_str(&rest[..idx]);
            let after = &rest[idx + 2..];
            let Some(end) = after.find('}') else {
                bail!(
                    "unclosed `${{...}}` placeholder in header/config key {:?}",
                    k
                );
            };
            let var_name = after[..end].trim();
            if var_name.is_empty()
                || !var_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                bail!(
                    "invalid environment placeholder `${{{var_name}}}` in key {:?}",
                    k
                );
            }
            let val = lookup(var_name).filter(|s| !s.is_empty()).ok_or_else(|| {
                anyhow::anyhow!(
                    "header/config key {:?} references `${{{var_name}}}` which is not set in environment",
                    k
                )
            })?;
            expanded.push_str(&val);
            rest = &after[end + 1..];
        }
        expanded.push_str(rest);
        out.insert(k.clone(), expanded);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_target_name_rejects_traversal_and_empty() {
        assert!(validate_target_name("ledger-gate").is_ok());
        assert!(validate_target_name("my_app.v2").is_ok());
        assert!(validate_target_name("").is_err());
        assert!(validate_target_name("..").is_err());
        assert!(validate_target_name("../escape").is_err());
        assert!(validate_target_name("org/svc").is_err());
        assert!(validate_target_name("a b").is_err());
    }

    #[test]
    fn measure_tree_counts_inodes_and_4k_blocks() -> Result<()> {
        let dir = create_private_temp_dir("pack-measure")?;
        let _guard = DirCleanupGuard(dir.clone());
        fs::create_dir_all(dir.join("files"))?;
        for i in 0..100 {
            fs::write(dir.join("files").join(format!("f{i}.txt")), b"x")?;
        }
        let (rounded_bytes, inodes) = measure_tree(&dir, 0)?;
        // 100 tiny files occupy 100 * 4096 bytes on 4K ext4 + 2 dir blocks
        assert!(rounded_bytes >= 100 * 4096);
        assert!(inodes >= 102);
        Ok(())
    }

    #[test]
    fn symlink_escape_validation_blocks_abs_and_parent_escape() {
        assert!(validate_pack_symlink("/lib/a.so", "/lib", Path::new("a.so.1")).is_ok());
        assert!(validate_pack_symlink("/lib/sub/a.so", "/lib/sub", Path::new("../a.so.1")).is_ok());
        assert!(validate_pack_symlink("/lib/bad", "/lib", Path::new("/etc/passwd")).is_err());
        assert!(validate_pack_symlink("/lib/bad", "/lib", Path::new("../../etc/passwd")).is_err());
    }

    #[test]
    fn expand_env_placeholders_resolves_and_rejects_missing() -> Result<()> {
        let mut hdrs = BTreeMap::new();
        hdrs.insert("Authorization".into(), "Bearer ${API_TOKEN}".into());
        hdrs.insert("X-Tenant".into(), "acme-${ENV_NAME}".into());
        hdrs.insert("X-Static".into(), "plain".into());
        let res = expand_env_placeholders_with(&hdrs, |k| match k {
            "API_TOKEN" => Some("tok_secret_12345".into()),
            "ENV_NAME" => Some("staging".into()),
            _ => None,
        })?;
        assert_eq!(res["Authorization"], "Bearer tok_secret_12345");
        assert_eq!(res["X-Tenant"], "acme-staging");
        assert_eq!(res["X-Static"], "plain");

        let mut missing = BTreeMap::new();
        missing.insert("Authorization".into(), "Bearer ${UNSET_VAR}".into());
        assert!(expand_env_placeholders_with(&missing, |_| None).is_err());

        let mut unclosed = BTreeMap::new();
        unclosed.insert("X-Bad".into(), "Bearer ${UNCLOSED".into());
        assert!(expand_env_placeholders_with(&unclosed, |_| Some("x".into())).is_err());
        Ok(())
    }

    #[test]
    fn canonical_config_sha_ignores_binary_path_and_secrets_but_catches_fault_weakening() -> Result<()> {
        let base_toml = r#"
[service]
name = "demo"
binary = "./buggy-app"
port = 8080
env = { API_KEY = "secret_v1" }

[workload]
ops = 8

[faults]
power_cut = true
network_chaos = true
torn_4k = true
"#;
        let rebuilt_toml = r#"
[service]
name = "demo"
binary = "./fixed-app"
port = 8080
env = { API_KEY = "rotated_secret_v2" }

[workload]
ops = 8

[faults]
power_cut = true
network_chaos = true
torn_4k = true
"#;
        let cheated_toml = r#"
[service]
name = "demo"
binary = "./fixed-app"
port = 8080
env = { API_KEY = "rotated_secret_v2" }

[workload]
ops = 8

[faults]
power_cut = false
network_chaos = true
torn_4k = true
"#;
        let c1: NemesisToml = toml::from_str(base_toml)?;
        let c2: NemesisToml = toml::from_str(rebuilt_toml)?;
        let c3: NemesisToml = toml::from_str(cheated_toml)?;
        assert_eq!(
            c1.compute_canonical_config_sha256()?,
            c2.compute_canonical_config_sha256()?
        );
        assert_ne!(
            c1.compute_canonical_config_sha256()?,
            c3.compute_canonical_config_sha256()?
        );
        Ok(())
    }

    #[test]
    fn mock_presets_expand_pure_data_rules_and_hash_lock_into_config_sha() -> Result<()> {
        let toml_a = r#"
[service]
name = "agent-app"
binary = "./app"
oneshot = true

[[service.mocks]]
name = "stripe"
preset = "stripe"

[[service.mocks.rules]]
id = "drop_first"
method = "POST"
path = "/v1/charges"
on_call = "first"
commit_before_fault = true
fault = "drop_after_bytes:12"

[[service.mocks]]
name = "llm"
preset = "openai-sse"

[[service.mocks]]
name = "claude"
preset = "anthropic-sse"

[workload.byo]
workload_cmd = ["/mnt/tools/scripts/w.sh"]
verify_cmd = ["/mnt/tools/scripts/v.sh"]
"#;
        let parsed: NemesisToml = toml::from_str(toml_a)?;
        let svc = parsed.service.as_ref().unwrap();
        assert_eq!(svc.mocks.len(), 3);
        let stripe = expand_toml_mock_server(&svc.mocks[0])?;
        assert!(stripe.side_effect && stripe.dedup_by_effect_id);
        assert_eq!(stripe.hosts, vec!["api.stripe.com"]);
        assert_eq!(stripe.rules[0].id, "drop_first");
        assert!(matches!(
            stripe.rules[0].fault,
            MockFaultSpec::DropAfterBytes { bytes: 12 }
        ));
        assert!(stripe.rules.len() >= 4);

        let openai = expand_toml_mock_server(&svc.mocks[1])?;
        assert_eq!(openai.hosts, vec!["api.openai.com"]);
        assert!(!openai.rules[0].sse_chunks.is_empty());

        let anth = expand_toml_mock_server(&svc.mocks[2])?;
        assert_eq!(anth.hosts, vec!["api.anthropic.com"]);
        assert!(!anth.rules[0].sse_chunks.is_empty());

        let sha_a = parsed.compute_canonical_config_sha256()?;
        let toml_b = toml_a.replace("drop_after_bytes:12", "none");
        let parsed_b: NemesisToml = toml::from_str(&toml_b)?;
        let sha_b = parsed_b.compute_canonical_config_sha256()?;
        assert_ne!(sha_a, sha_b);
        Ok(())
    }
}
