//! Nemesis 3-node cluster adapter for `etcd v3.7.5` (official static Go binary).
//!
//! Subcommands:
//!   - `open --data <dir> [--config <json>]`: runs `/mnt/tools/bin/etcd` for `NEMESIS_NODE_ID`
//!   - `client --data <dir>`: persistent NDJSON client speaking etcd v3 HTTP/1.1 JSON API
//!     (`/v3/kv/range`, `/v3/kv/put`, `/v3/kv/txn`, `/v3/kv/deleterange`) with strictly
//!     linearizable reads (`serializable: false`) and atomic Raft `Txn` CAS.
//!   - `verify --data <dir> [--config <json>]`: checks post-crash etcd bbolt data dir health.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct EtcdClusterCfg {
    nodes: Vec<u8>,
    snapshot_count: u64,
    election_timeout_ms: u64,
    heartbeat_interval_ms: u64,
    quota_backend_bytes: u64,
    unsafe_no_fsync: bool,
    serializable_reads: bool,
}

impl Default for EtcdClusterCfg {
    fn default() -> Self {
        Self {
            nodes: vec![1, 2, 3],
            snapshot_count: 16,
            election_timeout_ms: 500,
            heartbeat_interval_ms: 100,
            quota_backend_bytes: 33_554_432,
            unsafe_no_fsync: false,
            serializable_reads: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<EtcdClusterCfg, String> {
    if raw.trim().is_empty() {
        return Ok(EtcdClusterCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid etcd cluster config JSON: {e}"))
}

// ============================================================================
// Minimal zero-dep RFC 4648 base64 encode/decode for etcd v3 JSON API
// ============================================================================

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ENC[((n >> 18) & 63) as usize] as char);
        out.push(B64_ENC[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ENC[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ENC[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(s: &str) -> Result<String, String> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(format!("invalid base64 length {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let a = b64_val(chunk[0]).ok_or("bad b64 char 0")?;
        let b = b64_val(chunk[1]).ok_or("bad b64 char 1")?;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2]).ok_or("bad b64 char 2")?;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3]).ok_or("bad b64 char 3")?;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    String::from_utf8(out).map_err(|e| format!("invalid utf8 in base64 value: {e}"))
}

// ============================================================================
// Server (`open`)
// ============================================================================

fn read_tail(path: &str) -> String {
    let b = fs::read(path).unwrap_or_default();
    let s = if b.len() > 2048 {
        &b[b.len() - 2048..]
    } else {
        &b[..]
    };
    String::from_utf8_lossy(s).trim().to_string()
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn run_open(data_dir: &Path, config_json: &str) -> Result<(), String> {
    let cfg = parse_cfg(config_json)?;
    let node_id: u8 = env::var("NEMESIS_NODE_ID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let node_ip = env::var("NEMESIS_NODE_IP").unwrap_or_else(|_| format!("10.77.0.{node_id}"));
    let etcd_data = data_dir.join("etcd");
    fs::create_dir_all(&etcd_data).map_err(|e| format!("mkdir etcd data failed: {e}"))?;

    let cluster_spec: String = cfg
        .nodes
        .iter()
        .map(|n| format!("node{n}=http://10.77.0.{n}:2380"))
        .collect::<Vec<_>>()
        .join(",");

    let log_path = "/tmp/nemesis-etcd.log";
    let log_f = File::create(log_path).map_err(|e| format!("create etcd log failed: {e}"))?;
    let log_f2 = log_f.try_clone().map_err(|e| format!("clone log fd failed: {e}"))?;

    let mut cmd = Command::new("/mnt/tools/bin/etcd");
    cmd.args([
        "--name",
        &format!("node{node_id}"),
        "--data-dir",
        etcd_data.to_str().ok_or("non-utf8 etcd data dir")?,
        "--listen-peer-urls",
        &format!("http://{node_ip}:2380"),
        "--initial-advertise-peer-urls",
        &format!("http://{node_ip}:2380"),
        "--listen-client-urls",
        &format!("http://{node_ip}:2379,http://127.0.0.1:2379"),
        "--advertise-client-urls",
        &format!("http://{node_ip}:2379"),
        "--initial-cluster",
        &cluster_spec,
        "--initial-cluster-token",
        "nemesis-etcd-v375",
        "--initial-cluster-state",
        "new",
        "--snapshot-count",
        &cfg.snapshot_count.to_string(),
        "--election-timeout",
        &cfg.election_timeout_ms.to_string(),
        "--heartbeat-interval",
        &cfg.heartbeat_interval_ms.to_string(),
        "--quota-backend-bytes",
        &cfg.quota_backend_bytes.to_string(),
        "--log-level",
        "warn",
    ]);
    if cfg.unsafe_no_fsync {
        cmd.arg("--unsafe-no-fsync");
    }
    cmd.env("GOMEMLIMIT", "180MiB")
        .env("GOGC", "25")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_f2))
        .stderr(Stdio::from(log_f));

    let mut child = ChildGuard(Some(
        cmd.spawn().map_err(|e| format!("spawn etcd failed: {e}"))?,
    ));

    // Wait until local client port 2379 starts accepting TCP (do not block on cluster quorum
    // since sibling server VMs boot concurrently right alongside this node).
    let sock: SocketAddr = "127.0.0.1:2379".parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(c) = child.0.as_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                return Err(format!(
                    "etcd exited during startup ({st}): {}",
                    read_tail(log_path)
                ));
            }
        }
        if TcpStream::connect_timeout(&sock, Duration::from_millis(150)).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "etcd timed out waiting for 127.0.0.1:2379: {}",
                read_tail(log_path)
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }

    let info = format!(
        "etcd-v3.7.5 node=node{node_id} ip={node_ip} snap={} unsafe_no_fsync={}",
        cfg.snapshot_count, cfg.unsafe_no_fsync
    );
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", serde_json::json!({"ok": true, "info": info}));
    let _ = stdout.flush();
    drop(stdout);

    // Stay alive serving cluster traffic until Close / EOF / SIGKILL power-cut.
    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        if line.contains("\"close\"") {
            break;
        }
    }
    Ok(())
}

// ============================================================================
// Client (`client`)
// ============================================================================

#[derive(Debug, Deserialize)]
struct ClientReq {
    op: String,
    key: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    new_value: Option<String>,
    target_ip: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    2_500
}

#[derive(Debug, Serialize)]
struct ClientReply {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swapped: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunk header".to_string());
        };
        let sz_s = std::str::from_utf8(&data[..pos])
            .map_err(|_| "bad utf8 chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz =
            usize::from_str_radix(sz_s, 16).map_err(|_| format!("bad chunk size {sz_s:?}"))?;
        data = &data[pos + 2..];
        if sz == 0 {
            break;
        }
        if data.len() < sz + 2 {
            return Err("truncated chunk body".to_string());
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz + 2..];
    }
    Ok(out)
}

enum HttpErr {
    PreSend(String),
    PostSend(String),
}

fn etcd_post(target_ip: &str, path: &str, body: &str, timeout: Duration) -> Result<(u16, String), HttpErr> {
    let sock: SocketAddr = format!("{target_ip}:2379")
        .parse()
        .map_err(|e| HttpErr::PreSend(format!("bad target_ip {target_ip:?}: {e}")))?;
    let deadline = Instant::now() + timeout;
    let connect_to = timeout.min(Duration::from_millis(800));
    let mut stream = TcpStream::connect_timeout(&sock, connect_to).map_err(|e| {
        if matches!(
            e.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
        ) {
            HttpErr::PreSend(format!("connect {sock} refused/unreachable: {e}"))
        } else {
            HttpErr::PreSend(format!("connect {sock} timed out: {e}"))
        }
    })?;
    let _ = stream.set_nodelay(true);
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(HttpErr::PreSend("deadline expired before send".to_string()));
    }
    let _ = stream.set_write_timeout(Some(rem));
    let _ = stream.set_read_timeout(Some(rem));

    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {target_ip}:2379\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| HttpErr::PostSend(format!("http write failed: {e}")))?;

    let mut raw = Vec::with_capacity(1024);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| HttpErr::PostSend(format!("http read failed: {e}")))?;
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(HttpErr::PostSend("malformed/truncated HTTP response".to_string()));
    };
    let hdr = String::from_utf8_lossy(&raw[..pos]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| HttpErr::PostSend(format!("bad HTTP status: {hdr:?}")))?;
    let is_chunked = hdr.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body_bytes = if is_chunked {
        decode_chunked(&raw[pos + 4..]).map_err(HttpErr::PostSend)?
    } else {
        raw[pos + 4..].to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body_bytes).to_string()))
}

fn handle_client_req(req: &ClientReq) -> ClientReply {
    let timeout = Duration::from_millis(req.timeout_ms.clamp(200, 15_000));
    let k_b64 = b64_encode(req.key.as_bytes());
    let is_read = req.op == "read";

    let (path, body) = match req.op.as_str() {
        "read" => (
            "/v3/kv/range",
            serde_json::json!({
                "key": k_b64,
                "serializable": false
            })
            .to_string(),
        ),
        "write" => {
            let v_b64 = b64_encode(req.value.as_deref().unwrap_or("").as_bytes());
            (
                "/v3/kv/put",
                serde_json::json!({
                    "key": k_b64,
                    "value": v_b64
                })
                .to_string(),
            )
        }
        "delete" => (
            "/v3/kv/deleterange",
            serde_json::json!({ "key": k_b64 }).to_string(),
        ),
        "cas" => {
            let new_b64 = b64_encode(req.new_value.as_deref().unwrap_or("").as_bytes());
            let compare = match &req.expected {
                Some(exp) => serde_json::json!({
                    "key": k_b64,
                    "result": "EQUAL",
                    "target": "VALUE",
                    "value": b64_encode(exp.as_bytes())
                }),
                None => serde_json::json!({
                    "key": k_b64,
                    "result": "EQUAL",
                    "target": "CREATE",
                    "create_revision": "0"
                }),
            };
            (
                "/v3/kv/txn",
                serde_json::json!({
                    "compare": [compare],
                    "success": [{
                        "request_put": {
                            "key": k_b64,
                            "value": new_b64
                        }
                    }]
                })
                .to_string(),
            )
        }
        other => {
            return ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(format!("unsupported op {other:?}")),
            };
        }
    };

    match etcd_post(&req.target_ip, path, &body, timeout) {
        Err(HttpErr::PreSend(r)) => ClientReply {
            status: "err",
            value: None,
            swapped: None,
            reason: Some(r),
        },
        Err(HttpErr::PostSend(r)) => ClientReply {
            status: if is_read { "err" } else { "indeterminate" },
            value: None,
            swapped: None,
            reason: Some(r),
        },
        Ok((status, resp_body)) => {
            if !(200..=299).contains(&status) {
                return ClientReply {
                    status: if is_read { "err" } else { "indeterminate" },
                    value: None,
                    swapped: None,
                    reason: Some(format!("etcd HTTP {status}: {}", resp_body.trim())),
                };
            }
            let parsed: Value = match serde_json::from_str(&resp_body) {
                Ok(v) => v,
                Err(e) => {
                    return ClientReply {
                        status: "indeterminate",
                        value: None,
                        swapped: None,
                        reason: Some(format!("invalid etcd JSON ({e}): {resp_body}")),
                    };
                }
            };
            if let Some(err) = parsed.get("error").or_else(|| parsed.get("message")) {
                return ClientReply {
                    status: if is_read { "err" } else { "indeterminate" },
                    value: None,
                    swapped: None,
                    reason: Some(format!("etcd error: {err}")),
                };
            }
            match req.op.as_str() {
                "read" => {
                    let val = parsed
                        .get("kvs")
                        .and_then(|k| k.as_array())
                        .and_then(|a| a.first())
                        .and_then(|kv| kv.get("value"))
                        .and_then(|v| v.as_str())
                        .map(b64_decode)
                        .transpose();
                    match val {
                        Ok(v) => ClientReply {
                            status: "ok",
                            value: v,
                            swapped: None,
                            reason: None,
                        },
                        Err(e) => ClientReply {
                            status: "ok",
                            value: Some(format!("__CORRUPT_PAYLOAD__:{e}")),
                            swapped: None,
                            reason: Some(format!("corrupt base64/utf8 value: {e}")),
                        },
                    }
                }
                "write" | "delete" => ClientReply {
                    status: "ok",
                    value: None,
                    swapped: None,
                    reason: None,
                },
                "cas" => {
                    let swapped = parsed
                        .get("succeeded")
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false);
                    ClientReply {
                        status: "ok",
                        value: None,
                        swapped: Some(swapped),
                        reason: None,
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

fn run_client() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<ClientReq>(&line) {
            Ok(req) => handle_client_req(&req),
            Err(e) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(format!("bad client op JSON: {e}")),
            },
        };
        let _ = writeln!(stdout, "{}", serde_json::to_string(&reply).unwrap());
        let _ = stdout.flush();
    }
    Ok(())
}

// ============================================================================
// Verify (`verify`)
// ============================================================================

#[derive(Debug, Serialize)]
struct VerifyOutput {
    integrity_ok: bool,
    integrity_output: String,
    entries: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Validates a 64-bit little-endian bbolt meta page (16-byte page header + 64-byte meta struct).
fn validate_bbolt_meta_page(page: &[u8], expected_pgid: u64) -> Result<(u32, u64), String> {
    if page.len() < 80 {
        return Err(format!("meta page {expected_pgid} truncated ({} bytes)", page.len()));
    }
    let pgid = u64::from_le_bytes(page[0..8].try_into().unwrap());
    let flags = u16::from_le_bytes(page[8..10].try_into().unwrap());
    if pgid != expected_pgid {
        return Err(format!("meta page id mismatch: got {pgid}, expected {expected_pgid}"));
    }
    // bbolt metaPageFlag = 0x04
    if flags != 0x04 {
        return Err(format!("meta page {expected_pgid} bad flags 0x{flags:04x}"));
    }
    let magic = u32::from_le_bytes(page[16..20].try_into().unwrap());
    let version = u32::from_le_bytes(page[20..24].try_into().unwrap());
    let page_size = u32::from_le_bytes(page[24..28].try_into().unwrap());
    let txid = u64::from_le_bytes(page[64..72].try_into().unwrap());
    let checksum = u64::from_le_bytes(page[72..80].try_into().unwrap());
    if magic != 0xED0C_DAED {
        return Err(format!("meta page {expected_pgid} bad bbolt magic 0x{magic:08x}"));
    }
    if version != 2 {
        return Err(format!("meta page {expected_pgid} unexpected bbolt version {version}"));
    }
    if page_size < 4096 || !page_size.is_power_of_two() {
        return Err(format!("meta page {expected_pgid} invalid page_size {page_size}"));
    }
    let computed = fnv1a_64(&page[16..72]);
    if checksum == 0 || checksum != computed {
        return Err(format!(
            "meta page {expected_pgid} checksum mismatch (stored=0x{checksum:016x}, computed=0x{computed:016x})"
        ));
    }
    Ok((page_size, txid))
}

fn run_verify(data_dir: &Path) -> VerifyOutput {
    let fail = |msg: String| VerifyOutput {
        integrity_ok: false,
        integrity_output: msg.clone(),
        entries: BTreeMap::new(),
        error: Some(msg),
    };
    let db_path = data_dir.join("etcd/member/snap/db");
    if !db_path.exists() {
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (etcd member/snap/db not yet created)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }
    let mut f = match File::open(&db_path) {
        Ok(f) => f,
        Err(e) => return fail(format!("open etcd bbolt db failed: {e}")),
    };
    let meta_len = match f.metadata() {
        Ok(m) => m.len(),
        Err(e) => return fail(format!("stat etcd db failed: {e}")),
    };
    if meta_len < 8192 {
        return fail(format!("corrupt/truncated etcd bbolt db ({meta_len} bytes)"));
    }
    let mut header = vec![0u8; 8192];
    if let Err(e) = f.read_exact(&mut header) {
        return fail(format!("read etcd bbolt meta pages failed: {e}"));
    }
    let p0 = validate_bbolt_meta_page(&header[0..4096], 0);
    let p1 = validate_bbolt_meta_page(&header[4096..8192], 1);
    let valid_txid = match (&p0, &p1) {
        (Ok((_, t0)), Ok((_, t1))) => (*t0).max(*t1),
        (Ok((_, t0)), Err(_)) => *t0,
        (Err(_), Ok((_, t1))) => *t1,
        (Err(e0), Err(e1)) => {
            return fail(format!(
                "corrupt etcd bbolt meta pages: page0=({e0}), page1=({e1})"
            ));
        }
    };
    let wal_dir = data_dir.join("etcd/member/wal");
    let mut wal_count = 0usize;
    if wal_dir.exists() {
        let rd = match fs::read_dir(&wal_dir) {
            Ok(r) => r,
            Err(e) => return fail(format!("read etcd wal dir failed: {e}")),
        };
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => return fail(format!("iterate etcd wal dir failed: {e}")),
            };
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("wal") {
                match fs::read(&p) {
                    Ok(bytes) if !bytes.is_empty() => wal_count += 1,
                    Ok(_) => return fail(format!("empty/truncated etcd WAL file {}", p.display())),
                    Err(e) => return fail(format!("unreadable etcd WAL file {}: {e}", p.display())),
                }
            }
        }
    }
    VerifyOutput {
        integrity_ok: true,
        integrity_output: format!(
            "ok (etcd bbolt db {meta_len} bytes, valid meta txid={valid_txid}, p0_ok={}, p1_ok={}, wal_files={wal_count})",
            p0.is_ok(),
            p1.is_ok()
        ),
        entries: BTreeMap::new(),
        error: None,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <open|client|verify> --data <dir> [--config <json>]", args[0]);
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let mut data_dir = PathBuf::from("/mnt/data");
    let mut config_json = String::new();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--data" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                config_json = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    match mode {
        "open" => {
            if let Err(err) = run_open(&data_dir, &config_json) {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "{}", serde_json::json!({"ok": false, "error": err}));
                let _ = stdout.flush();
                std::process::exit(1);
            }
        }
        "client" => {
            if let Err(err) = run_client() {
                eprintln!("etcd client error: {err}");
                std::process::exit(1);
            }
        }
        "verify" => {
            let out = run_verify(&data_dir);
            let ok = out.integrity_ok;
            let mut stdout = io::stdout().lock();
            let _ = writeln!(stdout, "{}", serde_json::to_string(&out).unwrap());
            let _ = stdout.flush();
            if !ok {
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
