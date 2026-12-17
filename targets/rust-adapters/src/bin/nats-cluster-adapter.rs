//! Nemesis 3-node cluster adapter for `NATS Server v2.15.4` (JetStream R=3 Raft KV).
//!
//! Subcommands:
//!   - `open --data <dir> [--config <json>]`: runs `/mnt/tools/bin/nats-server` in 3-node Raft cluster mode
//!   - `client --data <dir>`: persistent NDJSON client executing linearizable JetStream KV
//!     `read` (`$JS.API.STREAM.MSG.GET.KV_NEM`), `write` (`PUB $KV.NEM.<k>`), `delete`, and
//!     atomic Raft `cas` (`Nats-Expected-Last-Subject-Sequence`) over raw TCP NATS protocol.
//!   - `verify --data <dir>`: checks post-crash JetStream store directory health.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct NatsClusterCfg {
    nodes: Vec<u8>,
    sync_interval: String,
    replicas: usize,
    allow_direct: bool,
}

impl Default for NatsClusterCfg {
    fn default() -> Self {
        Self {
            nodes: vec![1, 2, 3],
            sync_interval: "always".to_string(),
            replicas: 3,
            allow_direct: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<NatsClusterCfg, String> {
    if raw.trim().is_empty() {
        return Ok(NatsClusterCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid nats cluster config JSON: {e}"))
}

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
    let js_dir = data_dir.join("jetstream");
    fs::create_dir_all(&js_dir).map_err(|e| format!("mkdir jetstream failed: {e}"))?;

    let routes: String = cfg
        .nodes
        .iter()
        .filter(|&&n| n != node_id)
        .map(|n| format!("    nats://10.77.0.{n}:6222"))
        .collect::<Vec<_>>()
        .join("\n");

    let conf = format!(
        "server_name: \"n{node_id}\"\n\
         host: \"0.0.0.0\"\n\
         port: 4222\n\
         jetstream {{\n\
           store_dir: \"{}\"\n\
           max_mem: 32M\n\
           max_file: 24M\n\
           sync_interval: \"{}\"\n\
         }}\n\
         cluster {{\n\
           name: \"nemesis-nats\"\n\
           listen: \"0.0.0.0:6222\"\n\
           advertise: \"{node_ip}:6222\"\n\
           connect_retries: 30\n\
           routes: [\n\
         {routes}\n\
           ]\n\
         }}\n",
        js_dir.display(),
        cfg.sync_interval
    );
    let conf_path = "/tmp/nemesis-nats-cluster.conf";
    fs::write(conf_path, conf).map_err(|e| format!("write nats conf failed: {e}"))?;

    let log_path = "/tmp/nemesis-nats-cluster.log";
    let log_f = File::create(log_path).map_err(|e| format!("create nats log failed: {e}"))?;
    let log_f2 = log_f.try_clone().map_err(|e| format!("clone log fd failed: {e}"))?;

    let mut child = ChildGuard(Some(
        Command::new("/mnt/tools/bin/nats-server")
            .args(["-c", conf_path])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_f2))
            .stderr(Stdio::from(log_f))
            .spawn()
            .map_err(|e| format!("spawn nats-server failed: {e}"))?,
    ));

    let sock: SocketAddr = "127.0.0.1:4222".parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(c) = child.0.as_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                return Err(format!(
                    "nats-server exited during startup ({st}): {}",
                    read_tail(log_path)
                ));
            }
        }
        if TcpStream::connect_timeout(&sock, Duration::from_millis(150)).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "nats-server timed out waiting for 127.0.0.1:4222: {}",
                read_tail(log_path)
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }

    let info = format!(
        "nats-server-v2.15.4-r{} node=n{node_id} ip={node_ip} sync={}",
        cfg.replicas, cfg.sync_interval
    );
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", serde_json::json!({"ok": true, "info": info}));
    let _ = stdout.flush();
    drop(stdout);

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
// Base64 decode for JetStream `$JS.API.STREAM.MSG.GET` payload
// ============================================================================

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
    if bytes.is_empty() {
        return Ok(String::new());
    }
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
    String::from_utf8(out).map_err(|e| format!("invalid utf8 in decoded payload: {e}"))
}

// ============================================================================
// Minimal NATS TCP client for JetStream R=3 KV
// ============================================================================

enum NatsErr {
    PreSend(String),
    PostSend(String),
}

struct NatsConn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    inbox_prefix: String,
    seq: u64,
}

impl NatsConn {
    fn connect(ip: &str, op_id: u64, timeout: Duration) -> Result<Self, NatsErr> {
        let sock: SocketAddr = format!("{ip}:4222")
            .parse()
            .map_err(|e| NatsErr::PreSend(format!("bad ip {ip:?}: {e}")))?;
        let connect_to = timeout.min(Duration::from_millis(800));
        let stream = TcpStream::connect_timeout(&sock, connect_to).map_err(|e| {
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
            ) {
                NatsErr::PreSend(format!("connect {sock} refused: {e}"))
            } else {
                NatsErr::PreSend(format!("connect {sock} timed out: {e}"))
            }
        })?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let writer = stream
            .try_clone()
            .map_err(|e| NatsErr::PreSend(format!("clone socket: {e}")))?;
        let pid = std::process::id();
        let inbox_prefix = format!("_INBOX.nem.{pid}.{op_id}");
        let mut c = Self {
            reader: BufReader::new(stream),
            writer,
            inbox_prefix: inbox_prefix.clone(),
            seq: 1,
        };
        let info = c.read_line().map_err(NatsErr::PreSend)?;
        if !info.starts_with("INFO ") {
            return Err(NatsErr::PreSend(format!("expected INFO, got {info:?}")));
        }
        let sub_cmd = format!(
            "CONNECT {{\"verbose\":false,\"pedantic\":false,\"headers\":true,\"no_responders\":true}}\r\nPING\r\nSUB {inbox_prefix}.> 1\r\n"
        );
        c.write_all(sub_cmd.as_bytes()).map_err(NatsErr::PreSend)?;
        loop {
            let line = c.read_line().map_err(NatsErr::PreSend)?;
            if line == "PONG" {
                break;
            }
            if line == "PING" {
                c.write_all(b"PONG\r\n").map_err(NatsErr::PreSend)?;
            } else if line.starts_with("-ERR") {
                return Err(NatsErr::PreSend(format!("nats connect err: {line}")));
            }
        }
        Ok(c)
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        self.writer
            .write_all(data)
            .and_then(|()| self.writer.flush())
            .map_err(|e| format!("nats write: {e}"))
    }

    fn read_line(&mut self) -> Result<String, String> {
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|e| format!("nats read_line: {e}"))?;
        if n == 0 {
            return Err("nats EOF".to_string());
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }

    fn request(
        &mut self,
        subject: &str,
        headers: Option<&str>,
        payload: &[u8],
    ) -> Result<(Option<String>, Vec<u8>), NatsErr> {
        let id = self.seq;
        self.seq += 1;
        let reply = format!("{}.{id}", self.inbox_prefix);
        let mut wire = Vec::with_capacity(128 + payload.len());
        if let Some(hdr) = headers {
            let hdr_bytes = hdr.as_bytes();
            let total = hdr_bytes.len() + payload.len();
            write!(
                &mut wire,
                "HPUB {subject} {reply} {} {total}\r\n",
                hdr_bytes.len()
            )
            .unwrap();
            wire.extend_from_slice(hdr_bytes);
            wire.extend_from_slice(payload);
            wire.extend_from_slice(b"\r\n");
        } else {
            write!(&mut wire, "PUB {subject} {reply} {}\r\n", payload.len()).unwrap();
            wire.extend_from_slice(payload);
            wire.extend_from_slice(b"\r\n");
        }
        self.write_all(&wire).map_err(NatsErr::PostSend)?;

        loop {
            let line = self.read_line().map_err(NatsErr::PostSend)?;
            if line == "PING" {
                self.write_all(b"PONG\r\n").map_err(NatsErr::PostSend)?;
                continue;
            }
            if line == "PONG" || line == "+OK" || line.is_empty() {
                continue;
            }
            if line.starts_with("-ERR") {
                return Err(NatsErr::PostSend(format!("nats -ERR: {line}")));
            }
            if let Some(rest) = line.strip_prefix("MSG ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let nbytes: usize = parts
                    .last()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| NatsErr::PostSend(format!("bad MSG: {line}")))?;
                let mut buf = vec![0u8; nbytes + 2];
                self.reader
                    .read_exact(&mut buf)
                    .map_err(|e| NatsErr::PostSend(format!("read MSG body: {e}")))?;
                buf.truncate(nbytes);
                if parts.first() == Some(&reply.as_str()) {
                    return Ok((None, buf));
                }
            } else if let Some(rest) = line.strip_prefix("HMSG ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() < 4 {
                    return Err(NatsErr::PostSend(format!("bad HMSG: {line}")));
                }
                let hdr_len: usize = parts[parts.len() - 2]
                    .parse()
                    .map_err(|_| NatsErr::PostSend(format!("bad HMSG hdr_len: {line}")))?;
                let total_len: usize = parts[parts.len() - 1]
                    .parse()
                    .map_err(|_| NatsErr::PostSend(format!("bad HMSG total_len: {line}")))?;
                let mut buf = vec![0u8; total_len + 2];
                self.reader
                    .read_exact(&mut buf)
                    .map_err(|e| NatsErr::PostSend(format!("read HMSG body: {e}")))?;
                let hdr_str = String::from_utf8_lossy(&buf[..hdr_len.min(total_len)]).to_string();
                let body = buf[hdr_len.min(total_len)..total_len].to_vec();
                if parts.first() == Some(&reply.as_str()) {
                    return Ok((Some(hdr_str), body));
                }
            }
        }
    }
}

fn ensure_kv_stream(conn: &mut NatsConn) -> Result<(), NatsErr> {
    let body = serde_json::json!({
        "name": "KV_NEM",
        "subjects": ["$KV.NEM.>"],
        "storage": "file",
        "num_replicas": 3,
        "max_msgs_per_subject": 1,
        "allow_direct": false,
        "allow_rollup_hdrs": true,
        "discard": "new"
    })
    .to_string();
    let (hdr, resp) = conn.request("$JS.API.STREAM.CREATE.KV_NEM", None, body.as_bytes())?;
    if let Some(h) = hdr {
        if h.starts_with("NATS/1.0 503") {
            return Err(NatsErr::PreSend("JetStream 503 no responders".to_string()));
        }
    }
    let v: Value = serde_json::from_slice(&resp)
        .map_err(|e| NatsErr::PostSend(format!("bad stream create JSON: {e}")))?;
    if let Some(err) = v.get("error") {
        let code = err.get("err_code").and_then(|c| c.as_u64()).unwrap_or(0);
        // 10058 = stream name already in use (idempotent!)
        if code != 10058 {
            return Err(NatsErr::PreSend(format!("stream create error: {err}")));
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ClientReq {
    #[serde(default)]
    op_id: u64,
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

fn read_kv_key(conn: &mut NatsConn, key: &str) -> Result<(u64, Option<String>), NatsErr> {
    let body = serde_json::json!({
        "last_by_subj": format!("$KV.NEM.{key}")
    })
    .to_string();
    let (hdr, resp) = conn.request("$JS.API.STREAM.MSG.GET.KV_NEM", None, body.as_bytes())?;
    if let Some(h) = hdr {
        if h.starts_with("NATS/1.0 503") {
            return Err(NatsErr::PostSend("503 no responders on MSG.GET".to_string()));
        }
    }
    let v: Value = serde_json::from_slice(&resp)
        .map_err(|e| NatsErr::PostSend(format!("bad MSG.GET JSON: {e}")))?;
    if let Some(err) = v.get("error") {
        let code = err.get("code").and_then(|c| c.as_u64()).unwrap_or(0);
        if code == 404 {
            return Ok((0, None));
        }
        return Err(NatsErr::PostSend(format!("MSG.GET error: {err}")));
    }
    let msg = v
        .get("message")
        .ok_or_else(|| NatsErr::PostSend(format!("missing message field: {v}")))?;
    let seq = msg.get("seq").and_then(|s| s.as_u64()).unwrap_or(0);
    // Check if tombstone header `KV-Operation: DEL` is present
    if let Some(hdrs_b64) = msg.get("hdrs").and_then(|h| h.as_str()) {
        match b64_decode(hdrs_b64) {
            Ok(hdrs_txt) => {
                if hdrs_txt.contains("KV-Operation: DEL") || hdrs_txt.contains("KV-Operation: PURGE")
                {
                    return Ok((seq, None));
                }
            }
            Err(e) => {
                return Ok((seq, Some(format!("__CORRUPT_HEADER__:{e}"))));
            }
        }
    }
    let data_b64 = msg.get("data").and_then(|d| d.as_str()).unwrap_or("");
    let val = match b64_decode(data_b64) {
        Ok(v) => v,
        Err(e) => format!("__CORRUPT_PAYLOAD__:{e}"),
    };
    Ok((seq, Some(val)))
}

fn handle_client_req(req: &ClientReq, stream_ready: &mut bool) -> ClientReply {
    let timeout = Duration::from_millis(req.timeout_ms.clamp(200, 15_000));
    let is_read = req.op == "read";
    let mut conn = match NatsConn::connect(&req.target_ip, req.op_id, timeout) {
        Ok(c) => c,
        Err(NatsErr::PreSend(r)) | Err(NatsErr::PostSend(r)) => {
            return ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(r),
            };
        }
    };
    if !*stream_ready {
        let mut last_err = String::new();
        let deadline = Instant::now() + Duration::from_millis(1_500);
        while Instant::now() < deadline {
            match ensure_kv_stream(&mut conn) {
                Ok(()) => {
                    *stream_ready = true;
                    break;
                }
                Err(NatsErr::PreSend(r)) | Err(NatsErr::PostSend(r)) => {
                    last_err = r;
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
        if !*stream_ready {
            return ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(format!("ensure_kv_stream failed: {last_err}")),
            };
        }
    }

    match req.op.as_str() {
        "read" => match read_kv_key(&mut conn, &req.key) {
            Ok((_seq, val)) => ClientReply {
                status: "ok",
                value: val,
                swapped: None,
                reason: None,
            },
            Err(NatsErr::PreSend(r)) | Err(NatsErr::PostSend(r)) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(r),
            },
        },
        "write" => {
            let subj = format!("$KV.NEM.{}", req.key);
            let val = req.value.as_deref().unwrap_or("");
            match conn.request(&subj, None, val.as_bytes()) {
                Ok((hdr, resp)) => {
                    if let Some(h) = hdr {
                        if h.starts_with("NATS/1.0 503") {
                            return ClientReply {
                                status: "indeterminate",
                                value: None,
                                swapped: None,
                                reason: Some("503 no responders on KV write".to_string()),
                            };
                        }
                    }
                    let v: Value = match serde_json::from_slice(&resp) {
                        Ok(v) => v,
                        Err(e) => {
                            return ClientReply {
                                status: "indeterminate",
                                value: None,
                                swapped: None,
                                reason: Some(format!("bad puback JSON: {e}")),
                            };
                        }
                    };
                    if let Some(err) = v.get("error") {
                        return ClientReply {
                            status: "indeterminate",
                            value: None,
                            swapped: None,
                            reason: Some(format!("puback error: {err}")),
                        };
                    }
                    if v.get("seq").and_then(|s| s.as_u64()).is_some() {
                        ClientReply {
                            status: "ok",
                            value: None,
                            swapped: None,
                            reason: None,
                        }
                    } else {
                        ClientReply {
                            status: "indeterminate",
                            value: None,
                            swapped: None,
                            reason: Some(format!("unexpected puback: {v}")),
                        }
                    }
                }
                Err(NatsErr::PreSend(r)) => ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
                Err(NatsErr::PostSend(r)) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
            }
        }
        "delete" => {
            let subj = format!("$KV.NEM.{}", req.key);
            let hdr = "NATS/1.0\r\nKV-Operation: DEL\r\n\r\n";
            match conn.request(&subj, Some(hdr), b"") {
                Ok((_, resp)) => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&resp) {
                        if v.get("seq").and_then(|s| s.as_u64()).is_some() {
                            return ClientReply {
                                status: "ok",
                                value: None,
                                swapped: None,
                                reason: None,
                            };
                        }
                    }
                    ClientReply {
                        status: "indeterminate",
                        value: None,
                        swapped: None,
                        reason: Some("unexpected delete puback".to_string()),
                    }
                }
                Err(NatsErr::PreSend(r)) => ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
                Err(NatsErr::PostSend(r)) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
            }
        }
        "cas" => {
            let (cur_seq, cur_val) = match read_kv_key(&mut conn, &req.key) {
                Ok(v) => v,
                Err(NatsErr::PreSend(r)) | Err(NatsErr::PostSend(r)) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("cas pre-read failed: {r}")),
                    };
                }
            };
            if cur_val != req.expected {
                return ClientReply {
                    status: "ok",
                    value: None,
                    swapped: Some(false),
                    reason: None,
                };
            }
            let subj = format!("$KV.NEM.{}", req.key);
            let new_val = req.new_value.as_deref().unwrap_or("");
            let hdr = format!("NATS/1.0\r\nNats-Expected-Last-Subject-Sequence: {cur_seq}\r\n\r\n");
            match conn.request(&subj, Some(&hdr), new_val.as_bytes()) {
                Ok((_, resp)) => {
                    let v: Value = match serde_json::from_slice(&resp) {
                        Ok(v) => v,
                        Err(e) => {
                            return ClientReply {
                                status: "indeterminate",
                                value: None,
                                swapped: None,
                                reason: Some(format!("bad cas puback JSON: {e}")),
                            };
                        }
                    };
                    if let Some(err) = v.get("error") {
                        let code = err.get("err_code").and_then(|c| c.as_u64()).unwrap_or(0);
                        // 10071 = wrong last sequence (clean atomic CAS conflict -> swapped: false!)
                        if code == 10071 {
                            return ClientReply {
                                status: "ok",
                                value: None,
                                swapped: Some(false),
                                reason: None,
                            };
                        }
                        return ClientReply {
                            status: "indeterminate",
                            value: None,
                            swapped: None,
                            reason: Some(format!("cas puback error: {err}")),
                        };
                    }
                    if v.get("seq").and_then(|s| s.as_u64()).is_some() {
                        ClientReply {
                            status: "ok",
                            value: None,
                            swapped: Some(true),
                            reason: None,
                        }
                    } else {
                        ClientReply {
                            status: "indeterminate",
                            value: None,
                            swapped: None,
                            reason: Some(format!("unexpected cas puback: {v}")),
                        }
                    }
                }
                Err(NatsErr::PreSend(r)) => ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
                Err(NatsErr::PostSend(r)) => ClientReply {
                    status: if is_read { "err" } else { "indeterminate" },
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
            }
        }
        other => ClientReply {
            status: "err",
            value: None,
            swapped: None,
            reason: Some(format!("unsupported op {other:?}")),
        },
    }
}

fn run_client() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    let mut stream_ready = false;
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<ClientReq>(&line) {
            Ok(req) => handle_client_req(&req, &mut stream_ready),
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

#[derive(Debug, Serialize)]
struct VerifyOutput {
    integrity_ok: bool,
    integrity_output: String,
    entries: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn scan_jetstream_dir(dir: &Path, files_checked: &mut usize, meta_checked: &mut usize) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {} failed: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry in {} failed: {e}", dir.display()))?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| format!("stat {} failed: {e}", p.display()))?;
        if meta.is_dir() {
            scan_jetstream_dir(&p, files_checked, meta_checked)?;
        } else if meta.is_file() {
            let bytes = fs::read(&p).map_err(|e| format!("read {} failed: {e}", p.display()))?;
            *files_checked += 1;
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname == "meta.inf" {
                if bytes.is_empty() {
                    return Err(format!("empty JetStream metadata file {}", p.display()));
                }
                serde_json::from_slice::<Value>(&bytes)
                    .map_err(|e| format!("corrupt JetStream JSON metadata {}: {e}", p.display()))?;
                *meta_checked += 1;
            }
        }
    }
    Ok(())
}

fn run_verify(data_dir: &Path) -> VerifyOutput {
    let js_dir = data_dir.join("jetstream");
    if !js_dir.exists() {
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (no jetstream dir yet)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }
    let mut files_checked = 0usize;
    let mut meta_checked = 0usize;
    if let Err(msg) = scan_jetstream_dir(&js_dir, &mut files_checked, &mut meta_checked) {
        return VerifyOutput {
            integrity_ok: false,
            integrity_output: msg.clone(),
            entries: BTreeMap::new(),
            error: Some(msg),
        };
    }
    VerifyOutput {
        integrity_ok: true,
        integrity_output: format!(
            "ok (jetstream store verified: {files_checked} files readable, {meta_checked} meta.inf valid)"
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
                eprintln!("nats client error: {err}");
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
