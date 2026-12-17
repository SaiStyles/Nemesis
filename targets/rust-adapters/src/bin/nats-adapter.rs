use nemesis_hunt_adapters::{run_adapter, NemesisAdapter, VerifyOutput};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct NatsConfig {
    sync_interval: String,
    bootstrap_durable: bool,
    stream_max_bytes: u64,
    /// Optional JetStream stream `max_msg_size` cap in bytes.
    #[serde(alias = "filestore_max_block_size")]
    stream_max_msg_size: Option<u64>,
}

impl Default for NatsConfig {
    fn default() -> Self {
        Self {
            sync_interval: "always".to_string(),
            bootstrap_durable: false,
            stream_max_bytes: 16 * 1024 * 1024,
            stream_max_msg_size: None,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<NatsConfig, String> {
    let cfg: NatsConfig = if raw.trim().is_empty() {
        NatsConfig::default()
    } else {
        serde_json::from_str(raw).map_err(|e| format!("invalid nats config JSON: {e}"))?
    };
    let si = cfg.sync_interval.trim();
    if si.is_empty()
        || !si
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        return Err(format!("invalid nats sync_interval {si:?}"));
    }
    Ok(cfg)
}

/// Parse the numeric status code (2nd whitespace token of line 1, e.g. `NATS/1.0 404 No Messages`)
/// from a NATS `HMSG` header block without false-matching subsequent header values like `Nats-Sequence: 40`.
fn parse_hmsg_status(hdr: &str) -> Option<u16> {
    let first_line = hdr.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let _proto = parts.next()?;
    parts.next()?.parse::<u16>().ok()
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child already taken")
    }
    fn into_inner(mut self) -> Child {
        self.0.take().expect("child already taken")
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct NatsClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    next_id: u64,
}

impl NatsClient {
    fn connect(addr: &str) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| format!("tcp connect {addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
        let writer = stream
            .try_clone()
            .map_err(|e| format!("tcp clone: {e}"))?;
        let mut client = Self {
            reader: BufReader::new(stream),
            writer,
            next_id: 1,
        };
        let info = client.read_line()?;
        if !info.starts_with("INFO ") {
            return Err(format!("expected INFO line, got {info:?}"));
        }
        client.write_all(
            b"CONNECT {\"verbose\":false,\"pedantic\":false,\"headers\":true,\"no_responders\":true}\r\nPING\r\nSUB _INBOX.nem.> 1\r\n",
        )?;
        loop {
            let line = client.read_line()?;
            if line == "PONG" {
                break;
            }
            if line == "PING" {
                client.write_all(b"PONG\r\n")?;
            } else if line.starts_with("-ERR") {
                return Err(format!("nats connect error: {line}"));
            }
        }
        Ok(client)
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

    fn request(&mut self, subject: &str, payload: &[u8]) -> Result<(Option<String>, Vec<u8>), String> {
        let id = self.next_id;
        self.next_id += 1;
        let reply = format!("_INBOX.nem.{id}");
        let mut wire = Vec::with_capacity(64 + payload.len());
        write!(&mut wire, "PUB {subject} {reply} {}\r\n", payload.len()).unwrap();
        wire.extend_from_slice(payload);
        wire.extend_from_slice(b"\r\n");
        self.write_all(&wire)?;

        loop {
            let line = self.read_line()?;
            if line == "PING" {
                self.write_all(b"PONG\r\n")?;
                continue;
            }
            if line == "PONG" || line == "+OK" {
                continue;
            }
            if line.starts_with("-ERR") {
                return Err(format!("nats error on {subject}: {line}"));
            }
            if let Some(rest) = line.strip_prefix("MSG ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let (msg_subj, bytes_str) = match parts.as_slice() {
                    [s, _sid, n] => (*s, *n),
                    [s, _sid, _rep, n] => (*s, *n),
                    _ => return Err(format!("malformed MSG header: {line:?}")),
                };
                let n: usize = bytes_str
                    .parse()
                    .map_err(|e| format!("bad MSG len {bytes_str:?}: {e}"))?;
                let mut buf = vec![0u8; n];
                self.reader
                    .read_exact(&mut buf)
                    .map_err(|e| format!("read MSG body: {e}"))?;
                let mut crlf = [0u8; 2];
                self.reader
                    .read_exact(&mut crlf)
                    .map_err(|e| format!("read MSG crlf: {e}"))?;
                if msg_subj == reply {
                    return Ok((None, buf));
                }
            } else if let Some(rest) = line.strip_prefix("HMSG ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let (msg_subj, hdr_len_s, total_len_s) = match parts.as_slice() {
                    [s, _sid, hl, tl] => (*s, *hl, *tl),
                    [s, _sid, _rep, hl, tl] => (*s, *hl, *tl),
                    _ => return Err(format!("malformed HMSG header: {line:?}")),
                };
                let hl: usize = hdr_len_s
                    .parse()
                    .map_err(|e| format!("bad HMSG hdr len {hdr_len_s:?}: {e}"))?;
                let tl: usize = total_len_s
                    .parse()
                    .map_err(|e| format!("bad HMSG total len {total_len_s:?}: {e}"))?;
                if hl > tl {
                    return Err(format!("invalid HMSG lens {hl} > {tl}"));
                }
                let mut buf = vec![0u8; tl];
                self.reader
                    .read_exact(&mut buf)
                    .map_err(|e| format!("read HMSG body: {e}"))?;
                let mut crlf = [0u8; 2];
                self.reader
                    .read_exact(&mut crlf)
                    .map_err(|e| format!("read HMSG crlf: {e}"))?;
                if msg_subj == reply {
                    let hdr = String::from_utf8_lossy(&buf[..hl]).into_owned();
                    let body = buf[hl..].to_vec();
                    return Ok((Some(hdr), body));
                }
            }
        }
    }
}

fn spawn_nats(
    store_dir: &Path,
    port: u16,
    conf_path: &Path,
    log_path: &Path,
    cfg: &NatsConfig,
) -> Result<Child, String> {
    fs::create_dir_all(store_dir).map_err(|e| format!("mkdir nats store failed: {e}"))?;
    let conf = format!(
        "host: 127.0.0.1\nport: {port}\njetstream {{\n  store_dir: \"{}\"\n  max_mem: 64M\n  max_file: 24M\n  sync_interval: {}\n}}\n",
        store_dir.display(),
        cfg.sync_interval
    );
    fs::write(conf_path, conf).map_err(|e| format!("write nats.conf failed: {e}"))?;

    let log_file = File::create(log_path).map_err(|e| format!("create nats log: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("clone nats log: {e}"))?;

    Command::new("/mnt/tools/bin/nats-server")
        .args(["-c", conf_path.to_str().unwrap_or("/tmp/nats.conf")])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn nats-server failed: {e}"))
}

fn wait_nats_ready(child: &mut Child, port: u16, log_path: &Path) -> Result<NatsClient, String> {
    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!("nats-server exited early ({st}): {}", log.trim()));
        }
        if let Ok(mut client) = NatsClient::connect(&addr) {
            if let Ok((hdr, body)) = client.request("$JS.API.INFO", b"") {
                let status_err = hdr
                    .as_deref()
                    .and_then(parse_hmsg_status)
                    .is_some_and(|code| code >= 400);
                if !status_err && !body.is_empty() {
                    return Ok(client);
                }
            }
        }
        if Instant::now() >= deadline {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!(
                "nats-server did not become JetStream-ready in 6s: {}",
                log.trim()
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

struct NatsAdapter {
    child: Child,
    client: NatsClient,
}

impl NemesisAdapter for NatsAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let store_dir = data_dir.join("nats");
        let conf_path = PathBuf::from("/tmp/nemesis-nats-open.conf");
        let log_path = PathBuf::from("/tmp/nemesis-nats-open.log");

        let mut child_guard = ChildGuard::new(spawn_nats(&store_dir, 4222, &conf_path, &log_path, &cfg)?);
        let mut client = wait_nats_ready(child_guard.as_mut(), 4222, &log_path)?;

        let mut create_req = serde_json::json!({
            "name": "NEMESIS",
            "subjects": ["kv.*"],
            "storage": "file",
            "retention": "limits",
            "max_msgs_per_subject": 1,
            "max_bytes": cfg.stream_max_bytes,
            "allow_direct": true,
            "discard": "old"
        });
        if let Some(ms) = cfg.stream_max_msg_size {
            create_req["max_msg_size"] = serde_json::json!(ms);
        }
        let body_bytes = serde_json::to_vec(&create_req).unwrap();
        let (hdr, resp_bytes) = client.request("$JS.API.STREAM.CREATE.NEMESIS", &body_bytes)?;
        if let Some(code) = hdr.as_deref().and_then(parse_hmsg_status) {
            if code >= 400 {
                return Err(format!(
                    "STREAM.CREATE.NEMESIS HTTP/NATS status error {code}: {:?}",
                    hdr.as_deref().unwrap_or("")
                ));
            }
        }
        let resp: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("parse STREAM.CREATE resp failed: {e}"))?;
        if let Some(err) = resp.get("error") {
            return Err(format!("STREAM.CREATE.NEMESIS failed: {err}"));
        }

        if cfg.bootstrap_durable {
            for p in [store_dir.as_path(), data_dir] {
                if let Ok(d) = File::open(p) {
                    let _ = d.sync_all();
                }
            }
        }

        let child = child_guard.into_inner();
        let info = format!(
            "nats-server-2.15.4 jetstream-file sync_interval={}",
            cfg.sync_interval
        );
        Ok((Self { child, client }, info))
    }

    fn put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String> {
        if delete_key.is_some() {
            return Err(
                "nats-adapter does not support --mix-deletes (JetStream lacks atomic multi-subject publish+purge)"
                    .to_string(),
            );
        }
        let subj = format!("kv.{key}");
        let (hdr, resp_bytes) = self.client.request(&subj, value.as_bytes())?;
        if let Some(code) = hdr.as_deref().and_then(parse_hmsg_status) {
            if code >= 400 {
                return Err(format!(
                    "JetStream PUB {subj} seq={seq} status error {code}: {:?}",
                    hdr.as_deref().unwrap_or("")
                ));
            }
        }
        let ack: Value = serde_json::from_slice(&resp_bytes).map_err(|e| {
            format!(
                "JetStream PubAck parse seq={seq} failed ({e}): {:?}",
                String::from_utf8_lossy(&resp_bytes)
            )
        })?;
        if let Some(err) = ack.get("error") {
            return Err(format!("JetStream PubAck error seq={seq}: {err}"));
        }
        if ack.get("stream").and_then(|v| v.as_str()) != Some("NEMESIS") {
            return Err(format!("unexpected PubAck seq={seq}: {ack}"));
        }
        Ok(())
    }

    fn close(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
        let cfg = match parse_cfg(config_json) {
            Ok(c) => c,
            Err(e) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };
        let store_dir = data_dir.join("nats");
        if !store_dir.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no nats store dir yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let conf_path = PathBuf::from("/tmp/nemesis-nats-verify.conf");
        let log_path = PathBuf::from("/tmp/nemesis-nats-verify.log");
        let mut child = match spawn_nats(&store_dir, 4223, &conf_path, &log_path, &cfg) {
            Ok(c) => c,
            Err(e) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };

        let mut client = match wait_nats_ready(&mut child, 4223, &log_path) {
            Ok(c) => c,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };

        let info_res = client.request("$JS.API.STREAM.INFO.NEMESIS", b"");
        let mut entries = BTreeMap::new();
        let mut err_msg: Option<String> = None;
        let mut expected_msgs: u64 = 0;

        match info_res {
            Ok((info_hdr, body)) => {
                if let Some(code) = info_hdr.as_deref().and_then(parse_hmsg_status) {
                    if code >= 400 {
                        err_msg = Some(format!(
                            "STREAM.INFO status error {code}: {:?}",
                            info_hdr.as_deref().unwrap_or("")
                        ));
                    }
                }
                if err_msg.is_none() {
                    match serde_json::from_slice::<Value>(&body) {
                        Ok(v) => {
                            if let Some(err) = v.get("error") {
                                let code = err.get("code").and_then(|c| c.as_u64()).unwrap_or(0);
                                if code == 404 {
                                    // Stream was not yet durably created before power-cut.
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    return VerifyOutput {
                                        integrity_ok: true,
                                        integrity_output: "ok (stream NEMESIS not yet created)"
                                            .to_string(),
                                        entries: BTreeMap::new(),
                                        error: None,
                                    };
                                }
                                err_msg = Some(format!("STREAM.INFO error: {err}"));
                            } else if let Some(state) = v.get("state") {
                                expected_msgs =
                                    state.get("messages").and_then(|m| m.as_u64()).unwrap_or(0);
                                let first_seq =
                                    state.get("first_seq").and_then(|m| m.as_u64()).unwrap_or(0);
                                let last_seq =
                                    state.get("last_seq").and_then(|m| m.as_u64()).unwrap_or(0);
                                if expected_msgs > 0 && (first_seq == 0 || last_seq < first_seq) {
                                    err_msg = Some(format!(
                                        "corrupt JetStream metadata: messages={expected_msgs} with first_seq={first_seq} last_seq={last_seq}"
                                    ));
                                } else if expected_msgs > 0 {
                                    let mut cursor = first_seq;
                                    while cursor <= last_seq {
                                        let req = serde_json::json!({
                                            "seq": cursor,
                                            "next_by_subj": "kv.*"
                                        });
                                        match client.request(
                                            "$JS.API.DIRECT.GET.NEMESIS",
                                            &serde_json::to_vec(&req).unwrap(),
                                        ) {
                                            Ok((Some(hdr), msg_body)) => {
                                                let status = parse_hmsg_status(&hdr);
                                                if status == Some(404) {
                                                    break;
                                                }
                                                if let Some(code) = status {
                                                    if code >= 400 {
                                                        err_msg = Some(format!(
                                                            "DIRECT.GET seq={cursor} failed with status {code}: {:?}",
                                                            hdr.lines().next().unwrap_or("")
                                                        ));
                                                        break;
                                                    }
                                                }
                                                let mut subj: Option<&str> = None;
                                                let mut got_seq: Option<u64> = None;
                                                for hline in hdr.lines().skip(1) {
                                                    if let Some((hk, hv)) = hline.split_once(':') {
                                                        let hk = hk.trim();
                                                        let hv = hv.trim();
                                                        if hk.eq_ignore_ascii_case("Nats-Subject") {
                                                            subj = Some(hv);
                                                        } else if hk
                                                            .eq_ignore_ascii_case("Nats-Sequence")
                                                        {
                                                            got_seq = hv.parse().ok();
                                                        }
                                                    }
                                                }
                                                let Some(s) =
                                                    subj.and_then(|s| s.strip_prefix("kv."))
                                                else {
                                                    err_msg = Some(format!(
                                                        "DIRECT.GET missing Nats-Subject header: {hdr:?}"
                                                    ));
                                                    break;
                                                };
                                                let Some(snum) = got_seq else {
                                                    err_msg = Some(format!(
                                                        "DIRECT.GET missing Nats-Sequence header: {hdr:?}"
                                                    ));
                                                    break;
                                                };
                                                if snum < cursor {
                                                    err_msg = Some(format!(
                                                        "DIRECT.GET returned non-monotonic Nats-Sequence {snum} < cursor {cursor}"
                                                    ));
                                                    break;
                                                }
                                                match String::from_utf8(msg_body) {
                                                    Ok(val) => {
                                                        if entries.insert(s.to_string(), val).is_some()
                                                        {
                                                            err_msg = Some(format!(
                                                                "JetStream duplicate live subject kv.{s} violating max_msgs_per_subject=1"
                                                            ));
                                                            break;
                                                        }
                                                    }
                                                    Err(e) => {
                                                        err_msg = Some(format!(
                                                            "corrupt non-UTF8 payload for {s:?}: {e}"
                                                        ));
                                                        break;
                                                    }
                                                }
                                                cursor = snum + 1;
                                            }
                                            Ok((None, body)) => {
                                                err_msg = Some(format!(
                                                    "DIRECT.GET returned unheaded MSG: {:?}",
                                                    String::from_utf8_lossy(&body)
                                                ));
                                                break;
                                            }
                                            Err(e) => {
                                                err_msg = Some(format!(
                                                    "DIRECT.GET seq={cursor} err: {e}"
                                                ));
                                                break;
                                            }
                                        }
                                    }
                                }
                                if err_msg.is_none() && entries.len() as u64 != expected_msgs {
                                    err_msg = Some(format!(
                                        "JetStream state mismatch: state.messages={expected_msgs} but DIRECT.GET yielded {}",
                                        entries.len()
                                    ));
                                }
                            } else {
                                err_msg = Some(format!("STREAM.INFO missing state: {v}"));
                            }
                        }
                        Err(e) => err_msg = Some(format!("STREAM.INFO JSON parse err: {e}")),
                    }
                }
            }
            Err(e) => err_msg = Some(format!("STREAM.INFO request err: {e}")),
        }

        let _ = child.kill();
        let _ = child.wait();

        let log_txt = fs::read_to_string(&log_path).unwrap_or_default();
        let fatal_log = log_txt.lines().find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("[err]") && (low.contains("corrupt") || low.contains("failed to restore"))
        });
        if err_msg.is_none() {
            if let Some(bad) = fatal_log {
                err_msg = Some(format!("nats-server logged filestore error on startup: {bad}"));
            }
        }

        if let Some(e) = err_msg {
            VerifyOutput {
                integrity_ok: false,
                integrity_output: e.clone(),
                entries: BTreeMap::new(),
                error: Some(e),
            }
        } else {
            VerifyOutput {
                integrity_ok: true,
                integrity_output: format!(
                    "ok (nats jetstream recovered {} keys, state.messages={expected_msgs})",
                    entries.len()
                ),
                entries,
                error: None,
            }
        }
    }
}

impl Drop for NatsAdapter {
    fn drop(&mut self) {
        self.close();
    }
}

fn main() {
    run_adapter::<NatsAdapter>();
}
