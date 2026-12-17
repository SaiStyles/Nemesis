//! Nemesis GenericPack adapter for Weaviate (`v1.41.3` official static Go ELF64 binary).
//!
//! Launches `/mnt/tools/bin/weaviate --host 127.0.0.1 --port 8080 --scheme http` with
//! `RAFT_BOOTSTRAP_EXPECT=1`, `RAFT_TRAILING_LOGS=1`, and configurable `RAFT_SNAPSHOT_THRESHOLD`
//! and `RAFT_SNAPSHOT_INTERVAL`.
//!
//! Each `put` creates a durable schema collection (`POST /v1/schema`, class `Nemesis<KEY>`,
//! `description: <value>`), committing a Raft log entry in `raft.db`. Once the snapshot threshold
//! is reached, `hashicorp/raft` invokes `cluster.(*fsmSnapshot).Persist(sink)`
//! (`cluster/store_snapshot.go:40-48`). On `verify`, restarts Weaviate cleanly and queries
//! `GET /v1/schema` to verify every acknowledged collection survived without boot corruption or
//! silent Raft log compaction data loss.

use nemesis_hunt_adapters::{
    decode_chunked, header_is_chunked, pid_temp_path, run_adapter, stop_child_graceful, sync_tree,
    NemesisAdapter, VerifyOutput,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const WEAVIATE_BIN: &str = "/mnt/tools/bin/weaviate";
const WEAVIATE_ADDR: &str = "127.0.0.1:8080";

#[derive(Debug, Deserialize)]
#[serde(default)]
struct WeaviateCfg {
    snapshot_interval_sec: u64,
    snapshot_threshold: u64,
    trailing_logs: u64,
    wait_snapshot_after_op: u64,
    wait_snapshot_ms: u64,
    sleep_before_op: u64,
    sleep_before_op_ms: u64,
    graceful_close_after_op: u64,
    sync_on_graceful_close: bool,
}

impl Default for WeaviateCfg {
    fn default() -> Self {
        Self {
            snapshot_interval_sec: 1,
            snapshot_threshold: 4,
            trailing_logs: 1,
            wait_snapshot_after_op: 4,
            wait_snapshot_ms: 2200,
            sleep_before_op: 0,
            sleep_before_op_ms: 0,
            graceful_close_after_op: 4,
            sync_on_graceful_close: true,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<WeaviateCfg, String> {
    if raw.trim().is_empty() {
        return Ok(WeaviateCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid weaviate config JSON: {e}"))
}

fn http_req(method: &str, path: &str, body: &str, timeout: Duration) -> Result<(u16, String), String> {
    let sock: SocketAddr = WEAVIATE_ADDR.parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&sock, timeout)
        .map_err(|e| format!("connect weaviate failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = if body.is_empty() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {WEAVIATE_ADDR}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {WEAVIATE_ADDR}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("weaviate http write failed: {e}"))?;

    let mut raw = Vec::with_capacity(8192);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("weaviate http read failed: {e}"))?;
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from weaviate".to_string());
    };
    let hdr = String::from_utf8_lossy(&raw[..pos]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("bad HTTP status line: {hdr}"))?;
    let body_raw = &raw[pos + 4..];
    let body_bytes = if header_is_chunked(&hdr) {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body_bytes).into_owned()))
}

fn spawn_weaviate(db_path: &Path, cfg: &WeaviateCfg, log_path: &Path) -> Result<Child, String> {
    fs::create_dir_all(db_path).map_err(|e| format!("mkdir {}: {e}", db_path.display()))?;
    let log_file =
        File::create(log_path).map_err(|e| format!("create {}: {e}", log_path.display()))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("clone log file: {e}"))?;
    Command::new(WEAVIATE_BIN)
        .args(["--host", "127.0.0.1", "--port", "8080", "--scheme", "http"])
        .env("PERSISTENCE_DATA_PATH", db_path)
        .env("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "true")
        .env("DISABLE_TELEMETRY", "true")
        .env("CLUSTER_HOSTNAME", "node1")
        .env("CLUSTER_ADVERTISE_ADDR", "127.0.0.1")
        .env("RAFT_BOOTSTRAP_EXPECT", "1")
        .env("RAFT_SNAPSHOT_INTERVAL", cfg.snapshot_interval_sec.to_string())
        .env("RAFT_SNAPSHOT_THRESHOLD", cfg.snapshot_threshold.to_string())
        .env("RAFT_TRAILING_LOGS", cfg.trailing_logs.max(1).to_string())
        .env("LOG_LEVEL", "info")
        .env("GOMEMLIMIT", "256MiB")
        .env("GOMAXPROCS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn {WEAVIATE_BIN} failed: {e}"))
}

fn wait_for_ready(child: &mut Child, log_path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            let tail: String = log
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ");
            return Err(format!("weaviate exited early with {st}: {tail}"));
        }
        if let Ok((200, _)) = http_req("GET", "/v1/.well-known/ready", "", Duration::from_millis(500)) {
            return Ok(());
        }
        if let Ok(log) = fs::read_to_string(log_path) {
            if log.contains("Recovered from panic:") || log.contains("failed to get log") {
                let err_lines: String = log
                    .lines()
                    .filter(|l| {
                        l.contains("failed to get log")
                            || l.contains("Recovered from panic:")
                            || l.contains("schema manager loaded")
                    })
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" | ");
                return Err(format!("weaviate raft boot panic: {err_lines}"));
            }
        }
        thread::sleep(Duration::from_millis(60));
    }
    let log = fs::read_to_string(log_path).unwrap_or_default();
    let tail: String = log
        .lines()
        .rev()
        .take(12)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ");
    Err(format!("timed out waiting for weaviate /v1/.well-known/ready: {tail}"))
}

fn stop_child(child: &mut Child) {
    stop_child_graceful(child, Duration::from_secs(6));
}

fn class_name_for_key(key: &str) -> String {
    let mut clean = String::with_capacity(key.len() + 8);
    clean.push_str("Nemesis_");
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            clean.push(ch);
        } else {
            clean.push('_');
        }
    }
    clean
}

fn key_from_class_name(class: &str) -> Option<String> {
    class.strip_prefix("Nemesis_").map(|s| s.to_string())
}

struct WeaviateAdapter {
    cfg: WeaviateCfg,
    db_path: PathBuf,
    child: Option<Child>,
}

impl NemesisAdapter for WeaviateAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let db_path = data_dir.join("weaviate_data");
        let log_path = pid_temp_path("nemesis-weaviate-open", "log");
        let mut child = spawn_weaviate(&db_path, &cfg, &log_path)?;
        if let Err(e) = wait_for_ready(&mut child, &log_path) {
            stop_child(&mut child);
            return Err(e);
        }
        let info = format!(
            "weaviate-v1.41.3 snap_int={}s snap_thr={} trailing={}",
            cfg.snapshot_interval_sec, cfg.snapshot_threshold, cfg.trailing_logs
        );
        Ok((
            Self {
                cfg,
                db_path,
                child: Some(child),
            },
            info,
        ))
    }

    fn put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String> {
        if delete_key.is_some() {
            return Err("weaviate-adapter does not support delete_key".to_string());
        }
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| "weaviate already closed".to_string())?;
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!("weaviate exited unexpectedly with {st}"));
        }
        if self.cfg.sleep_before_op > 0 && seq == self.cfg.sleep_before_op {
            thread::sleep(Duration::from_millis(self.cfg.sleep_before_op_ms));
        }
        let class_name = class_name_for_key(key);
        let payload = serde_json::json!({
            "class": class_name,
            "description": value,
            "vectorizer": "none"
        })
        .to_string();
        let (code, body) = http_req("POST", "/v1/schema", &payload, Duration::from_secs(15))?;
        if code != 200 {
            return Err(format!("POST /v1/schema {class_name} failed HTTP {code}: {body}"));
        }

        if self.cfg.wait_snapshot_after_op > 0 && seq == self.cfg.wait_snapshot_after_op {
            thread::sleep(Duration::from_millis(self.cfg.wait_snapshot_ms));
        }

        if self.cfg.graceful_close_after_op > 0 && seq == self.cfg.graceful_close_after_op {
            if let Some(mut c) = self.child.take() {
                stop_child(&mut c);
            }
            if self.cfg.sync_on_graceful_close {
                sync_tree(&self.db_path);
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        if let Some(mut c) = self.child.take() {
            stop_child(&mut c);
            if self.cfg.sync_on_graceful_close {
                sync_tree(&self.db_path);
            }
        }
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
        let db_path = data_dir.join("weaviate_data");
        if !db_path.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no weaviate_data yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }
        let log_path = pid_temp_path("nemesis-weaviate-verify", "log");
        let mut child = match spawn_weaviate(&db_path, &cfg, &log_path) {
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
        if let Err(e) = wait_for_ready(&mut child, &log_path) {
            stop_child(&mut child);
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: e.clone(),
                entries: BTreeMap::new(),
                error: Some(e),
            };
        }

        let resp = http_req("GET", "/v1/schema", "", Duration::from_secs(10));
        let log_txt = fs::read_to_string(&log_path).unwrap_or_default();
        stop_child(&mut child);

        let (code, body) = match resp {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("{e} [log: {}]", log_txt.chars().take(800).collect::<String>());
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };
        if code != 200 {
            let msg = format!("weaviate GET /v1/schema HTTP {code}: {}", body.trim());
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }

        let parsed: serde_json::Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("bad /v1/schema JSON: {e} ({body})");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };
        let mut entries = BTreeMap::new();
        if let Some(classes) = parsed.get("classes").and_then(|c| c.as_array()) {
            for cls in classes {
                if let (Some(name), Some(desc)) = (
                    cls.get("class").and_then(|x| x.as_str()),
                    cls.get("description").and_then(|x| x.as_str()),
                ) {
                    if let Some(k) = key_from_class_name(name) {
                        entries.insert(k, desc.to_string());
                    }
                }
            }
        }
        VerifyOutput {
            integrity_ok: true,
            integrity_output: format!("ok (weaviate-v1.41.3 recovered {} schema classes)", entries.len()),
            entries,
            error: None,
        }
    }
}

fn main() {
    run_adapter::<WeaviateAdapter>();
}
