//! Nemesis GenericPack adapter for Meilisearch (`v1.60.2` unmodified Linux x86_64 release binary).
//!
//! Launches `/mnt/tools/bin/meilisearch` via bundled glibc loader (`/mnt/tools/lib/ld-linux-x86-64.so.2`)
//! on `127.0.0.1:7700`, indexes documents via `POST /indexes/movies/documents`, waits for each task
//! (`GET /tasks/<uid>` -> `status == "succeeded"`), invokes stable `POST /indexes/movies/compact`
//! (and/or `POST /tasks/compact`) at `compact_after_op`, and on `verify` restarts Meilisearch cleanly
//! and reads back all surviving documents via `GET /indexes/movies/documents?limit=1000`.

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

const MEILI_ADDR: &str = "127.0.0.1:7700";
const LD_LINUX: &str = "/mnt/tools/lib/ld-linux-x86-64.so.2";
const LIB_PATH: &str = "/mnt/tools/lib";
const MEILI_BIN: &str = "/mnt/tools/bin/meilisearch";

#[derive(Debug, Deserialize)]
#[serde(default)]
struct MeiliCfg {
    compact_after_op: u64,
    compact_tasks_after_op: u64,
    graceful_close_after_op: u64,
    sync_before_compact: bool,
    continue_after_compact_err: bool,
    sync_on_graceful_close: bool,
}

impl Default for MeiliCfg {
    fn default() -> Self {
        Self {
            compact_after_op: 4,
            compact_tasks_after_op: 0,
            graceful_close_after_op: 0,
            sync_before_compact: false,
            continue_after_compact_err: false,
            sync_on_graceful_close: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<MeiliCfg, String> {
    if raw.trim().is_empty() {
        return Ok(MeiliCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid meilisearch config JSON: {e}"))
}

fn http_req(method: &str, path: &str, body: &str, timeout: Duration) -> Result<(u16, String), String> {
    let sock: SocketAddr = MEILI_ADDR.parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&sock, timeout)
        .map_err(|e| format!("connect meilisearch failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = if body.is_empty() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {MEILI_ADDR}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {MEILI_ADDR}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("meilisearch http write failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("meilisearch http read failed: {e}"))?;
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from meilisearch".to_string());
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

fn spawn_meili(db_path: &Path, log_path: &Path) -> Result<Child, String> {
    fs::create_dir_all(db_path).map_err(|e| format!("mkdir {}: {e}", db_path.display()))?;
    let log_file =
        File::create(log_path).map_err(|e| format!("create {}: {e}", log_path.display()))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("clone log file: {e}"))?;
    let mut cmd = if Path::new(LD_LINUX).exists() {
        let mut c = Command::new(LD_LINUX);
        c.args(["--library-path", LIB_PATH, MEILI_BIN]);
        c
    } else {
        Command::new(MEILI_BIN)
    };
    cmd.args([
        "--db-path",
        db_path.to_str().unwrap_or("/mnt/data/meili_data"),
        "--http-addr",
        MEILI_ADDR,
        "--no-analytics",
        "--max-indexing-memory",
        "64MiB",
        "--max-indexing-threads",
        "1",
        "--log-level",
        "WARN",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::from(log_file))
    .stderr(Stdio::from(log_err))
    .spawn()
    .map_err(|e| format!("spawn meilisearch failed: {e}"))
}

fn wait_for_health(child: &mut Child, log_path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!(
                "meilisearch exited early with {st}: {}",
                log.chars().take(1500).collect::<String>()
            ));
        }
        if let Ok((200, body)) = http_req("GET", "/health", "", Duration::from_millis(500)) {
            if body.contains("available") {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(40));
    }
    let log = fs::read_to_string(log_path).unwrap_or_default();
    Err(format!(
        "timed out waiting for meilisearch /health: {}",
        log.chars().take(1500).collect::<String>()
    ))
}

fn wait_for_task(uid: u64, child: &mut Child, log_path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let path = format!("/tasks/{uid}");
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!(
                "meilisearch died during task {uid} with {st}: {}",
                log.chars().take(1500).collect::<String>()
            ));
        }
        let (code, body) = http_req("GET", &path, "", Duration::from_secs(5))?;
        if code != 200 {
            return Err(format!("GET {path} failed HTTP {code}: {body}"));
        }
        let val: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("bad task JSON: {e} ({body})"))?;
        match val.get("status").and_then(|s| s.as_str()) {
            Some("succeeded") => return Ok(()),
            Some("failed") => {
                let err_msg = val
                    .get("error")
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| body.clone());
                return Err(format!("task {uid} failed: {err_msg}"));
            }
            Some("canceled") => return Err(format!("task {uid} canceled")),
            _ => thread::sleep(Duration::from_millis(20)),
        }
    }
    Err(format!("timed out waiting for meilisearch task {uid}"))
}

fn stop_child(child: &mut Child) {
    stop_child_graceful(child, Duration::from_secs(5));
}

fn doc_id_for_key(key: &str) -> String {
    let clean: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "k_empty".to_string()
    } else {
        clean
    }
}

struct MeiliAdapter {
    cfg: MeiliCfg,
    db_path: PathBuf,
    log_path: PathBuf,
    child: Option<Child>,
}

impl NemesisAdapter for MeiliAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let db_path = data_dir.join("meili_data");
        let log_path = pid_temp_path("nemesis-meili-open", "log");
        let mut child = spawn_meili(&db_path, &log_path)?;
        if let Err(e) = wait_for_health(&mut child, &log_path) {
            stop_child(&mut child);
            return Err(e);
        }
        let info = format!(
            "meilisearch-v1.60.2 compact_op={} compact_tasks_op={}",
            cfg.compact_after_op, cfg.compact_tasks_after_op
        );
        Ok((
            Self {
                cfg,
                db_path,
                log_path,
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
            return Err("meilisearch-adapter does not support delete_key".to_string());
        }
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| "meilisearch already closed".to_string())?;
        let payload = serde_json::json!([{ "id": doc_id_for_key(key), "k": key, "v": value }]).to_string();
        let (code, body) = http_req("POST", "/indexes/movies/documents", &payload, Duration::from_secs(10))?;
        if code != 202 && code != 200 {
            return Err(format!("POST documents failed HTTP {code}: {body}"));
        }
        let val: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("bad enqueue JSON: {e} ({body})"))?;
        let uid = val
            .get("taskUid")
            .and_then(|u| u.as_u64())
            .ok_or_else(|| format!("missing taskUid in {body}"))?;
        wait_for_task(uid, child, &self.log_path)?;

        if self.cfg.compact_after_op > 0 && seq == self.cfg.compact_after_op {
            if self.cfg.sync_before_compact {
                sync_tree(&self.db_path);
            }
            let (ccode, cbody) = http_req("POST", "/indexes/movies/compact", "", Duration::from_secs(10))?;
            if ccode != 202 && ccode != 200 {
                return Err(format!("POST /indexes/movies/compact failed HTTP {ccode}: {cbody}"));
            }
            let cval: serde_json::Value =
                serde_json::from_str(&cbody).map_err(|e| format!("bad compact JSON: {e} ({cbody})"))?;
            let cuid = cval
                .get("taskUid")
                .and_then(|u| u.as_u64())
                .ok_or_else(|| format!("missing taskUid in {cbody}"))?;
            if let Err(e) = wait_for_task(cuid, child, &self.log_path) {
                if !self.cfg.continue_after_compact_err {
                    return Err(e);
                }
            }
        }

        if self.cfg.compact_tasks_after_op > 0 && seq == self.cfg.compact_tasks_after_op {
            let (ecode, ebody) = http_req(
                "PATCH",
                "/experimental-features",
                r#"{"taskQueueCompactionRoute":true}"#,
                Duration::from_secs(10),
            )?;
            if ecode != 200 {
                return Err(format!(
                    "PATCH /experimental-features failed HTTP {ecode}: {ebody}"
                ));
            }
            if self.cfg.sync_before_compact {
                sync_tree(&self.db_path);
            }
            let (tcode, tbody) = http_req("POST", "/tasks/compact", "", Duration::from_secs(15))?;
            if tcode != 200 {
                return Err(format!("POST /tasks/compact failed HTTP {tcode}: {tbody}"));
            }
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
        }
    }

    fn verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
        let _cfg = match parse_cfg(config_json) {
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
        let db_path = data_dir.join("meili_data");
        if !db_path.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no meili_data yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }
        let log_path = pid_temp_path("nemesis-meili-verify", "log");
        let mut child = match spawn_meili(&db_path, &log_path) {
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
        if let Err(e) = wait_for_health(&mut child, &log_path) {
            stop_child(&mut child);
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: e.clone(),
                entries: BTreeMap::new(),
                error: Some(e),
            };
        }

        let mut entries = BTreeMap::new();
        let page_limit: usize = 1000;
        let mut offset: usize = 0;
        loop {
            let path = format!("/indexes/movies/documents?limit={page_limit}&offset={offset}");
            let resp = http_req("GET", &path, "", Duration::from_secs(10));
            let (code, body) = match resp {
                Ok(v) => v,
                Err(e) => {
                    let log_txt = fs::read_to_string(&log_path).unwrap_or_default();
                    stop_child(&mut child);
                    let msg = format!("{e} [log: {}]", log_txt.trim());
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: BTreeMap::new(),
                        error: Some(msg),
                    };
                }
            };
            if code != 200 {
                let log_txt = fs::read_to_string(&log_path).unwrap_or_default();
                stop_child(&mut child);
                let msg = format!(
                    "meilisearch GET documents HTTP {code}: {} [log: {}]",
                    body.trim(),
                    log_txt.trim()
                );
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
                    stop_child(&mut child);
                    let msg = format!("bad documents JSON: {e} ({body})");
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: BTreeMap::new(),
                        error: Some(msg),
                    };
                }
            };
            let arr = parsed
                .get("results")
                .and_then(|r| r.as_array())
                .cloned()
                .unwrap_or_default();
            let count = arr.len();
            for doc in &arr {
                if let (Some(k), Some(v)) = (
                    doc.get("k").and_then(|x| x.as_str()),
                    doc.get("v").and_then(|x| x.as_str()),
                ) {
                    entries.insert(k.to_string(), v.to_string());
                }
            }
            if count < page_limit {
                break;
            }
            offset += count;
        }
        stop_child(&mut child);
        VerifyOutput {
            integrity_ok: true,
            integrity_output: format!("ok (meilisearch-v1.60.2 recovered {} docs)", entries.len()),
            entries,
            error: None,
        }
    }
}

fn main() {
    run_adapter::<MeiliAdapter>();
}
