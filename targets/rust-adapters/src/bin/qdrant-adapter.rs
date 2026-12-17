//! Nemesis GenericPack adapter for Qdrant (`v1.20.4` static musl binary).
//!
//! Launches `/mnt/tools/bin/qdrant` on `127.0.0.1:6333`, creates a compact 4D collection
//! configured to aggressively trigger WAL flush + segment optimization (`indexing_threshold`,
//! `wal_capacity_mb: 1`, optional `io_uring` payload storage), executes `?wait=true` upserts
//! and deletes over HTTP/1.1, and on `verify` restarts `qdrant` cleanly and scrolls back all
//! surviving points to verify durability and crash-recovery integrity.

use nemesis_hunt_adapters::{pid_temp_path, run_adapter, NemesisAdapter, VerifyOutput};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct QdrantCfg {
    wal_capacity_mb: u64,
    indexing_threshold: u64,
    flush_interval_sec: u64,
    on_disk_payload: bool,
    on_disk_vectors: bool,
    payload_index: bool,
    io_uring: bool,
    retry_on_err: bool,
    batch_ops_per_step: usize,
    sleep_after_op_ms: u64,
}

impl Default for QdrantCfg {
    fn default() -> Self {
        Self {
            wal_capacity_mb: 1,
            indexing_threshold: 4,
            flush_interval_sec: 1,
            on_disk_payload: true,
            on_disk_vectors: false,
            payload_index: true,
            io_uring: false,
            retry_on_err: false,
            batch_ops_per_step: 1,
            sleep_after_op_ms: 0,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<QdrantCfg, String> {
    if raw.trim().is_empty() {
        return Ok(QdrantCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid qdrant config JSON: {e}"))
}

fn write_qdrant_config(data_dir: &Path, cfg: &QdrantCfg) -> Result<PathBuf, String> {
    let storage_dir = data_dir.join("qdrant_storage");
    let snapshots_dir = data_dir.join("qdrant_snapshots");
    fs::create_dir_all(&storage_dir).map_err(|e| format!("mkdir storage failed: {e}"))?;
    fs::create_dir_all(&snapshots_dir).map_err(|e| format!("mkdir snapshots failed: {e}"))?;
    let cfg_path = pid_temp_path("nemesis-qdrant-config", "yaml");
    let yaml = [
        "log_level: WARN".to_string(),
        "storage:".to_string(),
        format!("  storage_path: {}", storage_dir.display()),
        format!("  snapshots_path: {}", snapshots_dir.display()),
        format!("  on_disk_payload: {}", cfg.on_disk_payload),
        "  wal:".to_string(),
        format!("    wal_capacity_mb: {}", cfg.wal_capacity_mb.max(1)),
        "    wal_segments_ahead: 0".to_string(),
        "  performance:".to_string(),
        "    max_search_threads: 1".to_string(),
        "    max_optimization_threads: 1".to_string(),
        format!("    async_scorer: {}", cfg.io_uring),
        "  optimizers:".to_string(),
        "    default_segment_number: 2".to_string(),
        format!("    indexing_threshold_kb: {}", cfg.indexing_threshold),
        format!("    flush_interval_sec: {}", cfg.flush_interval_sec),
        "service:".to_string(),
        "  host: 127.0.0.1".to_string(),
        "  http_port: 6333".to_string(),
        "  grpc_port: null".to_string(),
        "  enable_tls: false".to_string(),
        "telemetry_disabled: true".to_string(),
    ]
    .join("\n")
        + "\n";
    fs::write(&cfg_path, yaml).map_err(|e| format!("write qdrant config failed: {e}"))?;
    Ok(cfg_path)
}

fn http_req(method: &str, path: &str, body: &str, timeout: Duration) -> Result<(u16, String), String> {
    let sock: SocketAddr = "127.0.0.1:6333".parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&sock, timeout)
        .map_err(|e| format!("connect qdrant failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:6333\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("http write failed: {e}"))?;

    let mut raw = Vec::with_capacity(2048);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("http read failed: {e}"))?;
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from qdrant".to_string());
    };
    let hdr = String::from_utf8_lossy(&raw[..pos]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad HTTP status line: {hdr:?}"))?;
    let mut is_chunked = false;
    for line in hdr.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    let body_raw = &raw[pos + 4..];
    let body_bytes = if is_chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body_bytes).to_string()))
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
        let sz = usize::from_str_radix(sz_s, 16).map_err(|_| format!("bad chunk size {sz_s:?}"))?;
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

fn read_tail(p: &Path) -> String {
    let b = fs::read(p).unwrap_or_default();
    let s = if b.len() > 2048 { &b[b.len() - 2048..] } else { &b[..] };
    String::from_utf8_lossy(s).trim().to_string()
}

struct QdrantProc {
    child: Child,
    log_path: PathBuf,
}

impl QdrantProc {
    fn start(cfg_path: &Path) -> Result<Self, String> {
        let log_path = pid_temp_path("nemesis-qdrant", "log");
        let log_f = File::create(&log_path).map_err(|e| format!("create qdrant log failed: {e}"))?;
        let log_f2 = log_f.try_clone().map_err(|e| format!("clone log fd failed: {e}"))?;

        let mut child = Command::new("/mnt/tools/bin/qdrant")
            .args(["--config-path"])
            .arg(cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_f2))
            .stderr(Stdio::from(log_f))
            .spawn()
            .map_err(|e| format!("spawn qdrant failed: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!(
                    "qdrant exited during startup ({st}): {}",
                    read_tail(&log_path)
                ));
            }
            if let Ok((200, _)) = http_req("GET", "/readyz", "", Duration::from_millis(400)) {
                return Ok(Self { child, log_path });
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "qdrant timed out waiting for /readyz: {}",
                    read_tail(&log_path)
                ));
            }
            thread::sleep(Duration::from_millis(40));
        }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for QdrantProc {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Deterministic numeric Qdrant point ID derived from key string (`k0001` -> `1`, else FNV-1a).
fn key_to_point_id(key: &str) -> u64 {
    if let Some(rest) = key.strip_prefix('k') {
        if let Ok(n) = rest.parse::<u64>() {
            if n > 0 {
                return n;
            }
        }
    }
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in key.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h.max(1)
}

struct QdrantAdapter {
    proc: QdrantProc,
    cfg: QdrantCfg,
}

impl NemesisAdapter for QdrantAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let cfg_path = write_qdrant_config(data_dir, &cfg)?;
        let proc = QdrantProc::start(&cfg_path)?;

        // Create collection `kv` (4D cosine vectors, optionally on_disk)
        let create_body = serde_json::json!({
            "vectors": {
                "size": 4,
                "distance": "Cosine",
                "on_disk": cfg.on_disk_vectors
            },
            "on_disk_payload": cfg.on_disk_payload,
            "optimizers_config": {
                "indexing_threshold": cfg.indexing_threshold,
                "flush_interval_sec": cfg.flush_interval_sec
            }
        })
        .to_string();
        let (st, body) = http_req("PUT", "/collections/kv", &create_body, Duration::from_secs(6))?;
        if !(200..=299).contains(&st) {
            return Err(format!("create collection kv failed ({st}): {body}"));
        }
        if cfg.payload_index {
            let idx_body = r#"{"field_name":"k","field_schema":"keyword"}"#;
            let (ist, ibody) = http_req(
                "PUT",
                "/collections/kv/index?wait=true",
                idx_body,
                Duration::from_secs(6),
            )?;
            if !(200..=299).contains(&ist) {
                return Err(format!("create payload index failed ({ist}): {ibody}"));
            }
        }
        let info = format!(
            "qdrant-v1.20.4 on_disk_payload={} on_disk_vec={} io_uring={} idx_thresh={}",
            cfg.on_disk_payload, cfg.on_disk_vectors, cfg.io_uring, cfg.indexing_threshold
        );
        Ok((Self { proc, cfg }, info))
    }

    fn put(&mut self, seq: u64, key: &str, value: &str, delete_key: Option<&str>) -> Result<(), String> {
        if delete_key.is_some() {
            return Err("qdrant-adapter does not support atomic put+delete in a single HTTP op (omit --mix-deletes)".to_string());
        }
        if let Ok(Some(st)) = self.proc.child.try_wait() {
            return Err(format!(
                "qdrant exited mid-workload ({st}): {}",
                read_tail(&self.proc.log_path)
            ));
        }
        let pid = key_to_point_id(key);
        let f1 = ((seq % 97) as f64 + 1.0) / 100.0;
        let f2 = ((pid % 89) as f64 + 1.0) / 100.0;
        let (method, path, payload_body) = if self.cfg.batch_ops_per_step > 1 {
            let mut ops = Vec::with_capacity(self.cfg.batch_ops_per_step);
            for _ in 0..self.cfg.batch_ops_per_step {
                ops.push(serde_json::json!({
                    "upsert": {
                        "points": [{
                            "id": pid,
                            "vector": [f1, f2, 0.5, 0.25],
                            "payload": { "k": key, "v": value }
                        }]
                    }
                }));
            }
            (
                "POST",
                "/collections/kv/points/batch?wait=true",
                serde_json::json!({ "operations": ops }).to_string(),
            )
        } else {
            let upsert = serde_json::json!({
                "points": [{
                    "id": pid,
                    "vector": [f1, f2, 0.5, 0.25],
                    "payload": { "k": key, "v": value }
                }]
            })
            .to_string();
            ("PUT", "/collections/kv/points?wait=true", upsert)
        };
        let (mut st, mut body) = http_req(method, path, &payload_body, Duration::from_secs(10))?;
        if !(200..=299).contains(&st) && self.cfg.retry_on_err {
            thread::sleep(Duration::from_millis(50));
            let (st2, body2) = http_req(method, path, &payload_body, Duration::from_secs(10))?;
            st = st2;
            body = body2;
        }
        if !(200..=299).contains(&st) {
            return Err(format!("seq={seq} qdrant upsert failed ({st}): {body}"));
        }
        if self.cfg.sleep_after_op_ms > 0 {
            thread::sleep(Duration::from_millis(self.cfg.sleep_after_op_ms));
        }
        // Periodically exercise vector search live (on-disk vectors + HNSW + io_uring async_scorer).
        if seq.is_multiple_of(4) {
            let search = serde_json::json!({
                "vector": [f1, f2, 0.5, 0.25],
                "limit": 3,
                "with_payload": true
            })
            .to_string();
            let (sst, sbody) = http_req(
                "POST",
                "/collections/kv/points/search",
                &search,
                Duration::from_secs(6),
            )?;
            if !(200..=299).contains(&sst) {
                return Err(format!("seq={seq} qdrant search failed ({sst}): {sbody}"));
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        self.proc.stop();
    }

    fn verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
        run_verify(data_dir, config_json)
    }
}

fn verify_err(msg: String) -> VerifyOutput {
    VerifyOutput {
        integrity_ok: false,
        integrity_output: msg.clone(),
        entries: BTreeMap::new(),
        error: Some(msg),
    }
}

fn verify_ok(msg: String, entries: BTreeMap<String, String>) -> VerifyOutput {
    VerifyOutput {
        integrity_ok: true,
        integrity_output: msg,
        entries,
        error: None,
    }
}

fn run_verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
    let cfg = match parse_cfg(config_json) {
        Ok(c) => c,
        Err(e) => return verify_err(e),
    };
    let storage_dir = data_dir.join("qdrant_storage");
    if !storage_dir.exists() {
        return verify_ok("ok (no qdrant_storage yet)".to_string(), BTreeMap::new());
    }
    let cfg_path = match write_qdrant_config(data_dir, &cfg) {
        Ok(p) => p,
        Err(e) => return verify_err(e),
    };
    let mut proc = match QdrantProc::start(&cfg_path) {
        Ok(p) => p,
        Err(e) => return verify_err(e),
    };

    // Check if `kv` collection exists after recovery.
    let (cst, cbody) = match http_req("GET", "/collections/kv", "", Duration::from_secs(6)) {
        Ok(r) => r,
        Err(e) => {
            proc.stop();
            return verify_err(format!("GET /collections/kv failed: {e}"));
        }
    };
    if cst == 404 {
        proc.stop();
        return verify_ok("ok (collection kv not yet created)".to_string(), BTreeMap::new());
    }
    if !(200..=299).contains(&cst) {
        proc.stop();
        return verify_err(format!("GET /collections/kv error ({cst}): {cbody}"));
    }

    let mut entries = BTreeMap::new();
    let mut offset: Option<serde_json::Value> = None;
    for _page in 0..1000 {
        let scroll_body = match &offset {
            Some(off) => serde_json::json!({
                "limit": 256,
                "offset": off,
                "with_payload": true,
                "with_vector": true
            })
            .to_string(),
            None => r#"{"limit":256,"with_payload":true,"with_vector":true}"#.to_string(),
        };
        let (sst, sbody) = match http_req(
            "POST",
            "/collections/kv/points/scroll",
            &scroll_body,
            Duration::from_secs(6),
        ) {
            Ok(r) => r,
            Err(e) => {
                proc.stop();
                return verify_err(format!("scroll points failed: {e}"));
            }
        };
        if !(200..=299).contains(&sst) {
            proc.stop();
            return verify_err(format!("scroll error ({sst}): {sbody}"));
        }
        let parsed: serde_json::Value = match serde_json::from_str(&sbody) {
            Ok(v) => v,
            Err(e) => {
                proc.stop();
                return verify_err(format!("invalid scroll JSON ({e}): {sbody}"));
            }
        };
        let result = match parsed.get("result") {
            Some(r) => r,
            None => {
                proc.stop();
                return verify_err(format!("missing result in scroll: {sbody}"));
            }
        };
        let points = match result.get("points").and_then(|p| p.as_array()) {
            Some(a) => a,
            None => {
                proc.stop();
                return verify_err(format!("missing result.points in scroll: {sbody}"));
            }
        };
        for pt in points {
            let Some(vec_arr) = pt.get("vector").and_then(|v| v.as_array()) else {
                proc.stop();
                return verify_err(format!("point missing vector after recovery: {pt}"));
            };
            if vec_arr.len() != 4
                || !vec_arr
                    .iter()
                    .all(|x| x.as_f64().is_some_and(|f| f.is_finite()))
            {
                proc.stop();
                return verify_err(format!("corrupt 4D vector after recovery: {pt}"));
            }
            let Some(payload) = pt.get("payload") else {
                proc.stop();
                return verify_err(format!("point missing payload after recovery: {pt}"));
            };
            let Some(k) = payload.get("k").and_then(|x| x.as_str()) else {
                proc.stop();
                return verify_err(format!("point missing payload.k: {pt}"));
            };
            let Some(v) = payload.get("v").and_then(|x| x.as_str()) else {
                proc.stop();
                return verify_err(format!("point missing payload.v: {pt}"));
            };
            if entries.insert(k.to_string(), v.to_string()).is_some() {
                proc.stop();
                return verify_err(format!("duplicate key {k:?} returned by qdrant scroll"));
            }
        }
        match result.get("next_page_offset") {
            Some(v) if !v.is_null() => offset = Some(v.clone()),
            _ => break,
        }
    }

    // Exercise post-recovery vector search (HNSW + on-disk vectors + io_uring async_scorer).
    if !entries.is_empty() {
        let search_body = r#"{"vector":[0.5,0.5,0.5,0.25],"limit":5,"with_payload":true,"with_vector":true}"#;
        let (st, sbody) = match http_req(
            "POST",
            "/collections/kv/points/search",
            search_body,
            Duration::from_secs(6),
        ) {
            Ok(r) => r,
            Err(e) => {
                proc.stop();
                return verify_err(format!("post-recovery vector search failed: {e}"));
            }
        };
        if !(200..=299).contains(&st) {
            proc.stop();
            return verify_err(format!("post-recovery vector search HTTP {st}: {sbody}"));
        }
        let parsed: serde_json::Value = match serde_json::from_str(&sbody) {
            Ok(v) => v,
            Err(e) => {
                proc.stop();
                return verify_err(format!("invalid search JSON ({e}): {sbody}"));
            }
        };
        let hits = parsed
            .get("result")
            .and_then(|r| r.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if hits == 0 {
            proc.stop();
            return verify_err(format!(
                "post-recovery vector search returned 0 hits despite {} recovered points",
                entries.len()
            ));
        }
    }

    let log_path = proc.log_path.clone();
    proc.stop();

    if let Ok(log_txt) = fs::read_to_string(&log_path) {
        let lower = log_txt.to_ascii_lowercase();
        for needle in ["corrupt", "panic", "failed to recover", "wal error"] {
            if lower.contains(needle) {
                return verify_err(format!(
                    "qdrant recovery log flagged {needle:?}: {}",
                    read_tail(&log_path)
                ));
            }
        }
    }

    verify_ok(
        format!(
            "ok (qdrant-v1.20.4 recovered {} points + vectors + search)",
            entries.len()
        ),
        entries,
    )
}

fn main() {
    run_adapter::<QdrantAdapter>();
}
