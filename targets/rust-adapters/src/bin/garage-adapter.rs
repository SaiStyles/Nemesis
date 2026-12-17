//! Nemesis GenericPack adapter for Garage (`v2.6.0` static musl S3 object store).
//!
//! Runs `/mnt/tools/bin/garage server` with `metadata_fsync = true`, `data_fsync = true`,
//! `replication_factor = 1`, and `db_engine = "lmdb"` (configurable).
//!
//! Workflow:
//!   - `open`: starts `garage server`, initializes cluster layout v1, creates bucket `nemesis`
//!     and deterministic access key, optionally syncs the bootstrap directory if configured,
//!     and accepts NDJSON `put` ops written via real AWS SigV4 S3 `PUT /nemesis/<key>`.
//!     At `layout_update_at_op` (default `5`), stages and applies a routine layout v2 update
//!     (`garage layout assign` + `garage layout apply --version 2`) before putting the object,
//!     exercising `Persister::save_async` (`src/util/persister.rs:79-86`) on `cluster_layout`.
//!   - `verify`: restarts `garage server` cleanly on `/mnt/data`, lists and reads back every
//!     surviving object in bucket `nemesis` via AWS SigV4 S3 `GET`, and reports any layout
//!     reset or HTTP 500 error.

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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GARAGE_BIN: &str = "/mnt/tools/bin/garage";
const S3_ADDR: &str = "127.0.0.1:3900";
const RPC_ADDR: &str = "127.0.0.1:3901";
const ADMIN_ADDR: &str = "127.0.0.1:3903";
const BUCKET: &str = "nemesis";
const REGION: &str = "garage";
const ACCESS_KEY: &str = "GK000000000000000000000001";
const SECRET_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const RPC_SECRET: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[derive(Debug, Deserialize)]
#[serde(default)]
struct GarageCfg {
    db_engine: String,
    metadata_fsync: bool,
    data_fsync: bool,
    layout_update_at_op: u64,
    layout_v2_tag_bytes: usize,
    sync_after_bootstrap: bool,
    graceful_close_after_op: u64,
}

impl Default for GarageCfg {
    fn default() -> Self {
        Self {
            db_engine: "lmdb".to_string(),
            metadata_fsync: true,
            data_fsync: true,
            layout_update_at_op: 5,
            layout_v2_tag_bytes: 0,
            sync_after_bootstrap: false,
            graceful_close_after_op: 0,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<GarageCfg, String> {
    if raw.trim().is_empty() {
        return Ok(GarageCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid garage config JSON: {e}"))
}

// --- Pure-Rust RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256 for AWS SigV4 ---

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Returns `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC using Howard Hinnant's civil-from-days algorithm.
fn utc_sigv4_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

fn s3_request(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let (date_stamp, amz_date) = utc_sigv4_timestamps();
    let payload_hash = hex_lower(&sha256(body));
    let canonical_headers = format!(
        "host:{S3_ADDR}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{REGION}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_lower(&sha256(canonical_request.as_bytes()))
    );

    let k_date = hmac_sha256(format!("AWS4{SECRET_KEY}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, REGION.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let req_target = if canonical_query.is_empty() {
        canonical_uri.to_string()
    } else {
        format!("{canonical_uri}?{canonical_query}")
    };
    let head = format!(
        "{method} {req_target} HTTP/1.1\r\nHost: {S3_ADDR}\r\nAuthorization: {auth}\r\nx-amz-content-sha256: {payload_hash}\r\nx-amz-date: {amz_date}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let sock: SocketAddr = S3_ADDR.parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&sock, timeout)
        .map_err(|e| format!("connect garage S3 failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("S3 write failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("S3 read failed: {e}"))?;
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from garage S3".to_string());
    };
    let hdr = String::from_utf8_lossy(&raw[..pos]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("bad S3 status line: {hdr}"))?;
    let body_raw = &raw[pos + 4..];
    let resp_body = if header_is_chunked(&hdr) {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, resp_body))
}

fn write_garage_config(data_dir: &Path, cfg: &GarageCfg) -> Result<PathBuf, String> {
    let meta_dir = data_dir.join("garage_meta");
    let obj_dir = data_dir.join("garage_data");
    fs::create_dir_all(&meta_dir).map_err(|e| format!("mkdir garage_meta failed: {e}"))?;
    fs::create_dir_all(&obj_dir).map_err(|e| format!("mkdir garage_data failed: {e}"))?;
    let cfg_path = pid_temp_path("nemesis-garage", "toml");
    let toml = format!(
        "metadata_dir = \"{meta}\"\n\
         data_dir = \"{data}\"\n\
         db_engine = \"{engine}\"\n\
         metadata_fsync = {meta_fsync}\n\
         data_fsync = {data_fsync}\n\
         replication_factor = 1\n\
         rpc_bind_addr = \"{RPC_ADDR}\"\n\
         rpc_public_addr = \"{RPC_ADDR}\"\n\
         rpc_secret = \"{RPC_SECRET}\"\n\n\
         [s3_api]\n\
         s3_region = \"{REGION}\"\n\
         api_bind_addr = \"{S3_ADDR}\"\n\
         root_domain = \".s3.garage.localhost\"\n\n\
         [admin]\n\
         api_bind_addr = \"{ADMIN_ADDR}\"\n\
         admin_token = \"nemesis-admin-token\"\n",
        meta = meta_dir.display(),
        data = obj_dir.display(),
        engine = cfg.db_engine,
        meta_fsync = cfg.metadata_fsync,
        data_fsync = cfg.data_fsync,
    );
    fs::write(&cfg_path, toml).map_err(|e| format!("write garage.toml failed: {e}"))?;
    Ok(cfg_path)
}

fn spawn_garage(cfg_path: &Path, log_path: &Path) -> Result<Child, String> {
    let log_file =
        File::create(log_path).map_err(|e| format!("create {}: {e}", log_path.display()))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("clone log file: {e}"))?;
    Command::new(GARAGE_BIN)
        .args(["-c", cfg_path.to_str().unwrap_or("/tmp/nemesis-garage.toml"), "server"])
        .env("RUST_LOG", "garage=info")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn {GARAGE_BIN} server failed: {e}"))
}

fn run_garage_cli(cfg_path: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(GARAGE_BIN)
        .arg("-c")
        .arg(cfg_path)
        .args(args)
        .output()
        .map_err(|e| format!("run garage {:?} failed: {e}", args))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!(
            "garage {:?} exited {:?}: {} {}",
            args,
            out.status.code(),
            stderr.trim(),
            stdout.trim()
        ));
    }
    Ok(stdout)
}

fn wait_for_garage(cfg_path: &Path, child: &mut Child, log_path: &Path) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!(
                "garage exited early with {st}: {}",
                log.chars().take(1200).collect::<String>()
            ));
        }
        if let Ok(out) = run_garage_cli(cfg_path, &["node", "id", "-q"]) {
            let id = out.trim().split('@').next().unwrap_or("").trim().to_string();
            let s3_sock: SocketAddr = S3_ADDR.parse().unwrap();
            if id.len() >= 16 && TcpStream::connect_timeout(&s3_sock, Duration::from_millis(200)).is_ok() {
                return Ok(id);
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    let log = fs::read_to_string(log_path).unwrap_or_default();
    Err(format!(
        "timed out waiting for garage server: {}",
        log.chars().take(1200).collect::<String>()
    ))
}

fn stop_child(child: &mut Child) {
    stop_child_graceful(child, Duration::from_secs(5));
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_xml_keys(xml: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Key>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</Key>") else {
            break;
        };
        keys.push(unescape_xml(&after[..end]));
        rest = &after[end + 6..];
    }
    keys
}

fn parse_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(unescape_xml(&xml[start..start + end]))
}

fn pct_encode_query_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

struct GarageAdapter {
    cfg: GarageCfg,
    cfg_path: PathBuf,
    node_id: String,
    child: Option<Child>,
    layout_updated: bool,
}

impl NemesisAdapter for GarageAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let cfg_path = write_garage_config(data_dir, &cfg)?;
        let log_path = pid_temp_path("nemesis-garage-open", "log");
        let mut child = spawn_garage(&cfg_path, &log_path)?;
        let node_id = match wait_for_garage(&cfg_path, &mut child, &log_path) {
            Ok(id) => id,
            Err(e) => {
                stop_child(&mut child);
                return Err(e);
            }
        };

        // Initialize cluster layout v1, bucket, and S3 access key cleanly.
        let init_res = (|| -> Result<(), String> {
            run_garage_cli(&cfg_path, &["layout", "assign", "-z", "dc1", "-c", "100M", &node_id])?;
            run_garage_cli(&cfg_path, &["layout", "apply", "--version", "1"])?;
            run_garage_cli(&cfg_path, &["bucket", "create", BUCKET])?;
            run_garage_cli(
                &cfg_path,
                &["key", "import", "--yes", "-n", "nemesis", ACCESS_KEY, SECRET_KEY],
            )?;
            run_garage_cli(
                &cfg_path,
                &[
                    "bucket",
                    "allow",
                    "--read",
                    "--write",
                    "--owner",
                    BUCKET,
                    "--key",
                    ACCESS_KEY,
                ],
            )?;
            if cfg.sync_after_bootstrap {
                sync_tree(&data_dir.join("garage_meta"));
                sync_tree(&data_dir.join("garage_data"));
            }
            Ok(())
        })();
        if let Err(e) = init_res {
            stop_child(&mut child);
            return Err(e);
        }

        let info = format!(
            "garage-v2.6.0 engine={} meta_fsync={} data_fsync={} layout_update_op={}",
            cfg.db_engine, cfg.metadata_fsync, cfg.data_fsync, cfg.layout_update_at_op
        );
        Ok((
            Self {
                cfg,
                cfg_path,
                node_id,
                child: Some(child),
                layout_updated: false,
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
            return Err("garage-adapter does not support delete_key".to_string());
        }

        if self.cfg.layout_update_at_op > 0 && seq == self.cfg.layout_update_at_op && !self.layout_updated {
            // Routine operator layout update -> triggers Persister::save on cluster_layout!
            let tag_str = if self.cfg.layout_v2_tag_bytes > 0 {
                let n = self.cfg.layout_v2_tag_bytes;
                let mut s = String::with_capacity(n + 16);
                let mut idx = 0usize;
                while s.len() < n {
                    if !s.is_empty() {
                        s.push(',');
                    }
                    use std::fmt::Write as _;
                    let _ = write!(s, "rack{:04}-ssd-zone-node-tag", idx);
                    idx += 1;
                }
                Some(s)
            } else {
                None
            };
            if let Some(ref tags) = tag_str {
                run_garage_cli(
                    &self.cfg_path,
                    &["layout", "assign", &self.node_id, "-z", "dc1", "-c", "200M", "-t", tags],
                )?;
            } else {
                run_garage_cli(
                    &self.cfg_path,
                    &["layout", "assign", &self.node_id, "-z", "dc1", "-c", "200M"],
                )?;
            }
            run_garage_cli(&self.cfg_path, &["layout", "apply", "--version", "2"])?;
            self.layout_updated = true;
        }

        let (st, body) = s3_request(
            "PUT",
            &format!("/{BUCKET}/{key}"),
            "",
            value.as_bytes(),
            Duration::from_secs(10),
        )?;
        if st != 200 {
            return Err(format!(
                "S3 PUT {key} failed HTTP {st}: {}",
                String::from_utf8_lossy(&body)
            ));
        }

        if self.cfg.graceful_close_after_op > 0 && seq == self.cfg.graceful_close_after_op {
            if let Some(mut c) = self.child.take() {
                stop_child(&mut c);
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
        let meta_dir = data_dir.join("garage_meta");
        if !meta_dir.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no garage_meta yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let cfg_path = match write_garage_config(data_dir, &cfg) {
            Ok(p) => p,
            Err(e) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };
        let log_path = pid_temp_path("nemesis-garage-verify", "log");
        let mut child = match spawn_garage(&cfg_path, &log_path) {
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
        if let Err(e) = wait_for_garage(&cfg_path, &mut child, &log_path) {
            stop_child(&mut child);
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: e.clone(),
                entries: BTreeMap::new(),
                error: Some(e),
            };
        }

        let layout_txt = run_garage_cli(&cfg_path, &["layout", "show"]).unwrap_or_default();
        let cl_size = fs::metadata(meta_dir.join("cluster_layout"))
            .map(|m| m.len())
            .unwrap_or(0);

        // List all objects in bucket `nemesis` via real S3 ListObjectsV2 (paginated).
        let mut keys = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let query = match &continuation {
                Some(tok) => format!("continuation-token={}&list-type=2", pct_encode_query_val(tok)),
                None => "list-type=2".to_string(),
            };
            let (st, list_body) = match s3_request("GET", &format!("/{BUCKET}"), &query, b"", Duration::from_secs(10)) {
                Ok(v) => v,
                Err(e) => {
                    stop_child(&mut child);
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: e.clone(),
                        entries: BTreeMap::new(),
                        error: Some(e),
                    };
                }
            };
            if st != 200 {
                let body_str = String::from_utf8_lossy(&list_body).into_owned();
                let log_snip: String = fs::read_to_string(&log_path)
                    .unwrap_or_default()
                    .lines()
                    .filter(|l| {
                        l.contains("cluster_layout")
                            || l.contains("No valid previous")
                            || l.contains("Unable to decode")
                            || l.contains("ERROR")
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                stop_child(&mut child);
                let msg = format!(
                    "garage S3 ListObjectsV2 HTTP {st} (cluster_layout={cl_size}B): {} [log: {}] [layout: {}]",
                    body_str.trim(),
                    log_snip,
                    layout_txt.lines().take(4).collect::<Vec<_>>().join(" / ")
                );
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
            let xml = String::from_utf8_lossy(&list_body);
            keys.extend(parse_xml_keys(&xml));
            let truncated = parse_xml_tag(&xml, "IsTruncated")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if truncated {
                continuation = parse_xml_tag(&xml, "NextContinuationToken");
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        let mut entries = BTreeMap::new();
        for key in keys {
            match s3_request("GET", &format!("/{BUCKET}/{key}"), "", b"", Duration::from_secs(10)) {
                Ok((200, val)) => {
                    entries.insert(key, String::from_utf8_lossy(&val).into_owned());
                }
                Ok((code, body)) => {
                    stop_child(&mut child);
                    let msg = format!(
                        "garage S3 GET {key} failed HTTP {code}: {}",
                        String::from_utf8_lossy(&body)
                    );
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries,
                        error: Some(msg),
                    };
                }
                Err(e) => {
                    stop_child(&mut child);
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: e.clone(),
                        entries,
                        error: Some(e),
                    };
                }
            }
        }

        stop_child(&mut child);
        VerifyOutput {
            integrity_ok: true,
            integrity_output: format!(
                "ok (garage-v2.6.0 recovered {} S3 objects, cluster_layout={}B)",
                entries.len(),
                cl_size
            ),
            entries,
            error: None,
        }
    }
}

fn main() {
    run_adapter::<GarageAdapter>();
}
