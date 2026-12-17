use nemesis_hunt_adapters::{run_adapter, NemesisAdapter, VerifyOutput};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct LitestreamConfig {
    /// "once" (calls `litestream replicate -once`) or "daemon" (runs daemon + `litestream sync`)
    mode: String,
    snapshot_every: u64,
    enforce_retention: bool,
    bootstrap_durable: bool,
    verify_resume: bool,
}

impl Default for LitestreamConfig {
    fn default() -> Self {
        Self {
            mode: "once".to_string(),
            snapshot_every: 3,
            enforce_retention: true,
            bootstrap_durable: false,
            verify_resume: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<LitestreamConfig, String> {
    let cfg: LitestreamConfig = if raw.trim().is_empty() {
        LitestreamConfig::default()
    } else {
        serde_json::from_str(raw).map_err(|e| format!("invalid litestream config JSON: {e}"))?
    };
    match cfg.mode.as_str() {
        "once" | "daemon" => Ok(cfg),
        other => Err(format!(
            "invalid litestream mode {other:?} (expected once|daemon)"
        )),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", b.len()));
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for chunk in b.as_chunks::<2>().0 {
        let hi = nibble(chunk[0])?;
        let lo = nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("bad hex byte 0x{c:02x}")),
    }
}

fn run_sqlite(db_path: &Path, sql: &str) -> Result<String, String> {
    let mut child = Command::new("/usr/bin/sqlite3")
        .arg("-batch")
        .arg(db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn sqlite3 failed: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql.as_bytes())
            .map_err(|e| format!("sqlite3 stdin write failed: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("sqlite3 wait failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sqlite3 failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn write_litestream_yml(db_path: &Path, replica_dir: &Path, sock_path: &Path) -> Result<PathBuf, String> {
    let cfg_path = PathBuf::from("/tmp/nemesis-litestream.yml");
    let content = format!(
        "socket:\n  enabled: true\n  path: {}\ndbs:\n  - path: {}\n    replica:\n      type: file\n      path: {}\n      sync-interval: 50ms\n",
        sock_path.display(),
        db_path.display(),
        replica_dir.display()
    );
    fs::write(&cfg_path, content).map_err(|e| format!("write litestream.yml failed: {e}"))?;
    Ok(cfg_path)
}

fn has_ltx_files(dir: &Path) -> bool {
    fn walk(p: &Path) -> bool {
        let Ok(rd) = fs::read_dir(p) else {
            return false;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if walk(&path) {
                    return true;
                }
            } else if path.extension().and_then(|s| s.to_str()) == Some("ltx") {
                return true;
            }
        }
        false
    }
    walk(dir)
}

struct LitestreamAdapter {
    db_path: PathBuf,
    cfg_path: PathBuf,
    sock_path: PathBuf,
    cfg: LitestreamConfig,
    daemon: Option<Child>,
}

impl NemesisAdapter for LitestreamAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let db_path = data_dir.join("app.db");
        let replica_dir = data_dir.join("replica");
        let sock_path = PathBuf::from("/tmp/nemesis-litestream.sock");

        fs::create_dir_all(&replica_dir).map_err(|e| format!("mkdir replica failed: {e}"))?;

        run_sqlite(
            &db_path,
            ".bail on\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA journal_mode = WAL;\n\
             PRAGMA synchronous = FULL;\n\
             CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);\n",
        )?;

        if cfg.bootstrap_durable {
            for p in [db_path.as_path(), replica_dir.as_path(), data_dir] {
                if let Ok(f) = File::open(p) {
                    let _ = f.sync_all();
                }
            }
        }

        let cfg_path = write_litestream_yml(&db_path, &replica_dir, &sock_path)?;

        let daemon = if cfg.mode == "daemon" {
            let _ = fs::remove_file(&sock_path);
            let log_file = File::create("/tmp/nemesis-litestream-daemon.log")
                .map_err(|e| format!("create litestream log: {e}"))?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("clone litestream log: {e}"))?;
            let mut child = Command::new("/mnt/tools/bin/litestream")
                .args(["replicate", "-config"])
                .arg(&cfg_path)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .spawn()
                .map_err(|e| format!("spawn litestream daemon failed: {e}"))?;

            let deadline = Instant::now() + Duration::from_secs(6);
            loop {
                if let Ok(Some(st)) = child.try_wait() {
                    let log = fs::read_to_string("/tmp/nemesis-litestream-daemon.log").unwrap_or_default();
                    return Err(format!("litestream daemon exited early ({st}): {}", log.trim()));
                }
                if sock_path.exists() && UnixStream::connect(&sock_path).is_ok() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("timed out waiting for litestream control socket".to_string());
                }
                thread::sleep(Duration::from_millis(15));
            }
            Some(child)
        } else {
            None
        };

        let info = format!(
            "litestream-0.5.21 mode={} snapshot_every={} retention={}",
            cfg.mode, cfg.snapshot_every, cfg.enforce_retention
        );
        Ok((
            Self {
                db_path,
                cfg_path,
                sock_path,
                cfg,
                daemon,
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
        let k_hex = hex_encode(key.as_bytes());
        let v_hex = hex_encode(value.as_bytes());
        let mut sql = format!(
            ".bail on\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA synchronous = FULL;\n\
             BEGIN IMMEDIATE;\n\
             INSERT OR REPLACE INTO kv(k, v) VALUES(CAST(X'{k_hex}' AS TEXT), CAST(X'{v_hex}' AS TEXT));\n"
        );
        if let Some(dk) = delete_key {
            let dk_hex = hex_encode(dk.as_bytes());
            sql.push_str(&format!(
                "DELETE FROM kv WHERE k = CAST(X'{dk_hex}' AS TEXT);\n"
            ));
        }
        sql.push_str("COMMIT;\n");
        run_sqlite(&self.db_path, &sql)?;

        if self.cfg.mode == "daemon" {
            let out = Command::new("/mnt/tools/bin/litestream")
                .args(["sync", "-wait", "-socket"])
                .arg(&self.sock_path)
                .arg(&self.db_path)
                .output()
                .map_err(|e| format!("litestream sync seq={seq} spawn failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "litestream sync seq={seq} failed ({}): {} {}",
                    out.status,
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        } else {
            let mut cmd = Command::new("/mnt/tools/bin/litestream");
            cmd.args(["replicate", "-once", "-config"]).arg(&self.cfg_path);
            if self.cfg.snapshot_every > 0 && seq.is_multiple_of(self.cfg.snapshot_every) {
                cmd.arg("-force-snapshot");
                if self.cfg.enforce_retention {
                    cmd.arg("-enforce-retention");
                }
            }
            let out = cmd
                .output()
                .map_err(|e| format!("litestream replicate -once seq={seq} spawn failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "litestream replicate -once seq={seq} failed ({}): {} {}",
                    out.status,
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        if let Some(mut c) = self.daemon.take() {
            let _ = c.kill();
            let _ = c.wait();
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

        let db_path = data_dir.join("app.db");
        let replica_dir = data_dir.join("replica");
        if !replica_dir.exists() || !has_ltx_files(&replica_dir) {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no LTX replica files created yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let restored = PathBuf::from("/tmp/nemesis-litestream-restored.db");
        let _ = fs::remove_file(&restored);
        let replica_url = format!("file://{}", replica_dir.display());

        let out = match Command::new("/mnt/tools/bin/litestream")
            .args([
                "restore",
                "-integrity-check",
                "full",
                "-o",
                restored.to_str().unwrap_or("/tmp/nemesis-litestream-restored.db"),
                &replica_url,
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let msg = format!("spawn litestream restore failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        if !out.status.success() {
            let msg = format!(
                "litestream restore failed ({}): stdout={} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }

        let dump = match run_sqlite(
            &restored,
            ".bail on\n\
             .mode list\n\
             .headers off\n\
             SELECT hex(CAST(k AS BLOB)) || '|' || hex(CAST(v AS BLOB)) FROM kv ORDER BY k;\n",
        ) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("restored sqlite read failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        let mut entries = BTreeMap::new();
        for line in dump.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((kh, vh)) = line.split_once('|') else {
                let msg = format!("malformed restored row: {line:?}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            };
            let k = match hex_decode(kh).and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
            {
                Ok(s) => s,
                Err(e) => {
                    let msg = format!("bad restored key hex: {e}");
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: BTreeMap::new(),
                        error: Some(msg),
                    };
                }
            };
            let v = match hex_decode(vh).and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
            {
                Ok(s) => s,
                Err(e) => {
                    let msg = format!("bad restored val hex: {e}");
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: BTreeMap::new(),
                        error: Some(msg),
                    };
                }
            };
            entries.insert(k, v);
        }

        if cfg.verify_resume && db_path.exists() {
            let sock = PathBuf::from("/tmp/nemesis-litestream-verify.sock");
            let cfg_path = match write_litestream_yml(&db_path, &replica_dir, &sock) {
                Ok(p) => p,
                Err(msg) => {
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries,
                        error: Some(msg),
                    };
                }
            };
            let res = match Command::new("/mnt/tools/bin/litestream")
                .args(["replicate", "-once", "-config"])
                .arg(&cfg_path)
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    let msg = format!("litestream post-crash resume spawn failed: {e}");
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries,
                        error: Some(msg),
                    };
                }
            };
            if !res.status.success() {
                let msg = format!(
                    "litestream post-crash resume replicate -once failed ({}): {} {}",
                    res.status,
                    String::from_utf8_lossy(&res.stdout).trim(),
                    String::from_utf8_lossy(&res.stderr).trim()
                );
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries,
                    error: Some(msg),
                };
            }
        }

        VerifyOutput {
            integrity_ok: true,
            integrity_output: format!("ok (litestream restored {} entries, full integrity ok)", entries.len()),
            entries,
            error: None,
        }
    }
}

impl Drop for LitestreamAdapter {
    fn drop(&mut self) {
        self.close();
    }
}

fn main() {
    run_adapter::<LitestreamAdapter>();
}
