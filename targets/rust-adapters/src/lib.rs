use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

/// PID-scoped temporary file path under `/tmp` to avoid collisions across concurrent adapter invocations.
pub fn pid_temp_path(prefix: &str, ext: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/{prefix}-{}.{ext}", std::process::id()))
}

/// Strictly decode an HTTP/1.1 `Transfer-Encoding: chunked` payload, returning an error on truncation.
pub fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked HTTP response (missing chunk-size CRLF)".to_string());
        };
        let len_str = String::from_utf8_lossy(&data[..pos]);
        let len_hex = len_str.split(';').next().unwrap_or("").trim();
        let n = usize::from_str_radix(len_hex, 16)
            .map_err(|_| format!("invalid chunked HTTP size {len_hex:?}"))?;
        data = &data[pos + 2..];
        if n == 0 {
            return Ok(out);
        }
        if data.len() < n + 2 || &data[n..n + 2] != b"\r\n" {
            return Err(format!(
                "truncated chunked HTTP body (expected {n} bytes + CRLF, got {} bytes)",
                data.len()
            ));
        }
        out.extend_from_slice(&data[..n]);
        data = &data[n + 2..];
    }
}

/// Check HTTP response headers for `Transfer-Encoding` containing `chunked` (case-insensitive, whitespace-tolerant).
pub fn header_is_chunked(headers: &str) -> bool {
    headers.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        })
    })
}

/// Gracefully stop a child daemon via SIGTERM, escalating to SIGKILL and ALWAYS reaping with `wait()`.
pub fn stop_child_graceful(child: &mut Child, timeout: Duration) {
    let pid = child.id().to_string();
    let _ = Command::new("/bin/kill").args(["-TERM", &pid]).status();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Recursively `sync_all()` every regular file and directory in a directory tree.
pub fn sync_tree(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                sync_tree(&p);
            } else if p.is_file() {
                if let Ok(f) = File::open(&p) {
                    let _ = f.sync_all();
                }
            }
        }
    }
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AdapterCmd {
    Put {
        seq: u64,
        key: String,
        value: String,
        #[serde(default)]
        delete_key: Option<String>,
    },
    Close,
}

#[derive(Debug, Serialize)]
pub struct VerifyOutput {
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub entries: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub trait NemesisAdapter: Sized {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String>;
    fn put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String>;
    fn close(&mut self) {}
    fn verify(data_dir: &Path, config_json: &str) -> VerifyOutput;
}

pub fn run_adapter<A: NemesisAdapter>() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <open|verify> --data <dir> [--config <json>]", args[0]);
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
            _ => {
                i += 1;
            }
        }
    }

    let mut stdout = io::stdout().lock();
    match mode {
        "open" => {
            let (mut adapter, info) = match A::open(&data_dir, &config_json) {
                Ok(v) => v,
                Err(err) => {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::json!({"ok": false, "error": err})
                    );
                    let _ = stdout.flush();
                    std::process::exit(1);
                }
            };
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::json!({"ok": true, "info": info})
            );
            let _ = stdout.flush();

            let stdin = io::stdin();
            let mut closed = false;
            for line_res in stdin.lock().lines() {
                let line = match line_res {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<AdapterCmd>(&line) {
                    Ok(AdapterCmd::Put {
                        seq,
                        key,
                        value,
                        delete_key,
                    }) => match adapter.put(seq, &key, &value, delete_key.as_deref()) {
                        Ok(()) => {
                            let _ = writeln!(stdout, r#"{{"ok":true}}"#);
                            let _ = stdout.flush();
                        }
                        Err(err) => {
                            let _ = writeln!(
                                stdout,
                                "{}",
                                serde_json::json!({"ok": false, "error": err})
                            );
                            let _ = stdout.flush();
                            adapter.close();
                            std::process::exit(1);
                        }
                    },
                    Ok(AdapterCmd::Close) => {
                        adapter.close();
                        closed = true;
                        break;
                    }
                    Err(err) => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            serde_json::json!({"ok": false, "error": format!("bad cmd JSON: {err}")})
                        );
                        let _ = stdout.flush();
                        adapter.close();
                        std::process::exit(1);
                    }
                }
            }
            if !closed {
                adapter.close();
            }
        }
        "verify" => {
            let out = A::verify(&data_dir, &config_json);
            let exit_ok = out.integrity_ok;
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&out).unwrap_or_else(|e| format!(
                    r#"{{"integrity_ok":false,"integrity_output":"json err: {e}","entries":{{}}}}"#
                ))
            );
            let _ = stdout.flush();
            if !exit_ok {
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
