use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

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
