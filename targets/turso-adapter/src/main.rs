use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use turso_core::{Connection, Database, SqliteDialect, StepResult, UnixIO, IO};

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum AdapterCmd {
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
struct VerifyOutput {
    integrity_ok: bool,
    integrity_output: String,
    entries: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct TursoConfig {
    journal_mode: String,
    synchronous: String,
    wal_autocheckpoint: i64,
    checkpoint_every: u64,
    checkpoint_mode: String,
    verify_checkpoint: bool,
    bootstrap_durable: bool,
    create_index: bool,
    vacuum_every: u64,
    mvcc_checkpoint: bool,
    retry_checkpoint_on_err: bool,
}

impl Default for TursoConfig {
    fn default() -> Self {
        Self {
            journal_mode: "WAL".to_string(),
            synchronous: "FULL".to_string(),
            wal_autocheckpoint: 4,
            checkpoint_every: 3,
            checkpoint_mode: "TRUNCATE".to_string(),
            verify_checkpoint: false,
            bootstrap_durable: false,
            create_index: false,
            vacuum_every: 0,
            mvcc_checkpoint: false,
            retry_checkpoint_on_err: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<TursoConfig, String> {
    let mut cfg: TursoConfig = if raw.trim().is_empty() {
        TursoConfig::default()
    } else {
        serde_json::from_str(raw).map_err(|e| format!("invalid turso config JSON: {e}"))?
    };
    cfg.journal_mode = cfg.journal_mode.trim().to_ascii_uppercase();
    if !matches!(
        cfg.journal_mode.as_str(),
        "WAL" | "MVCC" | "DELETE" | "TRUNCATE" | "PERSIST" | "MEMORY" | "OFF"
    ) {
        return Err(format!("unsupported turso journal_mode {:?}", cfg.journal_mode));
    }
    cfg.synchronous = cfg.synchronous.trim().to_ascii_uppercase();
    if !matches!(cfg.synchronous.as_str(), "OFF" | "NORMAL" | "FULL" | "EXTRA") {
        return Err(format!("unsupported turso synchronous {:?}", cfg.synchronous));
    }
    cfg.checkpoint_mode = cfg.checkpoint_mode.trim().to_ascii_uppercase();
    if !matches!(
        cfg.checkpoint_mode.as_str(),
        "PASSIVE" | "FULL" | "RESTART" | "TRUNCATE"
    ) {
        return Err(format!(
            "unsupported turso checkpoint_mode {:?}",
            cfg.checkpoint_mode
        ));
    }
    Ok(cfg)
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

fn exec_query(
    io: &Arc<dyn IO>,
    conn: &Arc<Connection>,
    sql: &str,
    strict_text: bool,
) -> Result<Vec<Vec<String>>, String> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| format!("prepare {sql:?} failed: {e}"))?;
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match stmt.step().map_err(|e| format!("step {sql:?} failed: {e}"))? {
            StepResult::Row => {
                if let Some(row) = stmt.row() {
                    let mut cols = Vec::new();
                    for v in row.get_values() {
                        if let Some(s) = v.to_text() {
                            cols.push(s.to_string());
                        } else if strict_text {
                            return Err(format!(
                                "unexpected non-TEXT cell in {sql:?}: {v:?}"
                            ));
                        } else {
                            cols.push(format!("{v}"));
                        }
                    }
                    out.push(cols);
                }
            }
            StepResult::IO => {
                if Instant::now() >= deadline {
                    return Err(format!("turso statement timed out waiting for IO: {sql:?}"));
                }
                io.step().map_err(|e| format!("io.step failed: {e}"))?;
            }
            StepResult::Done => break,
            StepResult::Interrupt => return Err("turso statement interrupted".to_string()),
            StepResult::Busy | StepResult::Yield | StepResult::Sleep { .. } => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "turso statement timed out in Busy/Yield/Sleep after 6s: {sql:?}"
                    ));
                }
                io.step().map_err(|e| format!("io.step failed: {e}"))?;
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
    Ok(out)
}

fn exec_stmt(io: &Arc<dyn IO>, conn: &Arc<Connection>, sql: &str) -> Result<(), String> {
    let _ = exec_query(io, conn, sql, false)?;
    Ok(())
}

fn run_wal_checkpoint(io: &Arc<dyn IO>, conn: &Arc<Connection>, mode: &str) -> Result<(), String> {
    let rows = exec_query(io, conn, &format!("PRAGMA wal_checkpoint({mode});"), false)?;
    if let Some(first_row) = rows.first() {
        if let Some(busy) = first_row.first() {
            if busy.trim() != "0" {
                return Err(format!("turso PRAGMA wal_checkpoint({mode}) reported busy={busy:?} ({first_row:?})"));
            }
        }
    }
    Ok(())
}

fn run_open(data_dir: &Path, config_json: &str) -> Result<(), String> {
    let cfg = parse_cfg(config_json)?;
    let db_path = data_dir.join("turso.db");
    let io: Arc<dyn IO> = Arc::new(UnixIO::new().map_err(|e| format!("UnixIO::new failed: {e}"))?);
    let db = Database::open_file(
        Arc::clone(&io),
        db_path.to_str().ok_or("non-utf8 db path")?,
        Arc::new(SqliteDialect),
    )
    .map_err(|e| format!("turso open failed: {e}"))?;
    let conn = db.connect().map_err(|e| format!("turso connect failed: {e}"))?;

    let jm_rows = exec_query(
        &io,
        &conn,
        &format!("PRAGMA journal_mode = {};", cfg.journal_mode),
        false,
    )?;
    let actual_jm = jm_rows
        .first()
        .and_then(|r| r.first())
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();
    if actual_jm != cfg.journal_mode {
        return Err(format!(
            "turso PRAGMA journal_mode mismatch: requested {}, got {actual_jm:?}",
            cfg.journal_mode
        ));
    }
    exec_stmt(&io, &conn, &format!("PRAGMA synchronous = {};", cfg.synchronous))?;
    if cfg.wal_autocheckpoint >= 0 && !cfg.journal_mode.eq_ignore_ascii_case("mvcc") {
        exec_stmt(
            &io,
            &conn,
            &format!("PRAGMA wal_autocheckpoint = {};", cfg.wal_autocheckpoint),
        )?;
    }
    exec_stmt(
        &io,
        &conn,
        "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);",
    )?;
    if cfg.create_index {
        exec_stmt(
            &io,
            &conn,
            "CREATE INDEX IF NOT EXISTS idx_kv_v ON kv(v);",
        )?;
    }

    if cfg.bootstrap_durable {
        if !cfg.journal_mode.eq_ignore_ascii_case("mvcc") {
            run_wal_checkpoint(&io, &conn, "TRUNCATE")?;
        }
        for p in [db_path.as_path(), data_dir] {
            if let Ok(f) = File::open(p) {
                let _ = f.sync_all();
            }
        }
    }

    let info = format!(
        "turso_core-0.8.4 journal={} sync={} autockpt={} ckpt_every={}",
        cfg.journal_mode, cfg.synchronous, cfg.wal_autocheckpoint, cfg.checkpoint_every
    );
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", serde_json::json!({"ok": true, "info": info}));
    let _ = stdout.flush();
    drop(stdout);

    let stdin = io::stdin();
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
            }) => {
                let step_res: Result<(), String> = (|| {
                    exec_stmt(&io, &conn, "BEGIN IMMEDIATE;")?;
                    let res: Result<(), String> = (|| {
                        let k_hex = hex_encode(key.as_bytes());
                        let v_hex = hex_encode(value.as_bytes());
                        exec_stmt(
                            &io,
                            &conn,
                            &format!(
                                "INSERT OR REPLACE INTO kv(k, v) VALUES(CAST(X'{k_hex}' AS TEXT), CAST(X'{v_hex}' AS TEXT));"
                            ),
                        )?;
                        if let Some(dk) = delete_key {
                            let dk_hex = hex_encode(dk.as_bytes());
                            exec_stmt(
                                &io,
                                &conn,
                                &format!("DELETE FROM kv WHERE k = CAST(X'{dk_hex}' AS TEXT);"),
                            )?;
                        }
                        exec_stmt(&io, &conn, "COMMIT;")?;
                        Ok(())
                    })();
                    if let Err(err) = res {
                        let _ = exec_stmt(&io, &conn, "ROLLBACK;");
                        return Err(format!("seq={seq}: {err}"));
                    }
                    if cfg.checkpoint_every > 0
                        && seq % cfg.checkpoint_every == 0
                        && (!cfg.journal_mode.eq_ignore_ascii_case("mvcc") || cfg.mvcc_checkpoint)
                    {
                        if let Err(first_err) =
                            run_wal_checkpoint(&io, &conn, &cfg.checkpoint_mode)
                        {
                            if cfg.retry_checkpoint_on_err {
                                run_wal_checkpoint(&io, &conn, &cfg.checkpoint_mode).map_err(
                                    |retry_err| {
                                        format!(
                                            "checkpoint failed ({first_err}) and retry failed ({retry_err})"
                                        )
                                    },
                                )?;
                            } else {
                                return Err(first_err);
                            }
                        }
                    }
                    if cfg.vacuum_every > 0 && seq % cfg.vacuum_every == 0 {
                        exec_stmt(&io, &conn, "VACUUM;")?;
                    }
                    Ok(())
                })();

                match step_res {
                    Ok(()) => {
                        let mut stdout = io::stdout().lock();
                        let _ = writeln!(stdout, r#"{{"ok":true}}"#);
                        let _ = stdout.flush();
                    }
                    Err(err) => {
                        // Return Err so main() emits the SINGLE {"ok":false,"error":...} JSON line!
                        return Err(err);
                    }
                }
            }
            Ok(AdapterCmd::Close) => break,
            Err(err) => {
                return Err(format!("bad cmd JSON: {err}"));
            }
        }
    }
    Ok(())
}

fn run_verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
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
    let db_path = data_dir.join("turso.db");
    let wal_path = data_dir.join("turso.db-wal");
    let log_path = data_dir.join("turso.db-log");
    if !db_path.exists() {
        if wal_path.exists() || log_path.exists() {
            let msg = format!(
                "orphaned turso sidecar present without turso.db (wal={}, log={})",
                wal_path.exists(),
                log_path.exists()
            );
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (no turso.db yet)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }

    let io: Arc<dyn IO> = match UnixIO::new() {
        Ok(u) => Arc::new(u),
        Err(e) => {
            let msg = format!("UnixIO::new failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    let db = match Database::open_file(
        Arc::clone(&io),
        db_path.to_str().unwrap_or("/mnt/data/turso.db"),
        Arc::new(SqliteDialect),
    ) {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("turso recovery open failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    let conn = match db.connect() {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("turso recovery connect failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };

    if cfg.verify_checkpoint && !cfg.journal_mode.eq_ignore_ascii_case("mvcc") {
        if let Err(e) = run_wal_checkpoint(&io, &conn, "TRUNCATE") {
            let msg = format!("turso recovery checkpoint failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    }

    let check_rows = match exec_query(&io, &conn, "PRAGMA integrity_check;", false) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("turso PRAGMA integrity_check failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    let flat: Vec<String> = check_rows
        .into_iter()
        .filter_map(|r| r.into_iter().next())
        .collect();
    if flat != ["ok"] {
        let msg = format!("turso PRAGMA integrity_check reported errors: {}", flat.join("; "));
        return VerifyOutput {
            integrity_ok: false,
            integrity_output: msg.clone(),
            entries: BTreeMap::new(),
            error: Some(msg),
        };
    }

    let tbl_rows = match exec_query(
        &io,
        &conn,
        "SELECT name FROM sqlite_master WHERE type='table' AND name='kv';",
        false,
    ) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("turso sqlite_master query failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    if tbl_rows.is_empty() {
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (table kv not yet created)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }

    let rows = match exec_query(&io, &conn, "SELECT k, v FROM kv ORDER BY k;", true) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("turso SELECT kv failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };

    let mut entries = BTreeMap::new();
    for r in rows {
        if r.len() != 2 {
            let msg = format!("turso malformed kv row: {r:?}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
        if entries.insert(r[0].clone(), r[1].clone()).is_some() {
            let msg = format!("turso duplicate PK {:?} after recovery!", r[0]);
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    }

    VerifyOutput {
        integrity_ok: true,
        integrity_output: format!("ok (turso_core 0.8.4 recovered {} entries)", entries.len()),
        entries,
        error: None,
    }
}

fn main() {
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
        "verify" => {
            let out = run_verify(&data_dir, &config_json);
            let ok = out.integrity_ok;
            let mut stdout = io::stdout().lock();
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&out).unwrap_or_else(|e| format!(
                    r#"{{"integrity_ok":false,"integrity_output":"json err: {e}","entries":{{}}}}"#
                ))
            );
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
