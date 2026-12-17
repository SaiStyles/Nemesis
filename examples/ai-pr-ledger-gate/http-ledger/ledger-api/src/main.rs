//! Realistic unmodified HTTP/1.1 Payment Ledger API (Rust + `redb` ACID storage).
//!
//! ZERO Nemesis imports, ZERO custom adapters, ZERO special hooks.
//! Demonstrates 4 classic AI-generated PR bugs that pass 100% of sunny-day unit tests
//! (`test-unit.sh`, including sequential duplicate-key retry & graceful restart) while
//! Nemesis catches every single one deterministically in <5s:
//!   --bug none          : Fixed ACID + durable idempotency table + Durability::Immediate
//!   --bug double-charge : Check-then-act TOCTOU race outside write tx (caught via concurrent dup storm)
//!   --bug mem-idemp     : In-memory HashSet idempotency cache (caught via post-crash reboot retry)
//!   --bug split-tx      : Separate debit() & credit() transactions (caught via NBD-barrier CoW cut)
//!   --bug sync-off      : Durability::None (caught via DropAllUnflushed power-cut)

use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const ACCOUNTS: TableDefinition<&str, i64> = TableDefinition::new("accounts");
const TRANSFERS: TableDefinition<&str, &str> = TableDefinition::new("transfers");
const IDEMPOTENCY: TableDefinition<&str, u64> = TableDefinition::new("idempotency_keys");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BugMode {
    None,
    DoubleCharge,
    MemIdemp,
    SplitTx,
    SyncOff,
}

impl BugMode {
    fn parse(s: &str) -> Self {
        match s {
            "none" | "fixed" => BugMode::None,
            "double-charge" => BugMode::DoubleCharge,
            "mem-idemp" => BugMode::MemIdemp,
            "split-tx" => BugMode::SplitTx,
            "sync-off" => BugMode::SyncOff,
            other => {
                eprintln!("unknown --bug mode {other:?}");
                std::process::exit(2);
            }
        }
    }
}

struct AppState {
    db: Database,
    bug: BugMode,
    mem_keys: Mutex<HashSet<String>>,
    /// Serializes logical writes cleanly except in `double-charge` where concurrent requests race.
    tx_lock: Mutex<()>,
    shutdown: AtomicBool,
}

#[derive(Deserialize)]
struct SeedAccountReq {
    id: String,
    balance: i64,
}

#[derive(Deserialize)]
struct TransferReq {
    from: String,
    to: String,
    amount: i64,
}

#[derive(Serialize)]
struct AccountsResp {
    accounts: BTreeMap<String, i64>,
}

#[derive(Serialize)]
struct TransferRecord {
    id: String,
    from: String,
    to: String,
    amount: i64,
}

fn main() {
    let mut addr = "0.0.0.0:8080".to_string();
    let mut db_path = PathBuf::from("/mnt/data/ledger.redb");
    let mut bug = BugMode::None;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" if i + 1 < args.len() => {
                addr = args[i + 1].clone();
                i += 2;
            }
            "--db" if i + 1 < args.len() => {
                db_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bug" if i + 1 < args.len() => {
                bug = BugMode::parse(&args[i + 1]);
                i += 2;
            }
            _ => i += 1,
        }
    }

    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    let db = Database::create(&db_path).unwrap_or_else(|e| {
        eprintln!("ledger-api: failed to open {}: {e}", db_path.display());
        std::process::exit(1);
    });
    // Ensure tables exist durably on startup.
    {
        let mut w = db.begin_write().expect("init write tx");
        w.set_durability(Durability::Immediate).unwrap();
        {
            let _ = w.open_table(ACCOUNTS).unwrap();
            let _ = w.open_table(TRANSFERS).unwrap();
            let _ = w.open_table(IDEMPOTENCY).unwrap();
        }
        w.commit().expect("init commit");
    }

    let state = Arc::new(AppState {
        db,
        bug,
        mem_keys: Mutex::new(HashSet::new()),
        tx_lock: Mutex::new(()),
        shutdown: AtomicBool::new(false),
    });

    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
        eprintln!("ledger-api: bind {addr} failed: {e}");
        std::process::exit(1);
    });
    let _ = listener.set_nonblocking(true);
    eprintln!("ledger-api listening on {addr} (db={}, bug={bug:?})", db_path.display());

    while !state.shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                let st = Arc::clone(&state);
                thread::spawn(move || handle_conn(s, st));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    // Clean graceful shutdown: wait briefly for active handler, then drop `Database` cleanly.
    thread::sleep(Duration::from_millis(20));
}

fn handle_conn(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len = 0usize;

    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if raw.len() >= hend + content_len {
                        break;
                    }
                }
                if raw.len() > 1024 * 1024 {
                    write_http(&mut stream, 413, r#"{"error":"body too large"}"#);
                    return;
                }
            }
            Err(_) => return,
        }
    }

    let Some(hend) = header_end else {
        return;
    };
    let hdr_str = String::from_utf8_lossy(&raw[..hend - 4]);
    let mut lines = hdr_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut idemp_key: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("idempotency-key") {
                idemp_key = Some(v.trim().to_string());
            }
        }
    }
    let body_slice = &raw[hend..(hend + content_len).min(raw.len())];
    let body = String::from_utf8_lossy(body_slice);

    let (status, resp_body) = match (method, path) {
        ("GET", "/healthz") => (200, r#"{"ok":true}"#.to_string()),
        ("POST", "/shutdown") => {
            state.shutdown.store(true, Ordering::Release);
            (200, r#"{"shutting_down":true}"#.to_string())
        }
        ("POST", "/v1/accounts") => handle_seed_account(&state, &body),
        ("GET", "/v1/accounts") => handle_get_accounts(&state),
        ("POST", "/v1/transfers") => handle_transfer(&state, idemp_key.as_deref(), &body),
        ("GET", p) if p.starts_with("/v1/transfers/") => {
            let key = &p["/v1/transfers/".len()..];
            handle_get_transfer(&state, key)
        }
        _ => (404, r#"{"error":"not found"}"#.to_string()),
    };

    write_http(&mut stream, status, &resp_body);
}

fn write_http(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_seed_account(state: &AppState, body: &str) -> (u16, String) {
    let req: SeedAccountReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => return (400, format!(r#"{{"error":"invalid JSON: {e}"}}"#)),
    };
    let _lk = state.tx_lock.lock().unwrap();
    let mut w = match state.db.begin_write() {
        Ok(w) => w,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    // Bootstrap account seeding is durable so power-cuts test transfer durability cleanly.
    let _ = w.set_durability(Durability::Immediate);
    {
        let mut tbl = match w.open_table(ACCOUNTS) {
            Ok(t) => t,
            Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
        };
        if let Err(e) = tbl.insert(req.id.as_str(), req.balance) {
            return (500, format!(r#"{{"error":"{e}"}}"#));
        };
    }
    if let Err(e) = w.commit() {
        return (500, format!(r#"{{"error":"{e}"}}"#));
    }
    (201, format!(r#"{{"id":"{}","balance":{}}}"#, req.id, req.balance))
}

fn handle_get_accounts(state: &AppState) -> (u16, String) {
    let r = match state.db.begin_read() {
        Ok(r) => r,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    let tbl = match r.open_table(ACCOUNTS) {
        Ok(t) => t,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    let mut accounts = BTreeMap::new();
    let iter = match tbl.iter() {
        Ok(it) => it,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    for item in iter {
        match item {
            Ok((k, v)) => {
                accounts.insert(k.value().to_string(), v.value());
            }
            Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
        }
    }
    (
        200,
        serde_json::to_string(&AccountsResp { accounts }).unwrap_or_default(),
    )
}

fn handle_get_transfer(state: &AppState, key: &str) -> (u16, String) {
    let r = match state.db.begin_read() {
        Ok(r) => r,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    let tbl = match r.open_table(TRANSFERS) {
        Ok(t) => t,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    let res = match tbl.get(key) {
        Ok(Some(v)) => (200, v.value().to_string()),
        Ok(None) => (404, r#"{"error":"transfer not found"}"#.to_string()),
        Err(e) => (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    res
}

fn handle_transfer(state: &AppState, idemp_key: Option<&str>, body: &str) -> (u16, String) {
    let req: TransferReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => return (400, format!(r#"{{"error":"invalid JSON: {e}"}}"#)),
    };
    if req.amount <= 0 || req.from == req.to {
        return (400, r#"{"error":"invalid transfer parameters"}"#.to_string());
    }
    let key = idemp_key
        .filter(|s| !s.is_empty())
        .unwrap_or("no-key")
        .to_string();

    // BUG #1 (`double-charge`): Realistic check-then-act TOCTOU race!
    // AI agent checked idempotency in a read transaction BEFORE acquiring `tx_lock`
    // (simulating an external fraud/risk check before writing) and did NOT re-check
    // inside the write transaction. Sequential retries pass 100%, while concurrent
    // duplicate retry storms race past the read check and double-charge!
    if state.bug == BugMode::DoubleCharge {
        let existing = {
            let r = match state.db.begin_read() {
                Ok(r) => r,
                Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
            };
            let idt = match r.open_table(IDEMPOTENCY) {
                Ok(t) => t,
                Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
            };
            if idt.get(key.as_str()).ok().flatten().is_some() {
                r.open_table(TRANSFERS)
                    .ok()
                    .and_then(|t| t.get(key.as_str()).ok().flatten().map(|v| v.value().to_string()))
                    .or_else(|| Some(r#"{"ok":true}"#.to_string()))
            } else {
                None
            }
        };
        if let Some(resp) = existing {
            return (200, resp);
        }
        // External validation/risk-check latency outside the write lock widens the TOCTOU window.
        thread::sleep(Duration::from_millis(40));
    }

    let _lk = state.tx_lock.lock().unwrap();

    // BUG #2 (`mem-idemp`): AI agent cached idempotency keys only in process RAM!
    // Survives live retries, but vanishes on sudden power-cut + reboot!
    if state.bug == BugMode::MemIdemp {
        let mut mem = state.mem_keys.lock().unwrap();
        if mem.contains(&key) {
            return (
                200,
                serde_json::to_string(&TransferRecord {
                    id: key,
                    from: req.from,
                    to: req.to,
                    amount: req.amount,
                })
                .unwrap(),
            );
        }
        mem.insert(key.clone());
    }

    // BUG #3 (`split-tx`): AI agent refactored transfer into separate debit() and credit() ACID txs!
    // Passes all happy-path tests, but crashing between Flush #1 (debit) and Flush #2 (credit) destroys money!
    if state.bug == BugMode::SplitTx {
        // Check durable idempotency first so the ONLY bug is non-atomic split tx.
        {
            let r = state.db.begin_read().unwrap();
            let itbl = r.open_table(IDEMPOTENCY).unwrap();
            if itbl.get(key.as_str()).unwrap().is_some() {
                return handle_get_transfer(state, &key);
            }
        }
        // Step 1: Debit in its own durable transaction (commits + fsyncs!)
        {
            let mut w1 = state.db.begin_write().unwrap();
            let _ = w1.set_durability(Durability::Immediate);
            {
                let mut accts = w1.open_table(ACCOUNTS).unwrap();
                let from_bal = match accts.get(req.from.as_str()).unwrap() {
                    Some(v) => v.value(),
                    None => return (404, r#"{"error":"from account not found"}"#.to_string()),
                };
                if from_bal < req.amount {
                    return (422, r#"{"error":"insufficient funds"}"#.to_string());
                }
                accts.insert(req.from.as_str(), from_bal - req.amount).unwrap();
            }
            w1.commit().unwrap();
        }
        // Step 2: Credit + record transfer in a SECOND separate transaction!
        let rec = TransferRecord {
            id: key.clone(),
            from: req.from.clone(),
            to: req.to.clone(),
            amount: req.amount,
        };
        let rec_json = serde_json::to_string(&rec).unwrap();
        {
            let mut w2 = state.db.begin_write().unwrap();
            let _ = w2.set_durability(Durability::Immediate);
            {
                let mut accts = w2.open_table(ACCOUNTS).unwrap();
                let to_bal = match accts.get(req.to.as_str()).unwrap() {
                    Some(v) => v.value(),
                    None => return (404, r#"{"error":"to account not found"}"#.to_string()),
                };
                accts.insert(req.to.as_str(), to_bal + req.amount).unwrap();
                let mut txs = w2.open_table(TRANSFERS).unwrap();
                txs.insert(key.as_str(), rec_json.as_str()).unwrap();
                let mut idt = w2.open_table(IDEMPOTENCY).unwrap();
                idt.insert(key.as_str(), 1u64).unwrap();
            }
            w2.commit().unwrap();
        }
        return (200, rec_json);
    }

    // Standard single ACID transaction (covering `None`, `DoubleCharge`, `MemIdemp`, `SyncOff`)
    let mut w = match state.db.begin_write() {
        Ok(w) => w,
        Err(e) => return (500, format!(r#"{{"error":"{e}"}}"#)),
    };
    let durability = if state.bug == BugMode::SyncOff {
        // BUG #4 (`sync-off`): AI agent disabled fsync for "3x throughput"!
        Durability::None
    } else {
        Durability::Immediate
    };
    let _ = w.set_durability(durability);

    let result_json = {
        let mut accts = w.open_table(ACCOUNTS).unwrap();
        let mut txs = w.open_table(TRANSFERS).unwrap();
        let mut idt = w.open_table(IDEMPOTENCY).unwrap();

        let prev_count = idt.get(key.as_str()).unwrap().map(|v| v.value()).unwrap_or(0);
        // Only `BugMode::None` and `BugMode::SyncOff` honor durable idempotency inside the write tx!
        if prev_count > 0 && matches!(state.bug, BugMode::None | BugMode::SyncOff) {
            let existing = txs
                .get(key.as_str())
                .unwrap()
                .map(|v| v.value().to_string())
                .unwrap_or_else(|| r#"{"ok":true}"#.to_string());
            return (200, existing);
        }

        let from_bal = match accts.get(req.from.as_str()).unwrap() {
            Some(v) => v.value(),
            None => return (404, r#"{"error":"from account not found"}"#.to_string()),
        };
        let to_bal = match accts.get(req.to.as_str()).unwrap() {
            Some(v) => v.value(),
            None => return (404, r#"{"error":"to account not found"}"#.to_string()),
        };
        if from_bal < req.amount {
            return (422, r#"{"error":"insufficient funds"}"#.to_string());
        }

        accts.insert(req.from.as_str(), from_bal - req.amount).unwrap();
        accts.insert(req.to.as_str(), to_bal + req.amount).unwrap();
        idt.insert(key.as_str(), prev_count + 1).unwrap();
        let rec = TransferRecord {
            id: key.clone(),
            from: req.from.clone(),
            to: req.to.clone(),
            amount: req.amount,
        };
        let rec_json = serde_json::to_string(&rec).unwrap();
        txs.insert(key.as_str(), rec_json.as_str()).unwrap();
        rec_json
    };

    if let Err(e) = w.commit() {
        return (500, format!(r#"{{"error":"commit failed: {e}"}}"#));
    }
    (200, result_json)
}
