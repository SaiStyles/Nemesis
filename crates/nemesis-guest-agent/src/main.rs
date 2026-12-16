use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum GuestRequest {
    Ping,
    KvPut {
        mode: KvSyncMode,
        key: String,
        value: String,
    },
    KvReadAll,
    SqliteOpen {
        db: String,
        journal_mode: String,
        synchronous: String,
        #[serde(default = "default_wal_autocheckpoint")]
        wal_autocheckpoint: i64,
        /// If true, first create and checkpoint the DB durably under synchronous=FULL
        /// (modeling an existing production DB) before switching to `synchronous`.
        #[serde(default)]
        bootstrap_durable: bool,
    },
    SqlitePut {
        seq: u64,
        key: String,
        value: String,
        #[serde(default)]
        checkpoint: bool,
    },
    SqliteVerify {
        db: String,
    },
    Exec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Fsck {
        #[serde(default = "default_block_dev")]
        device: String,
    },
    /// Push dirty OS page-cache file blocks to the block device WITHOUT calling fsync/FLUSH
    /// (simulates Linux kernel background bdi-writeback populating the disk's volatile cache).
    TriggerWriteback,
    Shutdown,
}

fn default_wal_autocheckpoint() -> i64 {
    4
}

fn default_block_dev() -> String {
    "/dev/vda".to_string()
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
enum KvSyncMode {
    NaiveNoFsync,
    NoDirFsync,
    FullFsync,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum GuestResponse {
    Ready {
        protocol_version: u32,
        write_cache: String,
        mount_ok: bool,
        mount_err: Option<String>,
        sqlite_version: Option<String>,
        uptime_ms: u64,
    },
    Pong {
        ok: bool,
    },
    Ack {
        ok: bool,
        key: Option<String>,
        seq: Option<u64>,
    },
    KvState {
        ok: bool,
        entries: BTreeMap<String, String>,
    },
    SqliteOpened {
        ok: bool,
        journal_mode: String,
        synchronous: String,
    },
    SqliteState {
        ok: bool,
        db_exists: bool,
        integrity_ok: bool,
        integrity_output: String,
        entries: BTreeMap<String, String>,
        error: Option<String>,
    },
    ExecResult {
        ok: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    FsckResult {
        ok: bool,
        exit_code: i32,
        output: String,
    },
    WritebackDone {
        ok: bool,
        files_flushed: usize,
    },
    Bye {
        ok: bool,
    },
    Error {
        ok: bool,
        error: String,
    },
}

struct PersistentSqlite {
    child: Child,
    stdin: ChildStdin,
    stdout_lines: BufReader<std::process::ChildStdout>,
    stderr_buf: Arc<Mutex<String>>,
    ack_counter: u64,
}

impl PersistentSqlite {
    fn open(
        db_path: &Path,
        journal_mode: &str,
        synchronous: &str,
        wal_autocheckpoint: i64,
        bootstrap_durable: bool,
    ) -> Result<(Self, String), String> {
        if bootstrap_durable {
            let mut seed_inserts = String::new();
            let pad = "B".repeat(1500);
            for i in 1..=16 {
                seed_inserts.push_str(&format!(
                    "INSERT OR REPLACE INTO kv(k, v) VALUES('k{i:04}', 'boot_{i:04}_{pad}');\n"
                ));
            }
            let boot_sql = format!(
                "PRAGMA busy_timeout = 5000;\n\
                 PRAGMA journal_mode = {};\n\
                 PRAGMA synchronous = FULL;\n\
                 CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);\n\
                 BEGIN IMMEDIATE;\n\
                 {seed_inserts}\
                 COMMIT;\n\
                 PRAGMA wal_checkpoint(TRUNCATE);\n",
                sanitize_ident(journal_mode),
            );
            let out = Command::new("/usr/bin/sqlite3")
                .arg("-batch")
                .arg("-noheader")
                .arg(db_path)
                .arg(&boot_sql)
                .output()
                .map_err(|e| format!("bootstrap sqlite3 failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "bootstrap sqlite3 exited {:?}: {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            // Ensure the pre-existing production DB & directory state are 100% durable before workload opens it.
            if let Ok(f) = File::open(db_path) {
                let _ = f.sync_all();
            }
            if let Some(parent) = db_path.parent() {
                if let Ok(d) = File::open(parent) {
                    let _ = d.sync_all();
                }
            }
        }

        let mut child = Command::new("/usr/bin/sqlite3")
            .arg("-batch")
            .arg("-noheader")
            .arg(db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn /usr/bin/sqlite3: {e}"))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "missing sqlite3 stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "missing sqlite3 stdout".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "missing sqlite3 stderr".to_string())?;

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_clone = Arc::clone(&stderr_buf);
        thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            while let Ok(n) = reader.read_line(&mut line) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = stderr_clone.lock() {
                    guard.push_str(&line);
                }
                line.clear();
            }
        });

        let mut sess = Self {
            child,
            stdin,
            stdout_lines: BufReader::new(stdout),
            stderr_buf,
            ack_counter: 0,
        };

        let sync_san = sanitize_ident(synchronous);
        let init_sql = format!(
            ".bail on\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA journal_mode = {};\n\
             PRAGMA synchronous = {};\n\
             PRAGMA wal_autocheckpoint = {};\n\
             CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);\n",
            sanitize_ident(journal_mode),
            sync_san,
            wal_autocheckpoint
        );
        let output = sess.exec_and_wait(&init_sql)?;
        let actual_mode = output
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or(journal_mode)
            .trim()
            .to_string();
        Ok((sess, actual_mode))
    }

    fn exec_and_wait(&mut self, sql: &str) -> Result<String, String> {
        self.ack_counter += 1;
        let sentinel = format!("__NEMESIS_ACK_{}__", self.ack_counter);
        let full_sql = format!("{sql}\nSELECT '{sentinel}';\n");

        self.stdin
            .write_all(full_sql.as_bytes())
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("sqlite3 write failed: {e} (stderr: {})", self.take_stderr()))?;

        let mut collected = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = self
                .stdout_lines
                .read_line(&mut line)
                .map_err(|e| format!("sqlite3 read failed: {e}"))?;
            if n == 0 {
                let status = self.child.try_wait().ok().flatten();
                return Err(format!(
                    "sqlite3 exited unexpectedly ({status:?}): {}",
                    self.take_stderr()
                ));
            }
            if line.trim() == sentinel {
                let err = self.take_stderr();
                if !err.trim().is_empty() {
                    return Err(format!("sqlite3 stderr: {}", err.trim()));
                }
                return Ok(collected);
            }
            collected.push_str(&line);
        }
    }

    fn take_stderr(&self) -> String {
        if let Ok(mut guard) = self.stderr_buf.lock() {
            let s = guard.clone();
            guard.clear();
            s
        } else {
            String::new()
        }
    }

    fn close(mut self) {
        let _ = self.stdin.write_all(b".quit\n");
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

fn sanitize_ident(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn escape_sql_str(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn read_write_cache() -> String {
    fs::read_to_string("/sys/block/vda/queue/write_cache")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|e| format!("unreadable: {e}"))
}

fn read_sqlite_version() -> Option<String> {
    let out = Command::new("/usr/bin/sqlite3")
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace().next().map(|v| v.to_string())
}

fn validate_safe_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || name.contains("..")
    {
        return Err(format!("invalid identifier/filename: {name:?}"));
    }
    Ok(())
}

fn handle_kv_put(data_dir: &Path, mode: KvSyncMode, key: &str, value: &str) -> Result<(), String> {
    validate_safe_name(key)?;
    let kv_dir = data_dir.join("kv");
    if !kv_dir.exists() {
        fs::create_dir_all(&kv_dir).map_err(|e| format!("create_dir_all kv failed: {e}"))?;
        if matches!(mode, KvSyncMode::FullFsync) {
            File::open(data_dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("fsync data_dir failed: {e}"))?;
            File::open(&kv_dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("fsync kv_dir failed: {e}"))?;
        }
    }

    let final_path = kv_dir.join(format!("{key}.val"));
    match mode {
        KvSyncMode::NaiveNoFsync => {
            let mut f = File::create(&final_path).map_err(|e| format!("create failed: {e}"))?;
            f.write_all(value.as_bytes())
                .map_err(|e| format!("write failed: {e}"))?;
            // Intentionally no fsync!
        }
        KvSyncMode::NoDirFsync => {
            let tmp_path = kv_dir.join(format!("{key}.tmp"));
            {
                let mut f = File::create(&tmp_path).map_err(|e| format!("create tmp failed: {e}"))?;
                f.write_all(value.as_bytes())
                    .map_err(|e| format!("write tmp failed: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("fsync tmp failed: {e}"))?;
            }
            fs::rename(&tmp_path, &final_path).map_err(|e| format!("rename failed: {e}"))?;
            // Intentionally omit fsync(kv_dir)!
        }
        KvSyncMode::FullFsync => {
            let tmp_path = kv_dir.join(format!("{key}.tmp"));
            {
                let mut f = File::create(&tmp_path).map_err(|e| format!("create tmp failed: {e}"))?;
                f.write_all(value.as_bytes())
                    .map_err(|e| format!("write tmp failed: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("fsync tmp failed: {e}"))?;
            }
            fs::rename(&tmp_path, &final_path).map_err(|e| format!("rename failed: {e}"))?;
            File::open(&kv_dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("fsync kv_dir failed: {e}"))?;
        }
    }
    Ok(())
}

fn handle_kv_read_all(data_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let kv_dir = data_dir.join("kv");
    let mut entries = BTreeMap::new();
    if !kv_dir.exists() {
        return Ok(entries);
    }
    let dir_iter = fs::read_dir(&kv_dir).map_err(|e| format!("read_dir kv failed: {e}"))?;
    for entry in dir_iter {
        let entry = entry.map_err(|e| format!("dir entry err: {e}"))?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if let Some(key) = name.strip_suffix(".val") {
                let val = fs::read_to_string(&path)
                    .map_err(|e| format!("read {} failed: {e}", path.display()))?;
                entries.insert(key.to_string(), val);
            }
        }
    }
    Ok(entries)
}

fn handle_sqlite_verify(data_dir: &Path, db: &str) -> GuestResponse {
    if let Err(e) = validate_safe_name(db) {
        return GuestResponse::Error { ok: false, error: e };
    }
    let db_path = data_dir.join(db);
    if !db_path.exists() {
        return GuestResponse::SqliteState {
            ok: true,
            db_exists: false,
            integrity_ok: true,
            integrity_output: "db_missing".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }

    // 1. Run PRAGMA integrity_check in a fresh upstream sqlite3 process (triggers real WAL recovery)
    let ic = Command::new("/usr/bin/sqlite3")
        .arg("-batch")
        .arg("-noheader")
        .arg(&db_path)
        .arg("PRAGMA integrity_check;")
        .output();

    let (integrity_ok, integrity_output, ic_err) = match ic {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let combined = if stderr.is_empty() {
                stdout.clone()
            } else if stdout.is_empty() {
                stderr.clone()
            } else {
                format!("{stdout}\n{stderr}")
            };
            let ok = out.status.success() && stdout == "ok" && stderr.is_empty();
            let err = if ok { None } else { Some(combined.clone()) };
            (ok, combined, err)
        }
        Err(e) => (
            false,
            format!("spawn sqlite3 failed: {e}"),
            Some(format!("spawn sqlite3 failed: {e}")),
        ),
    };

    // 2. Read all rows from kv table
    let sel = Command::new("/usr/bin/sqlite3")
        .arg("-batch")
        .arg("-noheader")
        .arg("-separator")
        .arg("\t")
        .arg(&db_path)
        .arg("SELECT k, v FROM kv ORDER BY k;")
        .output();

    let mut entries = BTreeMap::new();
    let mut query_err = ic_err;

    match sel {
        Ok(out) => {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    if let Some((k, v)) = line.split_once('\t') {
                        entries.insert(k.to_string(), v.to_string());
                    }
                }
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let msg = if stderr.is_empty() { stdout } else { stderr };
                // "no such table: kv" is expected if DB creation itself wasn't durable
                if !msg.contains("no such table: kv") && query_err.is_none() {
                    query_err = Some(msg);
                }
            }
        }
        Err(e) => {
            if query_err.is_none() {
                query_err = Some(format!("select spawn failed: {e}"));
            }
        }
    }

    GuestResponse::SqliteState {
        ok: true,
        db_exists: true,
        integrity_ok,
        integrity_output,
        entries,
        error: query_err,
    }
}

fn trigger_writeback_dir(dir: &Path) -> usize {
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count += trigger_writeback_dir(&path);
        } else if path.is_file() {
            if let Ok(f) = File::open(&path) {
                let flags = libc::SYNC_FILE_RANGE_WRITE | libc::SYNC_FILE_RANGE_WAIT_AFTER;
                let rc = unsafe { libc::sync_file_range(f.as_raw_fd(), 0, 0, flags) };
                if rc == 0 {
                    count += 1;
                }
            }
        }
    }
    count
}

fn write_response(writer: &mut File, resp: &GuestResponse) -> io::Result<()> {
    let mut line = serde_json::to_string(resp).map_err(io::Error::other)?;
    line.push('\n');
    writer.write_all(line.as_bytes())?;
    writer.flush()
}

fn parse_args() -> (PathBuf, PathBuf, bool, Option<String>) {
    let mut ctl = PathBuf::from("/dev/vport0p1");
    let mut data = PathBuf::from("/mnt/data");
    let mut mount_ok = true;
    let mut mount_err = None;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--ctl" if i + 1 < args.len() => {
                ctl = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--data" if i + 1 < args.len() => {
                data = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--mount-failed" if i + 1 < args.len() => {
                mount_ok = false;
                mount_err = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    (ctl, data, mount_ok, mount_err)
}

fn main() {
    let start = Instant::now();
    let (ctl_path, data_dir, mount_ok, mount_err) = parse_args();

    let ctl_read = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&ctl_path)
        .unwrap_or_else(|e| {
            eprintln!("nemesis-guest-agent: failed to open {}: {e}", ctl_path.display());
            std::process::exit(1);
        });
    let mut ctl_write = ctl_read.try_clone().unwrap_or_else(|e| {
        eprintln!("nemesis-guest-agent: failed to clone ctl fd: {e}");
        std::process::exit(1);
    });

    let ready = GuestResponse::Ready {
        protocol_version: 1,
        write_cache: read_write_cache(),
        mount_ok,
        mount_err,
        sqlite_version: read_sqlite_version(),
        uptime_ms: start.elapsed().as_millis() as u64,
    };
    if let Err(e) = write_response(&mut ctl_write, &ready) {
        eprintln!("nemesis-guest-agent: failed to send ready: {e}");
        std::process::exit(1);
    }

    let mut reader = BufReader::new(ctl_read);
    let mut sqlite_sess: Option<PersistentSqlite> = None;
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("nemesis-guest-agent: read error: {e}");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: GuestRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_response(
                    &mut ctl_write,
                    &GuestResponse::Error {
                        ok: false,
                        error: format!("invalid request JSON: {e}"),
                    },
                );
                continue;
            }
        };

        let mut should_shutdown = false;
        let resp = match req {
            GuestRequest::Ping => GuestResponse::Pong { ok: true },
            GuestRequest::KvPut { mode, key, value } => {
                match handle_kv_put(&data_dir, mode, &key, &value) {
                    Ok(()) => GuestResponse::Ack {
                        ok: true,
                        key: Some(key),
                        seq: None,
                    },
                    Err(error) => GuestResponse::Error { ok: false, error },
                }
            }
            GuestRequest::KvReadAll => match handle_kv_read_all(&data_dir) {
                Ok(entries) => GuestResponse::KvState { ok: true, entries },
                Err(error) => GuestResponse::Error { ok: false, error },
            },
            GuestRequest::SqliteOpen {
                db,
                journal_mode,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
            } => {
                if let Some(old) = sqlite_sess.take() {
                    old.close();
                }
                match validate_safe_name(&db) {
                    Err(error) => GuestResponse::Error { ok: false, error },
                    Ok(()) => {
                        let db_path = data_dir.join(&db);
                        match PersistentSqlite::open(
                            &db_path,
                            &journal_mode,
                            &synchronous,
                            wal_autocheckpoint,
                            bootstrap_durable,
                        ) {
                            Ok((sess, actual_mode)) => {
                                sqlite_sess = Some(sess);
                                GuestResponse::SqliteOpened {
                                    ok: true,
                                    journal_mode: actual_mode,
                                    synchronous,
                                }
                            }
                            Err(error) => GuestResponse::Error { ok: false, error },
                        }
                    }
                }
            }
            GuestRequest::SqlitePut {
                seq,
                key,
                value,
                checkpoint,
            } => {
                if let Some(sess) = sqlite_sess.as_mut() {
                    let k_esc = escape_sql_str(&key);
                    let v_esc = escape_sql_str(&value);
                    let mut sql = format!(
                        "BEGIN IMMEDIATE;\nINSERT INTO kv(k, v) VALUES('{k_esc}', '{v_esc}') ON CONFLICT(k) DO UPDATE SET v = excluded.v;\nCOMMIT;"
                    );
                    if checkpoint {
                        sql.push_str("\nPRAGMA wal_checkpoint(TRUNCATE);");
                    }
                    match sess.exec_and_wait(&sql) {
                        Ok(_) => GuestResponse::Ack {
                            ok: true,
                            key: Some(key),
                            seq: Some(seq),
                        },
                        Err(error) => GuestResponse::Error { ok: false, error },
                    }
                } else {
                    GuestResponse::Error {
                        ok: false,
                        error: "sqlite session not open".to_string(),
                    }
                }
            }
            GuestRequest::SqliteVerify { db } => handle_sqlite_verify(&data_dir, &db),
            GuestRequest::Exec { program, args } => {
                match Command::new(&program).args(&args).output() {
                    Ok(out) => GuestResponse::ExecResult {
                        ok: out.status.success(),
                        exit_code: out.status.code().unwrap_or(-1),
                        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                    },
                    Err(e) => GuestResponse::Error {
                        ok: false,
                        error: format!("exec {program} failed: {e}"),
                    },
                }
            }
            GuestRequest::Fsck { device } => {
                if let Some(old) = sqlite_sess.take() {
                    old.close();
                }
                let _ = Command::new("/bin/umount").arg(&data_dir).status();
                match Command::new("/sbin/e2fsck")
                    .args(["-f", "-n", &device])
                    .output()
                {
                    Ok(out) => {
                        let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
                        combined.push_str(&String::from_utf8_lossy(&out.stderr));
                        GuestResponse::FsckResult {
                            ok: out.status.success(),
                            exit_code: out.status.code().unwrap_or(-1),
                            output: combined,
                        }
                    }
                    Err(e) => GuestResponse::Error {
                        ok: false,
                        error: format!("e2fsck spawn failed: {e}"),
                    },
                }
            }
            GuestRequest::TriggerWriteback => {
                let files_flushed = trigger_writeback_dir(&data_dir);
                GuestResponse::WritebackDone {
                    ok: true,
                    files_flushed,
                }
            }
            GuestRequest::Shutdown => {
                if let Some(old) = sqlite_sess.take() {
                    old.close();
                }
                let _ = Command::new("/bin/umount").arg(&data_dir).status();
                should_shutdown = true;
                GuestResponse::Bye { ok: true }
            }
        };

        if let Err(e) = write_response(&mut ctl_write, &resp) {
            eprintln!("nemesis-guest-agent: write error: {e}");
            break;
        }
        if should_shutdown {
            break;
        }
    }
}
