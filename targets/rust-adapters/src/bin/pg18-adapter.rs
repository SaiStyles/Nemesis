//! Nemesis GenericPack adapter for PostgreSQL 18 (`18.7-r1` Alpine musl with `liburing`).
//!
//! Runs `initdb` + `postgres` as unprivileged `nobody` (UID 65534, since Postgres refuses UID 0)
//! inside the guest microVM, exercising `io_method=worker` (negative control) and PostgreSQL 18's
//! brand-new asynchronous I/O engine `io_method=io_uring` under power-cut, torn-4k, nested-crash,
//! and live `EIO` faults.

use nemesis_hunt_adapters::{run_adapter, NemesisAdapter, VerifyOutput};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PG_UID: u32 = 65534;
const PG_GID: u32 = 65534;
const PG_SOCK_DIR: &str = "/tmp/pgsock";
const PG_LOG_PATH: &str = "/tmp/nemesis-pg18.log";

#[derive(Debug, Deserialize)]
#[serde(default)]
struct Pg18Cfg {
    io_method: String,
    shared_buffers: String,
    synchronous_commit: String,
    full_page_writes: String,
    fsync: String,
    checkpoint_every: u64,
    wal_level: String,
    bootstrap_durable: bool,
    retry_checkpoint_on_err: bool,
}

impl Default for Pg18Cfg {
    fn default() -> Self {
        Self {
            io_method: "worker".to_string(),
            shared_buffers: "16MB".to_string(),
            synchronous_commit: "on".to_string(),
            full_page_writes: "on".to_string(),
            fsync: "on".to_string(),
            checkpoint_every: 2,
            wal_level: "replica".to_string(),
            bootstrap_durable: false,
            retry_checkpoint_on_err: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<Pg18Cfg, String> {
    if raw.trim().is_empty() {
        return Ok(Pg18Cfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid pg18 config JSON: {e}"))
}

fn pg_env(cmd: &mut Command) {
    cmd.env("LD_LIBRARY_PATH", "/mnt/tools/lib")
        .env("PGSHARE", "/mnt/tools/share/postgresql18")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("TZ", "UTC");
}

fn ensure_pg_dirs(pgdata: &Path) -> Result<(), String> {
    let _ = fs::create_dir_all("/dev/shm");
    let _ = Command::new("/bin/chmod").args(["1777", "/dev/shm"]).status();
    let _ = fs::create_dir_all("/usr/share");
    let _ = fs::create_dir_all("/usr/lib");
    let _ = std::os::unix::fs::symlink("/mnt/tools/share/postgresql18", "/usr/share/postgresql18");
    let _ = std::os::unix::fs::symlink("/mnt/tools/share/icu", "/usr/share/icu");
    let _ = std::os::unix::fs::symlink("/mnt/tools/lib/postgresql18", "/usr/lib/postgresql18");
    fs::create_dir_all(PG_SOCK_DIR).map_err(|e| format!("mkdir pgsock failed: {e}"))?;
    fs::create_dir_all(pgdata).map_err(|e| format!("mkdir pgdata failed: {e}"))?;
    let st = Command::new("/bin/chown")
        .args(["-R", "65534:65534", PG_SOCK_DIR])
        .arg(pgdata)
        .status()
        .map_err(|e| format!("chown failed: {e}"))?;
    if !st.success() {
        return Err(format!("chown exited with {st}"));
    }
    let st2 = Command::new("/bin/chmod")
        .arg("0700")
        .arg(pgdata)
        .status()
        .map_err(|e| format!("chmod pgdata failed: {e}"))?;
    if !st2.success() {
        return Err(format!("chmod pgdata exited with {st2}"));
    }
    Ok(())
}

fn read_tail(path: &str) -> String {
    let b = fs::read(path).unwrap_or_default();
    let s = if b.len() > 2048 {
        &b[b.len() - 2048..]
    } else {
        &b[..]
    };
    String::from_utf8_lossy(s).trim().to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(hex: &str) -> Result<String, String> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("bad hex char {:?}", b[i] as char))?;
        let lo = (b[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("bad hex char {:?}", b[i + 1] as char))?;
        out.push(((hi << 4) | lo) as u8);
    }
    String::from_utf8(out).map_err(|e| format!("invalid utf8 in decoded hex: {e}"))
}

fn run_psql(sql: &str) -> Result<String, String> {
    let mut cmd = Command::new("/mnt/tools/bin/psql");
    pg_env(&mut cmd);
    cmd.uid(PG_UID)
        .gid(PG_GID)
        .args([
            "-h",
            PG_SOCK_DIR,
            "-U",
            "postgres",
            "-d",
            "template1",
            "-X",
            "-q",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ])
        .stdin(Stdio::null());
    let out = cmd.output().map_err(|e| format!("exec psql failed: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(format!("psql failed ({}): {} {}", out.status, stderr, stdout));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

struct PgProc {
    child: Child,
}

impl PgProc {
    fn start(pgdata: &Path, cfg: &Pg18Cfg) -> Result<Self, String> {
        let log_f = File::create(PG_LOG_PATH).map_err(|e| format!("create pg log failed: {e}"))?;
        let log_f2 = log_f.try_clone().map_err(|e| format!("clone log fd failed: {e}"))?;

        let mut cmd = Command::new("/mnt/tools/bin/postgres");
        pg_env(&mut cmd);
        cmd.uid(PG_UID)
            .gid(PG_GID)
            .args([
                "-D",
                pgdata.to_str().ok_or("non-utf8 pgdata")?,
                "-k",
                PG_SOCK_DIR,
                "-h",
                "",
                "-c",
                "listen_addresses=",
                "-c",
                "dynamic_shared_memory_type=mmap",
                "-c",
                "max_connections=16",
                "-c",
                "max_wal_size=32MB",
                "-c",
                "min_wal_size=16MB",
                "-c",
                "wal_init_zero=off",
                "-c",
                "wal_recycle=off",
                "-c",
                &format!("shared_buffers={}", cfg.shared_buffers),
                "-c",
                &format!("io_method={}", cfg.io_method),
                "-c",
                &format!("synchronous_commit={}", cfg.synchronous_commit),
                "-c",
                &format!("full_page_writes={}", cfg.full_page_writes),
                "-c",
                &format!("fsync={}", cfg.fsync),
                "-c",
                &format!("wal_level={}", cfg.wal_level),
                "-c",
                "data_sync_retry=off",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_f2))
            .stderr(Stdio::from(log_f));

        let mut child = cmd.spawn().map_err(|e| format!("spawn postgres failed: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!(
                    "postgres exited during startup ({st}): {}",
                    read_tail(PG_LOG_PATH)
                ));
            }
            if run_psql("SELECT 1;").is_ok() {
                return Ok(Self { child });
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "postgres timed out waiting for readiness: {}",
                    read_tail(PG_LOG_PATH)
                ));
            }
            thread::sleep(Duration::from_millis(40));
        }
    }

    fn stop_fast(&mut self, pgdata: &Path) {
        let mut cmd = Command::new("/mnt/tools/bin/pg_ctl");
        pg_env(&mut cmd);
        let _ = cmd
            .uid(PG_UID)
            .gid(PG_GID)
            .args([
                "-D",
                pgdata.to_str().unwrap_or("/mnt/data/pgdata"),
                "-m",
                "fast",
                "-w",
                "-t",
                "5",
                "stop",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PgProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Pg18Adapter {
    proc: PgProc,
    pgdata: PathBuf,
    cfg: Pg18Cfg,
}

impl NemesisAdapter for Pg18Adapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let pgdata = data_dir.join("pgdata");
        ensure_pg_dirs(&pgdata)?;

        if !pgdata.join("PG_VERSION").exists() {
            // Initialize in tmpfs and drop unused template0/postgres DBs via standard SQL so the
            // cluster fits cleanly (~12 MiB) inside the 32 MiB ext4 NBD test volume with ~16 MiB free.
            let seed_dir = PathBuf::from("/tmp/pgseed");
            let _ = fs::remove_dir_all(&seed_dir);
            fs::create_dir_all(&seed_dir).map_err(|e| format!("mkdir pgseed failed: {e}"))?;
            let _ = Command::new("/bin/chown")
                .args(["-R", "65534:65534"])
                .arg(&seed_dir)
                .status();
            let _ = Command::new("/bin/chmod").arg("0700").arg(&seed_dir).status();

            let mut init = Command::new("/mnt/tools/bin/initdb");
            pg_env(&mut init);
            let out = init
                .uid(PG_UID)
                .gid(PG_GID)
                .args([
                    "-D",
                    seed_dir.to_str().unwrap(),
                    "-U",
                    "postgres",
                    "--auth=trust",
                    "--encoding=UTF8",
                    "--locale=C",
                    "--data-checksums",
                    "--wal-segsize=1",
                    "--no-sync",
                    "-L",
                    "/mnt/tools/share/postgresql18",
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("exec initdb failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "initdb failed ({}): {} {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim(),
                    String::from_utf8_lossy(&out.stdout).trim()
                ));
            }
            {
                let seed_cfg = Pg18Cfg {
                    io_method: "sync".to_string(),
                    fsync: "off".to_string(),
                    ..Pg18Cfg::default()
                };
                let mut sp = PgProc::start(&seed_dir, &seed_cfg)?;
                run_psql("DROP DATABASE IF EXISTS postgres;")?;
                run_psql(
                    "UPDATE pg_database SET datistemplate = false, datallowconn = true WHERE datname = 'template0';",
                )?;
                run_psql("DROP DATABASE IF EXISTS template0;")?;
                run_psql("CHECKPOINT;")?;
                sp.stop_fast(&seed_dir);
            }
            // Copy compact ~12 MiB cluster onto NBD ext4 volume & sync durably
            let _ = fs::remove_dir_all(&pgdata);
            let cp_st = Command::new("/bin/cp")
                .args(["-a"])
                .arg(&seed_dir)
                .arg(&pgdata)
                .status()
                .map_err(|e| format!("cp pgseed -> pgdata failed: {e}"))?;
            let _ = fs::remove_dir_all(&seed_dir);
            if !cp_st.success() {
                return Err(format!("cp pgseed -> pgdata exited with {cp_st}"));
            }
            ensure_pg_dirs(&pgdata)?;
            let _ = Command::new("/bin/sync").status();
        }

        let proc = PgProc::start(&pgdata, &cfg)?;
        run_psql("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);")?;
        if cfg.bootstrap_durable {
            run_psql("CHECKPOINT;")?;
        }
        let info = format!(
            "postgresql-18.7 io_method={} sync={} fpw={} ckpt_every={}",
            cfg.io_method, cfg.synchronous_commit, cfg.full_page_writes, cfg.checkpoint_every
        );
        Ok((Self { proc, pgdata, cfg }, info))
    }

    fn put(&mut self, seq: u64, key: &str, value: &str, delete_key: Option<&str>) -> Result<(), String> {
        if let Ok(Some(st)) = self.proc.child.try_wait() {
            return Err(format!(
                "postgres exited mid-workload ({st}): {}",
                read_tail(PG_LOG_PATH)
            ));
        }
        let k_hex = hex_encode(key.as_bytes());
        let v_hex = hex_encode(value.as_bytes());
        let mut sql = format!(
            "BEGIN; INSERT INTO kv(k, v) VALUES (convert_from(decode('{k_hex}','hex'),'UTF8'), convert_from(decode('{v_hex}','hex'),'UTF8')) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v;"
        );
        if let Some(dk) = delete_key {
            let dk_hex = hex_encode(dk.as_bytes());
            sql.push_str(&format!(
                " DELETE FROM kv WHERE k = convert_from(decode('{dk_hex}','hex'),'UTF8');"
            ));
        }
        sql.push_str(" COMMIT;");
        run_psql(&sql).map_err(|e| format!("seq={seq}: {e}"))?;

        if self.cfg.checkpoint_every > 0 && seq.is_multiple_of(self.cfg.checkpoint_every) {
            if let Err(first_err) = run_psql("CHECKPOINT;") {
                if self.cfg.retry_checkpoint_on_err {
                    run_psql("CHECKPOINT;").map_err(|e2| {
                        format!("seq={seq} checkpoint failed ({first_err}) and retry failed ({e2})")
                    })?;
                } else {
                    return Err(format!("seq={seq} checkpoint failed: {first_err}"));
                }
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        self.proc.stop_fast(&self.pgdata);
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
    let pgdata = data_dir.join("pgdata");
    if !pgdata.exists() {
        return verify_ok("ok (no pgdata yet)".to_string(), BTreeMap::new());
    }
    if !pgdata.join("PG_VERSION").exists() {
        let non_empty = fs::read_dir(&pgdata)
            .map(|mut it| it.next().is_some())
            .unwrap_or(true);
        if non_empty {
            return verify_err("corrupt pgdata: directory is non-empty but PG_VERSION is missing".to_string());
        }
        return verify_ok("ok (empty pgdata dir before initdb)".to_string(), BTreeMap::new());
    }
    if let Err(e) = ensure_pg_dirs(&pgdata) {
        return verify_err(e);
    }
    let mut proc = match PgProc::start(&pgdata, &cfg) {
        Ok(p) => p,
        Err(e) => return verify_err(format!("postgres crash recovery startup failed: {e}")),
    };

    let reg = match run_psql("SELECT COALESCE(to_regclass('public.kv')::text, '');") {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            proc.stop_fast(&pgdata);
            return verify_err(format!("regclass query failed: {e}"));
        }
    };
    if reg.is_empty() {
        proc.stop_fast(&pgdata);
        return verify_ok("ok (table kv not yet created)".to_string(), BTreeMap::new());
    }

    let raw = match run_psql(
        "SET enable_indexscan = off; SET enable_bitmapscan = off; SET enable_indexonlyscan = off; SELECT encode(convert_to(k,'UTF8'),'hex') || '|' || encode(convert_to(v,'UTF8'),'hex') FROM kv ORDER BY k;",
    ) {
        Ok(s) => s,
        Err(e) => {
            proc.stop_fast(&pgdata);
            return verify_err(format!("SeqScan SELECT kv failed (checksum/corruption?): {e}"));
        }
    };

    // Also verify B-tree primary-key index scan matches SeqScan identically!
    let idx_raw = match run_psql(
        "SET enable_seqscan = off; SET enable_bitmapscan = off; SELECT encode(convert_to(k,'UTF8'),'hex') || '|' || encode(convert_to(v,'UTF8'),'hex') FROM kv WHERE k >= '' ORDER BY k;",
    ) {
        Ok(s) => s,
        Err(e) => {
            proc.stop_fast(&pgdata);
            return verify_err(format!("IndexScan SELECT kv failed (B-tree corruption?): {e}"));
        }
    };
    if raw.trim() != idx_raw.trim() {
        proc.stop_fast(&pgdata);
        return verify_err(format!(
            "PostgreSQL SeqScan vs B-tree IndexScan mismatch after crash recovery (seq_lines={}, idx_lines={})",
            raw.lines().count(),
            idx_raw.lines().count()
        ));
    }

    // Force a full checkpoint during verify to trigger any latent page checksum error
    if let Err(e) = run_psql("CHECKPOINT;") {
        proc.stop_fast(&pgdata);
        return verify_err(format!("post-recovery CHECKPOINT failed: {e}"));
    }

    proc.stop_fast(&pgdata);

    if let Ok(pg_log) = fs::read_to_string(PG_LOG_PATH) {
        let lower = pg_log.to_ascii_lowercase();
        for needle in [
            "page verification failed",
            "invalid page in block",
            "checksum",
            "panic:",
            "corrupted",
        ] {
            if lower.contains(needle) {
                return verify_err(format!(
                    "PostgreSQL recovery log reported {needle:?}: {}",
                    read_tail(PG_LOG_PATH)
                ));
            }
        }
    }

    let mut entries = BTreeMap::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let Some((kh, vh)) = l.split_once('|') else {
            return verify_err(format!("malformed kv row from psql: {l:?}"));
        };
        let k = match hex_decode(kh) {
            Ok(x) => x,
            Err(e) => return verify_err(format!("bad key hex: {e}")),
        };
        let v = match hex_decode(vh) {
            Ok(x) => x,
            Err(e) => return verify_err(format!("bad val hex: {e}")),
        };
        if entries.insert(k.clone(), v).is_some() {
            return verify_err(format!("duplicate PK {k:?} after recovery"));
        }
    }

    verify_ok(
        format!(
            "ok (postgresql-18.7 io_method={} recovered {} rows with data-checksums)",
            cfg.io_method,
            entries.len()
        ),
        entries,
    )
}

fn main() {
    run_adapter::<Pg18Adapter>();
}
