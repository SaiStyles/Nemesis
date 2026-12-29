mod cgroup;
mod client_ops;
mod container;
mod coverage;
mod http_client;
mod mock_server;
mod props;

use nemesis_protocol::{
    CmdStreamEventKind, CommandExecTarget, CorruptFileEntry, DuckdbVerifyResult, FileExtent,
    FileExtentMap, FsHealthInfo, GuestMarkerAction, GuestRequest, GuestResponse, KvSyncMode,
    KvVerifyResult, MarkerFence, PackVerifyResult, ReadyInfo, RpcRequest, RpcResponse,
    SqliteVerifyResult, FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_UNWRITTEN, PROTOCOL_VERSION,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DUCKDB_BIN: &str = "/mnt/tools/bin/duckdb";
const SQLITE_BIN: &str = "/usr/bin/sqlite3";
const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_ONESHOT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CMD_STDOUT_BYTES: usize = 256 * 1024;
const MAX_CMD_STDERR_BYTES: usize = 64 * 1024;
const MAX_CMD_LINE_BYTES: usize = 16 * 1024;
const MAX_CMD_RECEIPTS: usize = 4096;
const MAX_CMD_EFFECTS_BYTES: usize = 512 * 1024;

static RUN_CMD_SEQ: AtomicU64 = AtomicU64::new(1);

fn spawn_in_new_pgroup(cmd: &mut Command) -> io::Result<Child> {
    spawn_in_new_pgroup_in_cgroup(cmd, None)
}

fn spawn_in_new_pgroup_in_cgroup(cmd: &mut Command, cgroup_dir: Option<&Path>) -> io::Result<Child> {
    let procs_cstr: Option<Vec<u8>> = cgroup_dir.map(|d| {
        let mut b = d.join("cgroup.procs").to_string_lossy().into_owned().into_bytes();
        b.push(0);
        b
    });
    // SAFETY: setpgid(0, 0) and raw open/write/close on cgroup.procs and /proc/self/oom_score_adj
    // are async-signal-safe. Enters target cgroup BEFORE execve() so 100% of target pages are
    // charged to target memcg, and resets `oom_score_adj` from guest-agent's `-1000` back to `0`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(ref p) = procs_cstr {
                cgroup::enter_self_cgroup_raw(p);
            }
            cgroup::set_self_oom_score_adj_raw(b"0\n");
            Ok(())
        });
    }
    cmd.spawn()
}

fn kill_pgroup_and_reap(child: &mut Child) -> Option<ExitStatus> {
    let pid = child.id() as libc::pid_t;
    if pid > 0 {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    child.wait().ok()
}

fn reap_with_deadline(child: &mut Child, grace: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + grace;
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            // Even after direct child exits, sweep its process group in case a daemon detached.
            let pid = child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            return Some(st);
        }
        if Instant::now() >= deadline {
            return kill_pgroup_and_reap(child);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

struct OneshotOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

enum OneshotErr {
    Spawn(io::Error),
    TimedOut,
    Io(String),
}

fn run_command_with_timeout(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<OneshotOutput, OneshotErr> {
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = spawn_in_new_pgroup(cmd).map_err(OneshotErr::Spawn)?;
    let mut stdin = if stdin_bytes.is_some() {
        let s = child
            .stdin
            .take()
            .ok_or_else(|| OneshotErr::Io("missing child stdin".to_string()))?;
        if let Err(e) = set_nonblocking(s.as_raw_fd()) {
            let _ = kill_pgroup_and_reap(&mut child);
            return Err(OneshotErr::Io(e));
        }
        Some(s)
    } else {
        None
    };
    let in_slice = stdin_bytes.unwrap_or(&[]);
    let mut write_pos = 0usize;
    if in_slice.is_empty() {
        stdin = None;
    }

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| OneshotErr::Io("missing child stdout".to_string()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| OneshotErr::Io("missing child stderr".to_string()))?;

    if let Err(e) = set_nonblocking(stdout.as_raw_fd()).and_then(|()| set_nonblocking(stderr.as_raw_fd())) {
        let _ = kill_pgroup_and_reap(&mut child);
        return Err(OneshotErr::Io(e));
    }

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let mut out_truncated = false;
    let out_fd = stdout.as_raw_fd();
    let err_fd = stderr.as_raw_fd();
    let deadline = Instant::now() + timeout;

    while !(out_eof && err_eof) {
        let now = Instant::now();
        if now >= deadline {
            let _ = stdin.take();
            let _ = kill_pgroup_and_reap(&mut child);
            return Err(OneshotErr::TimedOut);
        }
        let rem_ms = (deadline - now).as_millis().clamp(1, 5_000) as libc::c_int;
        let in_fd = stdin.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1);
        let mut fds = [
            libc::pollfd {
                fd: if out_eof { -1 } else { out_fd },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if err_eof { -1 } else { err_fd },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: in_fd,
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 3, rem_ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            let _ = stdin.take();
            let _ = kill_pgroup_and_reap(&mut child);
            return Err(OneshotErr::Io(format!("poll failed: {e}")));
        }
        if rc == 0 {
            continue;
        }
        if fds[2].revents != 0 {
            if let Some(s) = stdin.as_mut() {
                match s.write(&in_slice[write_pos..]) {
                    Ok(0) => {
                        stdin = None;
                    }
                    Ok(n) => {
                        write_pos += n;
                        if write_pos >= in_slice.len() {
                            stdin = None;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == ErrorKind::BrokenPipe => {
                        stdin = None;
                    }
                    Err(e) => {
                        let _ = stdin.take();
                        let _ = kill_pgroup_and_reap(&mut child);
                        return Err(OneshotErr::Io(format!("stdin write failed: {e}")));
                    }
                }
            }
        }
        if fds[0].revents != 0 {
            match read_nonblocking_capped(
                &mut stdout,
                &mut out_buf,
                MAX_ONESHOT_OUTPUT_BYTES,
                Some(&mut out_truncated),
            ) {
                Ok(true) => {}
                Ok(false) => out_eof = true,
                Err(e) => {
                    let _ = stdin.take();
                    let _ = kill_pgroup_and_reap(&mut child);
                    return Err(OneshotErr::Io(format!("stdout read failed: {e}")));
                }
            }
        }
        if fds[1].revents != 0 {
            match read_nonblocking_capped(&mut stderr, &mut err_buf, MAX_STDERR_BYTES, None) {
                Ok(true) => {}
                Ok(false) => err_eof = true,
                Err(_) => err_eof = true,
            }
        }
    }

    drop(stdin);
    let status = reap_with_deadline(&mut child, Duration::from_millis(500))
        .ok_or_else(|| OneshotErr::Io("failed to reap child exit status".to_string()))?;
    if out_truncated {
        return Err(OneshotErr::Io(format!(
            "child stdout exceeded {MAX_ONESHOT_OUTPUT_BYTES} byte cap (truncated)"
        )));
    }
    Ok(OneshotOutput {
        status,
        stdout: out_buf,
        stderr: err_buf,
    })
}

/// Reusable single-threaded `poll(2)` + dual-stream fenced persistent SQL CLI driver
/// shared cleanly by both `sqlite3` and `duckdb` (eliminates detached stderr thread races).
struct PersistentSqlCli {
    label: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: ChildStderr,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    ack_counter: u64,
    timeout: Duration,
    exited: bool,
}

impl PersistentSqlCli {
    fn spawn(
        label: &'static str,
        bin: &str,
        args: &[&str],
        db_path: &Path,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .arg(db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = spawn_in_new_pgroup(&mut cmd)
            .map_err(|e| format!("failed to spawn {bin}: {e}"))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("missing {label} stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("missing {label} stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| format!("missing {label} stderr"))?;

        if let Err(e) = set_nonblocking(stdin.as_raw_fd())
            .and_then(|()| set_nonblocking(stdout.as_raw_fd()))
            .and_then(|()| set_nonblocking(stderr.as_raw_fd()))
        {
            let _ = kill_pgroup_and_reap(&mut child);
            return Err(e);
        }

        Ok(Self {
            label,
            child,
            stdin: Some(stdin),
            stdout,
            stderr,
            stdout_buf: Vec::new(),
            stderr_buf: Vec::new(),
            ack_counter: 0,
            timeout,
            exited: false,
        })
    }

    fn exec_and_wait(&mut self, sql: &str) -> Result<String, String> {
        self.ack_counter += 1;
        let err_fence = format!("__NEMESIS_ERR_{}__", self.ack_counter);
        let out_fence = format!("__NEMESIS_OUT_{}__", self.ack_counter);
        let full_sql = format!(
            "{sql}\n\
             .output stderr\n\
             SELECT '{err_fence}';\n\
             .output stdout\n\
             SELECT '{out_fence}';\n"
        );
        let sql_bytes = full_sql.as_bytes();
        let mut write_pos = 0usize;
        let in_fd = self
            .stdin
            .as_ref()
            .ok_or_else(|| format!("{} stdin already closed", self.label))?
            .as_raw_fd();

        let mut stdout_done = false;
        let mut stderr_done = false;
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        let mut out_lines = Vec::new();
        let mut err_lines = Vec::new();
        let mut err_bytes = 0usize;

        let out_fd = self.stdout.as_raw_fd();
        let err_fd = self.stderr.as_raw_fd();
        let deadline = Instant::now() + self.timeout;

        while !(stdout_done && stderr_done) {
            while let Some(line) = take_line(&mut self.stdout_buf) {
                if line == out_fence {
                    stdout_done = true;
                    break;
                }
                out_lines.push(line);
            }
            while let Some(line) = take_line(&mut self.stderr_buf) {
                if line == err_fence {
                    stderr_done = true;
                    break;
                }
                if err_bytes < MAX_STDERR_BYTES {
                    err_bytes += line.len() + 1;
                    err_lines.push(line);
                }
            }
            if stdout_done && stderr_done && write_pos >= sql_bytes.len() {
                break;
            }
            // Break whenever no active pipe remains (never call unbounded blocking child.wait()!)
            if (stdout_eof || stdout_done) && (stderr_eof || stderr_done) {
                let _ = self.stdin.take();
                let _ = read_nonblocking_capped(&mut self.stderr, &mut self.stderr_buf, MAX_STDERR_BYTES, None);
                let status = reap_with_deadline(&mut self.child, Duration::from_millis(500));
                self.exited = true;
                let leftover_err = String::from_utf8_lossy(&self.stderr_buf).trim().to_string();
                if !leftover_err.is_empty() && err_bytes < MAX_STDERR_BYTES {
                    err_lines.push(leftover_err);
                }
                return Err(format!(
                    "{} exited unexpectedly ({status:?}): {}",
                    self.label,
                    err_lines.join(" | ")
                ));
            }

            let now = Instant::now();
            if now >= deadline {
                self.close_graceful(false);
                return Err(format!(
                    "timed out waiting for {} fences (stdout_done={stdout_done}, stderr_done={stderr_done}, stderr={:?})",
                    self.label,
                    err_lines.join(" | ")
                ));
            }
            let remaining_ms = (deadline - now).as_millis().clamp(1, 5_000) as libc::c_int;

            let mut fds = [
                libc::pollfd {
                    fd: if stdout_eof || stdout_done { -1 } else { out_fd },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if stderr_eof || stderr_done { -1 } else { err_fd },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if write_pos < sql_bytes.len() {
                        in_fd
                    } else {
                        -1
                    },
                    events: libc::POLLOUT,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 3, remaining_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                self.close_graceful(false);
                return Err(format!("poll on {} pipes failed: {err}", self.label));
            }
            if rc == 0 {
                continue;
            }

            if fds[2].revents != 0 && write_pos < sql_bytes.len() {
                if let Some(stdin) = self.stdin.as_mut() {
                    match stdin.write(&sql_bytes[write_pos..]) {
                        Ok(0) => {
                            self.close_graceful(false);
                            return Err(format!("{} stdin closed mid-write", self.label));
                        }
                        Ok(n) => {
                            write_pos += n;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                        Err(e) => {
                            self.close_graceful(false);
                            return Err(format!("{} write failed: {e}", self.label));
                        }
                    }
                }
            }

            if fds[0].revents != 0 {
                match read_nonblocking_chunk(&mut self.stdout, &mut self.stdout_buf, MAX_ONESHOT_OUTPUT_BYTES) {
                    Ok(true) => {}
                    Ok(false) => stdout_eof = true,
                    Err(e) => {
                        self.close_graceful(false);
                        return Err(format!("{} stdout read failed: {e}", self.label));
                    }
                }
            }
            if fds[1].revents != 0 {
                match read_nonblocking_chunk(&mut self.stderr, &mut self.stderr_buf, MAX_STDERR_BYTES) {
                    Ok(true) => {}
                    Ok(false) => stderr_eof = true,
                    Err(e) => {
                        self.close_graceful(false);
                        return Err(format!("{} stderr read failed: {e}", self.label));
                    }
                }
            }
        }

        if !err_lines.is_empty() {
            // Invalidate session on any SQL/CLI stderr so wedged transactions are never reused
            self.close_graceful(true);
            return Err(format!("{} stderr: {}", self.label, err_lines.join(" | ")));
        }
        Ok(out_lines.join("\n"))
    }

    fn close_graceful(&mut self, send_quit: bool) {
        if self.exited {
            return;
        }
        if let Some(mut stdin) = self.stdin.take() {
            if send_quit {
                let _ = stdin.write(b".quit\n");
            }
            drop(stdin);
        }
        if !send_quit {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGTERM);
                }
            }
        }
        let _ = reap_with_deadline(&mut self.child, Duration::from_millis(500));
        self.exited = true;
    }
}

impl Drop for PersistentSqlCli {
    fn drop(&mut self) {
        self.close_graceful(true);
    }
}

fn open_sqlite(
    db_path: &Path,
    journal_mode: &str,
    synchronous: &str,
    wal_autocheckpoint: i64,
    bootstrap_durable: bool,
    timeout: Duration,
) -> Result<(PersistentSqlCli, String, String), String> {
    let jm_expected = validate_journal_mode(journal_mode)?;
    let sync_expected = validate_synchronous_mode(synchronous)?;

    if bootstrap_durable {
        bootstrap_sqlite(db_path, &jm_expected, timeout)?;
    }

    let mut sess = PersistentSqlCli::spawn(
        "sqlite3",
        SQLITE_BIN,
        &["-batch", "-noheader"],
        db_path,
        timeout,
    )?;
    let init_sql = format!(
        ".bail on\n\
         PRAGMA busy_timeout = 5000;\n\
         PRAGMA journal_mode = {jm_expected};\n\
         PRAGMA synchronous = {sync_expected};\n\
         PRAGMA wal_autocheckpoint = {wal_autocheckpoint};\n\
         CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);\n\
         SELECT '__JM__=' || (SELECT * FROM pragma_journal_mode);\n\
         SELECT '__SYNC__=' || (SELECT * FROM pragma_synchronous);\n"
    );
    let output = sess.exec_and_wait(&init_sql)?;

    let actual_jm = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("__JM__="))
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| format!("failed to verify PRAGMA journal_mode in output: {output:?}"))?;
    let actual_sync_num = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("__SYNC__="))
        .map(|s| s.trim().to_string())
        .ok_or_else(|| format!("failed to verify PRAGMA synchronous in output: {output:?}"))?;

    let expected_sync_num = match sync_expected.as_str() {
        "OFF" => "0",
        "NORMAL" => "1",
        "FULL" => "2",
        "EXTRA" => "3",
        _ => unreachable!(),
    };
    if actual_jm != jm_expected.to_ascii_lowercase() {
        return Err(format!(
            "SQLite journal_mode mismatch: requested {jm_expected}, got {actual_jm}"
        ));
    }
    if actual_sync_num != expected_sync_num {
        return Err(format!(
            "SQLite synchronous mismatch: requested {sync_expected} ({expected_sync_num}), got {actual_sync_num}"
        ));
    }

    Ok((sess, actual_jm, sync_expected))
}

fn bootstrap_sqlite(db_path: &Path, journal_mode: &str, timeout: Duration) -> Result<(), String> {
    let mut seed_inserts = String::new();
    let pad = "B".repeat(1500);
    for i in 1..=16 {
        seed_inserts.push_str(&format!(
            "INSERT OR REPLACE INTO kv(k, v) VALUES('k{i:04}', 'boot_{i:04}_{pad}');\n"
        ));
    }
    let boot_sql = format!(
        ".bail on\n\
         PRAGMA busy_timeout = 5000;\n\
         PRAGMA journal_mode = {journal_mode};\n\
         PRAGMA synchronous = FULL;\n\
         CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);\n\
         BEGIN IMMEDIATE;\n\
         {seed_inserts}\
         COMMIT;\n\
         PRAGMA wal_checkpoint(TRUNCATE);\n"
    );
    let mut cmd = Command::new(SQLITE_BIN);
    cmd.args(["-batch", "-noheader"]).arg(db_path);
    let out = match run_command_with_timeout(&mut cmd, Some(boot_sql.as_bytes()), timeout) {
        Ok(o) => o,
        Err(OneshotErr::Spawn(e)) => return Err(format!("bootstrap sqlite3 spawn failed: {e}")),
        Err(OneshotErr::TimedOut) => return Err("bootstrap sqlite3 timed out".to_string()),
        Err(OneshotErr::Io(e)) => return Err(format!("bootstrap sqlite3 failed: {e}")),
    };
    if !out.status.success() {
        return Err(format!(
            "bootstrap sqlite3 exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    if let Some(last) = stdout_s.lines().rev().find(|l| !l.trim().is_empty()) {
        if let Some(busy) = last.trim().split('|').next() {
            if busy != "0" {
                return Err(format!("bootstrap wal_checkpoint reported busy: {last:?}"));
            }
        }
    }
    File::open(db_path)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("bootstrap fsync db failed: {e}"))?;
    if let Some(parent) = db_path.parent() {
        File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("bootstrap fsync parent dir failed: {e}"))?;
    }
    Ok(())
}

fn open_duckdb(
    db_path: &Path,
    fsync_mode: &str,
    wal_autocheckpoint_entries: u64,
    bootstrap_durable: bool,
    timeout: Duration,
) -> Result<(PersistentSqlCli, String), String> {
    let fsync_expected = validate_duckdb_fsync_mode(fsync_mode)?;

    if bootstrap_durable {
        bootstrap_duckdb(db_path, timeout)?;
    }

    let mut sess = PersistentSqlCli::spawn("duckdb", DUCKDB_BIN, &["-batch"], db_path, timeout)?;
    let mut init_sql = format!(
        ".bail on\n\
         .mode list\n\
         .headers off\n\
         SET memory_limit = '128MB';\n\
         SET threads = 1;\n\
         SET fsync_mode = '{fsync_expected}';\n"
    );
    if wal_autocheckpoint_entries > 0 {
        init_sql.push_str(&format!(
            "SET wal_autocheckpoint_entries = {wal_autocheckpoint_entries};\n"
        ));
    }
    init_sql.push_str(
        "CREATE TABLE IF NOT EXISTS kv (k VARCHAR PRIMARY KEY, v VARCHAR NOT NULL);\n\
         SELECT '__FSYNC__=' || current_setting('fsync_mode');\n",
    );

    let output = sess.exec_and_wait(&init_sql)?;
    let actual_fsync = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("__FSYNC__="))
        .map(|s| s.trim().to_ascii_uppercase())
        .ok_or_else(|| format!("failed to verify DuckDB fsync_mode in output: {output:?}"))?;

    if actual_fsync != fsync_expected {
        return Err(format!(
            "DuckDB fsync_mode mismatch: requested {fsync_expected}, got {actual_fsync}"
        ));
    }
    Ok((sess, actual_fsync))
}

fn bootstrap_duckdb(db_path: &Path, timeout: Duration) -> Result<(), String> {
    let mut seed_inserts = String::new();
    let pad = "B".repeat(1500);
    for i in 1..=16 {
        seed_inserts.push_str(&format!(
            "INSERT INTO kv(k, v) VALUES('k{i:04}', 'boot_{i:04}_{pad}') ON CONFLICT(k) DO UPDATE SET v = excluded.v;\n"
        ));
    }
    let boot_sql = format!(
        ".bail on\n\
         .mode list\n\
         .headers off\n\
         SET memory_limit = '128MB';\n\
         SET threads = 1;\n\
         SET fsync_mode = 'STANDARD';\n\
         CREATE TABLE IF NOT EXISTS kv (k VARCHAR PRIMARY KEY, v VARCHAR NOT NULL);\n\
         BEGIN TRANSACTION;\n\
         {seed_inserts}\
         COMMIT;\n\
         CHECKPOINT;\n"
    );
    let mut cmd = Command::new(DUCKDB_BIN);
    cmd.arg("-batch").arg(db_path);
    let out = match run_command_with_timeout(&mut cmd, Some(boot_sql.as_bytes()), timeout) {
        Ok(o) => o,
        Err(OneshotErr::Spawn(e)) => return Err(format!("bootstrap duckdb spawn failed: {e}")),
        Err(OneshotErr::TimedOut) => return Err("bootstrap duckdb timed out".to_string()),
        Err(OneshotErr::Io(e)) => return Err(format!("bootstrap duckdb failed: {e}")),
    };
    if !out.status.success() {
        return Err(format!(
            "bootstrap duckdb exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    File::open(db_path)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("bootstrap fsync duckdb failed: {e}"))?;
    if let Some(parent) = db_path.parent() {
        File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("bootstrap fsync parent dir failed: {e}"))?;
    }
    Ok(())
}

fn set_nonblocking(fd: i32) -> Result<(), String> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "fcntl F_GETFL failed: {}",
            io::Error::last_os_error()
        ));
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(format!(
            "fcntl F_SETFL failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn read_nonblocking_capped(
    src: &mut impl Read,
    dst: &mut Vec<u8>,
    cap: usize,
    truncated_out: Option<&mut bool>,
) -> io::Result<bool> {
    let mut tmp = [0u8; 4096];
    let mut got_eof = false;
    let mut trunc = truncated_out;
    loop {
        match src.read(&mut tmp) {
            Ok(0) => {
                got_eof = true;
                break;
            }
            Ok(n) => {
                // Always drain pipe to prevent child SIGPIPE/blocking, cap RAM stored in `dst`,
                // and flag truncation explicitly when requested (`K-5`).
                if dst.len() < cap {
                    let take = (cap - dst.len()).min(n);
                    dst.extend_from_slice(&tmp[..take]);
                    if take < n {
                        if let Some(t) = trunc.as_deref_mut() {
                            *t = true;
                        }
                    }
                } else if let Some(t) = trunc.as_deref_mut() {
                    *t = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(!got_eof)
}

/// Non-blocking line-safe chunk reader for fenced persistent streams:
/// pauses reading once `dst.len() >= max_buf` so the caller can drain lines via `take_line()`
/// without ever discarding fence tokens during >64 KiB output bursts.
/// If a single unterminated line exceeds `max_buf`, trims its prefix while keeping a 128B tail.
fn read_nonblocking_chunk(
    src: &mut impl Read,
    dst: &mut Vec<u8>,
    max_buf: usize,
) -> io::Result<bool> {
    let mut tmp = [0u8; 4096];
    let mut got_eof = false;
    while dst.len() < max_buf {
        let want = (max_buf - dst.len()).min(tmp.len());
        match src.read(&mut tmp[..want]) {
            Ok(0) => {
                got_eof = true;
                break;
            }
            Ok(n) => {
                dst.extend_from_slice(&tmp[..n]);
                if tmp[..n].contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if dst.len() >= max_buf && !dst.contains(&b'\n') && dst.len() > 128 {
        let drop_n = dst.len() - 128;
        dst.drain(..drop_n);
    }
    Ok(!got_eof)
}

fn take_line(buf: &mut Vec<u8>) -> Option<String> {
    let pos = buf.iter().position(|&b| b == b'\n')?;
    let mut line: Vec<u8> = buf.drain(..=pos).collect();
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Some(String::from_utf8_lossy(&line).into_owned())
}

fn validate_journal_mode(raw: &str) -> Result<String, String> {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "WAL" | "DELETE" | "TRUNCATE" | "PERSIST" | "MEMORY" | "OFF" => Ok(up),
        _ => Err(format!("unsupported SQLite journal_mode: {raw:?}")),
    }
}

fn validate_synchronous_mode(raw: &str) -> Result<String, String> {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "OFF" | "NORMAL" | "FULL" | "EXTRA" => Ok(up),
        _ => Err(format!("unsupported SQLite synchronous mode: {raw:?}")),
    }
}

fn validate_duckdb_fsync_mode(raw: &str) -> Result<String, String> {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "STANDARD" | "FULL" | "NONE" => Ok(up),
        _ => Err(format!("unsupported DuckDB fsync_mode: {raw:?}")),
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
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string ({} bytes)", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(pair[0])?;
        let lo = from_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

fn read_write_cache(block_name: &str) -> String {
    fs::read_to_string(format!("/sys/block/{block_name}/queue/write_cache"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|e| format!("unreadable: {e}"))
}

const FS_IOC_FIEMAP: libc::Ioctl = 0xC020_660B_u32 as libc::Ioctl;
const XFS_IOC_FSCOUNTS: libc::Ioctl = 0x8020_5871_u32 as libc::Ioctl;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FiemapExtentRaw {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FiemapHeaderRaw {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
}

#[repr(C)]
struct FiemapBatchRaw {
    header: FiemapHeaderRaw,
    extents: [FiemapExtentRaw; 64],
}

const _: () = assert!(std::mem::size_of::<FiemapHeaderRaw>() == 32);
const _: () = assert!(std::mem::size_of::<FiemapExtentRaw>() == 56);

fn merge_fs_health(dst: &mut FsHealthInfo, other: &FsHealthInfo) {
    dst.remounted_ro |= other.remounted_ro;
    dst.fs_shutdown |= other.fs_shutdown;
    dst.fs_errors_count = dst.fs_errors_count.max(other.fs_errors_count);
    if dst.detail.is_none() {
        dst.detail = other.detail.clone();
    }
}

fn sum_fs_health(dst: &mut FsHealthInfo, other: &FsHealthInfo) {
    dst.remounted_ro |= other.remounted_ro;
    dst.fs_shutdown |= other.fs_shutdown;
    dst.fs_errors_count = dst.fs_errors_count.saturating_add(other.fs_errors_count);
    if dst.detail.is_none() {
        dst.detail = other.detail.clone();
    }
}

fn strip_printk_prefix(line: &str) -> &str {
    let mut s = line.trim();
    if let Some(rest) = s.strip_prefix('<') {
        if let Some(idx) = rest.find('>') {
            s = rest[idx + 1..].trim_start();
        }
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let inside = rest[..idx].trim();
            if !inside.is_empty()
                && inside
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b' ')
            {
                s = rest[idx + 1..].trim_start();
            }
        }
    }
    s
}

/// Pure, case-insensitive XFS klog classifier with deterministic printk timestamp stripping.
fn classify_xfs_klog(text: &str, block_name: &str) -> (bool, u64, Option<String>) {
    let prefix_l = format!("xfs ({})", block_name.to_ascii_lowercase());
    let mut shutdown = false;
    let mut count = 0u64;
    let mut last_line: Option<String> = None;
    for raw_line in text.lines() {
        let stripped = strip_printk_prefix(raw_line);
        let lower = stripped.to_ascii_lowercase();
        if !lower.contains(&prefix_l) {
            continue;
        }
        let is_shutdown = lower.contains("shutting down filesystem")
            || lower.contains("xfs_do_force_shutdown")
            || lower.contains("filesystem shutdown");
        let is_err = is_shutdown
            || lower.contains("corruption")
            || lower.contains("metadata crc error")
            || lower.contains("log i/o error")
            || lower.contains("i/o error")
            || lower.contains("efscorrupted")
            || lower.contains("internal error");
        if is_shutdown {
            shutdown = true;
        }
        if is_err {
            count = count.saturating_add(1);
            last_line = Some(stripped.to_string());
        }
    }
    (shutdown, count, last_line)
}

fn read_xfs_klog_errors(block_name: &str) -> (bool, u64, Option<String>) {
    let mut buf = vec![0u8; 64 * 1024];
    // SYSLOG_ACTION_READ_ALL (3): non-destructive read of kernel ring buffer.
    let n = unsafe {
        libc::syscall(
            libc::SYS_syslog,
            3 as libc::c_int,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len() as libc::c_int,
        )
    };
    if n <= 0 {
        return (false, 0, None);
    }
    let text = String::from_utf8_lossy(&buf[..(n as usize).min(buf.len())]);
    classify_xfs_klog(&text, block_name)
}

#[cfg(test)]
mod xfs_klog_tests {
    use super::*;

    #[test]
    fn xfs_klog_catches_lowercase_metadata_corruption_and_strips_printk_timestamps() {
        let log = "<3>[   1.234567] XFS (vda): Metadata corruption detected at xfs_dir3_block_read_verify+0x12/0x40\n";
        let (shut, cnt, detail) = classify_xfs_klog(log, "vda");
        assert!(!shut);
        assert_eq!(cnt, 1);
        assert_eq!(
            detail.as_deref(),
            Some("XFS (vda): Metadata corruption detected at xfs_dir3_block_read_verify+0x12/0x40")
        );
    }
}

fn probe_xfs_shutdown_ioctl(mount_point: &Path) -> Option<String> {
    let Ok(c_path) = std::ffi::CString::new(mount_point.to_string_lossy().as_bytes()) else {
        return None;
    };
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EIO | libc::EUCLEAN | libc::ESHUTDOWN)) {
            return Some(format!("open({}): {err}", mount_point.display()));
        }
        return None;
    }
    let mut counts = [0u64; 4];
    let rc_ioctl = unsafe { libc::ioctl(fd, XFS_IOC_FSCOUNTS, counts.as_mut_ptr()) };
    let ioctl_err = if rc_ioctl < 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    let mut svfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc_stat = unsafe { libc::fstatvfs(fd, &mut svfs) };
    let stat_err = if rc_stat < 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    unsafe {
        libc::close(fd);
    }
    for code in [ioctl_err, stat_err].into_iter().flatten() {
        if matches!(code, libc::EIO | libc::EUCLEAN | libc::ESHUTDOWN) {
            return Some(format!("xfs ioctl/fstatvfs errno={code}"));
        }
    }
    None
}

fn read_fs_health(mount_point: &Path, block_name: &str, fs_type: &str) -> FsHealthInfo {
    let mp = mount_point.to_string_lossy();
    let mut actual_fs = fs_type.to_string();
    let remounted_ro = fs::read_to_string("/proc/mounts")
        .map(|content| {
            content.lines().any(|line| {
                let mut cols = line.split_whitespace();
                let _dev = cols.next();
                let target = cols.next();
                let fstype = cols.next();
                let opts = cols.next();
                if target == Some(mp.as_ref()) {
                    if let Some(ft) = fstype {
                        actual_fs = ft.to_string();
                    }
                    opts.is_some_and(|o| o.split(',').any(|tok| tok == "ro"))
                } else {
                    false
                }
            })
        })
        .unwrap_or(false);

    if actual_fs == "xfs" {
        let ioctl_shutdown = probe_xfs_shutdown_ioctl(mount_point);
        let (klog_shutdown, klog_errs, klog_detail) = read_xfs_klog_errors(block_name);
        let fs_shutdown = remounted_ro || ioctl_shutdown.is_some() || klog_shutdown;
        let fs_errors_count = if fs_shutdown {
            klog_errs.max(1)
        } else {
            klog_errs
        };
        let detail = ioctl_shutdown.or(klog_detail);
        FsHealthInfo {
            fs_type: "xfs".to_string(),
            remounted_ro,
            fs_shutdown,
            fs_errors_count,
            detail,
        }
    } else {
        let errors_count = fs::read_to_string(format!("/sys/fs/ext4/{block_name}/errors_count"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        FsHealthInfo {
            fs_type: actual_fs,
            remounted_ro,
            fs_shutdown: remounted_ro,
            fs_errors_count: errors_count,
            detail: None,
        }
    }
}

fn quiesce_block_inflight(block_name: &str) -> bool {
    let path = format!("/sys/block/{block_name}/inflight");
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        let Ok(raw) = fs::read_to_string(&path) else {
            return false;
        };
        let mut cols = raw.split_whitespace();
        let reads = cols.next().and_then(|s| s.parse::<u64>().ok());
        let writes = cols.next().and_then(|s| s.parse::<u64>().ok());
        if matches!((reads, writes), (Some(0), Some(0))) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn check_fd_range_all_zero(fd: libc::c_int, start: u64, end: u64) -> Option<bool> {
    const MAX_ZERO_PROBE_BYTES: u64 = 16 * 1024 * 1024;
    if end <= start {
        return Some(true);
    }
    if end.saturating_sub(start) > MAX_ZERO_PROBE_BYTES {
        return None;
    }
    let mut buf = [0u8; 4096];
    let mut pos = start;
    while pos < end {
        let to_read = ((end - pos) as usize).min(buf.len());
        let n = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                to_read,
                pos as libc::off_t,
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        if buf[..(n as usize)].iter().any(|&b| b != 0) {
            return Some(false);
        }
        pos = pos.saturating_add(n as u64);
    }
    Some(true)
}

fn open_noatime_readonly(
    dir_fd: libc::c_int,
    name: &std::ffi::CStr,
    extra_flags: libc::c_int,
) -> libc::c_int {
    let base = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | extra_flags;
    let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), base | libc::O_NOATIME) };
    if fd >= 0 {
        return fd;
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        return unsafe { libc::openat(dir_fd, name.as_ptr(), base) };
    }
    -1
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct FileHashOutcome {
    content_sha256: Option<String>,
    page_hashes: Vec<String>,
    all_zero: bool,
    hash_skipped: bool,
    read_error: Option<String>,
}

/// Read-only `pread(2)` content & 4 KiB page SHA-256 hasher (zero file-offset or atime mutation).
/// Caps each file at 16 MiB, total scan at 64 MiB, and per-page hashes at 256 pages (1 MiB).
fn read_file_hashes_from_fd(
    fd: libc::c_int,
    size_bytes: u64,
    total_budget: &mut usize,
) -> FileHashOutcome {
    use sha2::{Digest, Sha256};
    const MAX_HASH_BYTES_PER_FILE: u64 = 16 * 1024 * 1024;
    const MAX_PAGE_HASHES_PER_FILE: usize = 256;
    const PAGE_SIZE: usize = 4096;

    if size_bytes == 0 {
        let empty = Sha256::digest([]);
        return FileHashOutcome {
            content_sha256: Some(hex_encode_bytes(&empty)),
            page_hashes: Vec::new(),
            all_zero: false,
            hash_skipped: false,
            read_error: None,
        };
    }
    if size_bytes > MAX_HASH_BYTES_PER_FILE || (size_bytes as usize) > *total_budget {
        return FileHashOutcome {
            content_sha256: None,
            page_hashes: Vec::new(),
            all_zero: false,
            hash_skipped: true,
            read_error: None,
        };
    }

    let mut full = Sha256::new();
    let mut page_hashes = Vec::new();
    let mut any_nonzero = false;
    let mut buf = [0u8; PAGE_SIZE];
    let mut off: u64 = 0;

    while off < size_bytes {
        let want = ((size_bytes - off) as usize).min(PAGE_SIZE);
        let mut filled = 0usize;
        while filled < want {
            let n = unsafe {
                libc::pread(
                    fd,
                    buf[filled..want].as_mut_ptr() as *mut libc::c_void,
                    want - filled,
                    (off + filled as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return FileHashOutcome {
                    content_sha256: None,
                    page_hashes: Vec::new(),
                    all_zero: false,
                    hash_skipped: false,
                    read_error: Some(format!("pread error at offset {off}: {err}")),
                };
            }
            if n == 0 {
                break;
            }
            filled += n as usize;
        }
        if filled == 0 {
            break;
        }
        let slice = &buf[..filled];
        full.update(slice);
        if !any_nonzero && slice.iter().any(|&b| b != 0) {
            any_nonzero = true;
        }
        if page_hashes.len() < MAX_PAGE_HASHES_PER_FILE {
            let pd = Sha256::digest(slice);
            page_hashes.push(hex_encode_bytes(&pd[..8]));
        }
        *total_budget = total_budget.saturating_sub(filled);
        off = off.saturating_add(filled as u64);
    }

    // If the file shrank concurrently between `fstat` and `pread`, never report a false
    // `all_zero = true` or a prefix hash paired with a stale `size_bytes`.
    if off < size_bytes {
        return FileHashOutcome {
            content_sha256: None,
            page_hashes: Vec::new(),
            all_zero: false,
            hash_skipped: true,
            read_error: None,
        };
    }

    let digest = full.finalize();
    FileHashOutcome {
        content_sha256: Some(hex_encode_bytes(&digest)),
        page_hashes,
        all_zero: off > 0 && !any_nonzero,
        hash_skipped: false,
        read_error: None,
    }
}

fn scan_fd_fiemap(
    fd: libc::c_int,
    size_bytes: u64,
    rel_path: String,
    probe_unwritten_zeros: bool,
    include_hashes: bool,
    hash_budget: &mut usize,
) -> FileExtentMap {
    let mut extents = Vec::new();
    let mut next_start: u64 = 0;
    let mut hit_last = true;
    const MAX_EXTENTS_PER_FILE: usize = 256;
    while extents.len() < MAX_EXTENTS_PER_FILE {
        let mut batch = FiemapBatchRaw {
            header: FiemapHeaderRaw {
                fm_start: next_start,
                fm_length: u64::MAX.saturating_sub(next_start),
                // NEVER set FIEMAP_FLAG_SYNC: read extent tree strictly read-only.
                fm_flags: 0,
                fm_mapped_extents: 0,
                fm_extent_count: 64,
                fm_reserved: 0,
            },
            extents: [FiemapExtentRaw::default(); 64],
        };
        let rc = unsafe { libc::ioctl(fd, FS_IOC_FIEMAP, &mut batch as *mut FiemapBatchRaw) };
        if rc < 0 {
            break;
        }
        let mapped = (batch.header.fm_mapped_extents as usize).min(64);
        if mapped == 0 {
            break;
        }
        hit_last = false;
        let mut advanced_end = next_start;
        for raw in &batch.extents[..mapped] {
            let vfs_all_zero = if probe_unwritten_zeros
                && (raw.fe_flags & FIEMAP_EXTENT_UNWRITTEN) != 0
                && raw.fe_logical < size_bytes
            {
                let end = raw
                    .fe_logical
                    .saturating_add(raw.fe_length)
                    .min(size_bytes);
                check_fd_range_all_zero(fd, raw.fe_logical, end)
            } else {
                None
            };
            extents.push(FileExtent {
                logical_offset: raw.fe_logical,
                physical_offset: raw.fe_physical,
                length: raw.fe_length,
                flags: raw.fe_flags,
                vfs_all_zero,
            });
            advanced_end = raw.fe_logical.saturating_add(raw.fe_length);
            if (raw.fe_flags & FIEMAP_EXTENT_LAST) != 0 {
                hit_last = true;
                break;
            }
            if extents.len() >= MAX_EXTENTS_PER_FILE {
                break;
            }
        }
        if hit_last || advanced_end <= next_start {
            break;
        }
        next_start = advanced_end;
    }
    let extents_truncated = extents.len() >= MAX_EXTENTS_PER_FILE && !hit_last;

    let hash = if include_hashes {
        read_file_hashes_from_fd(fd, size_bytes, hash_budget)
    } else {
        FileHashOutcome {
            content_sha256: None,
            page_hashes: Vec::new(),
            all_zero: false,
            hash_skipped: false,
            read_error: None,
        }
    };

    FileExtentMap {
        rel_path,
        size_bytes,
        extents,
        content_sha256: hash.content_sha256,
        page_hashes: hash.page_hashes,
        all_zero: hash.all_zero,
        hash_skipped: hash.hash_skipped,
        read_error: hash.read_error,
        extents_truncated,
    }
}

/// Safely walk a validated relative path component-by-component starting from `data_dir` using
/// `openat(O_NOFOLLOW | O_NONBLOCK)` so intermediate symlinks can NEVER escape `/mnt/data`.
fn open_confined_under_data_dir(
    data_dir: &Path,
    components: &[&std::ffi::OsStr],
) -> Option<(libc::c_int, libc::stat)> {
    use std::os::unix::ffi::OsStrExt;
    let c_root = std::ffi::CString::new(data_dir.as_os_str().as_bytes()).ok()?;
    let mut cur_fd = open_noatime_readonly(libc::AT_FDCWD, &c_root, libc::O_DIRECTORY);
    if cur_fd < 0 {
        return None;
    }
    for (idx, comp) in components.iter().enumerate() {
        let Ok(c_comp) = std::ffi::CString::new(comp.as_bytes()) else {
            unsafe { libc::close(cur_fd) };
            return None;
        };
        let is_last = idx + 1 == components.len();
        let extra = if is_last { 0 } else { libc::O_DIRECTORY };
        let next_fd = open_noatime_readonly(cur_fd, &c_comp, extra);
        unsafe { libc::close(cur_fd) };
        if next_fd < 0 {
            return None;
        }
        cur_fd = next_fd;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(cur_fd, &mut st) } != 0 {
        unsafe { libc::close(cur_fd) };
        return None;
    }
    Some((cur_fd, st))
}

#[allow(clippy::too_many_arguments)]
fn collect_fiemap_dir_fd(
    dir_fd: libc::c_int,
    rel_prefix: &str,
    max_files: usize,
    probe_unwritten_zeros: bool,
    include_hashes: bool,
    hash_budget: &mut usize,
    out: &mut Vec<FileExtentMap>,
    truncated: &mut bool,
    depth: usize,
) {
    if depth > 16 {
        *truncated = true;
        return;
    }
    if out.len() >= max_files {
        return;
    }
    // `fdopendir` takes ownership of `dup_fd`, so duplicate `dir_fd` first.
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return;
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe {
            libc::close(dup_fd);
        }
        return;
    }
    let mut names: Vec<std::ffi::CString> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let cname = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let b = cname.to_bytes();
        if b == b"." || b == b".." || b == b"lost+found" || b == b".nemesis-enospc-filler" {
            continue;
        }
        names.push(cname.to_owned());
    }
    unsafe {
        libc::closedir(dirp);
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    for cname in names {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            continue;
        }
        let mode = st.st_mode & libc::S_IFMT;
        if mode == libc::S_IFLNK {
            continue;
        }
        let name_str = cname.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        if mode == libc::S_IFDIR {
            if out.len() >= max_files {
                // Only set truncated if there is actually a regular file inside, or bail if cap reached.
                let child_fd = open_noatime_readonly(dir_fd, &cname, libc::O_DIRECTORY);
                if child_fd >= 0 {
                    // Check cheaply if directory is non-empty; conservative mark truncated only if non-empty.
                    let mut probe_out = Vec::new();
                    let mut dummy_budget = 0usize;
                    collect_fiemap_dir_fd(
                        child_fd,
                        &rel,
                        1,
                        false,
                        false,
                        &mut dummy_budget,
                        &mut probe_out,
                        truncated,
                        depth + 1,
                    );
                    if !probe_out.is_empty() {
                        *truncated = true;
                    }
                    unsafe {
                        libc::close(child_fd);
                    }
                }
                if *truncated {
                    return;
                }
                continue;
            }
            let child_fd = open_noatime_readonly(dir_fd, &cname, libc::O_DIRECTORY);
            if child_fd >= 0 {
                collect_fiemap_dir_fd(
                    child_fd,
                    &rel,
                    max_files,
                    probe_unwritten_zeros,
                    include_hashes,
                    hash_budget,
                    out,
                    truncated,
                    depth + 1,
                );
                unsafe {
                    libc::close(child_fd);
                }
            }
        } else if mode == libc::S_IFREG {
            if out.len() >= max_files {
                *truncated = true;
                return;
            }
            let file_fd = open_noatime_readonly(dir_fd, &cname, 0);
            if file_fd >= 0 {
                let mut fst: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(file_fd, &mut fst) } == 0
                    && (fst.st_mode & libc::S_IFMT) == libc::S_IFREG
                {
                    out.push(scan_fd_fiemap(
                        file_fd,
                        fst.st_size.max(0) as u64,
                        rel,
                        probe_unwritten_zeros,
                        include_hashes,
                        hash_budget,
                    ));
                }
                unsafe {
                    libc::close(file_fd);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_fiemap_dir(
    root: &Path,
    dir: &Path,
    max_files: usize,
    probe_unwritten_zeros: bool,
    include_hashes: bool,
    hash_budget: &mut usize,
    out: &mut Vec<FileExtentMap>,
    truncated: &mut bool,
    depth: usize,
) {
    let Ok(c_dir) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) else {
        return;
    };
    let dir_fd = open_noatime_readonly(libc::AT_FDCWD, &c_dir, libc::O_DIRECTORY);
    if dir_fd < 0 {
        return;
    }
    let rel_prefix = dir
        .strip_prefix(root)
        .map(|r| r.to_string_lossy().into_owned())
        .unwrap_or_default();
    collect_fiemap_dir_fd(
        dir_fd,
        &rel_prefix,
        max_files,
        probe_unwritten_zeros,
        include_hashes,
        hash_budget,
        out,
        truncated,
        depth,
    );
    unsafe {
        libc::close(dir_fd);
    }
}

fn handle_fiemap_scan(
    data_dir: &Path,
    rel_path: Option<&str>,
    max_files: usize,
    probe_unwritten_zeros: bool,
    include_hashes: bool,
) -> GuestResponse {
    const MAX_HASH_BYTES_TOTAL: usize = 64 * 1024 * 1024;
    let cap = max_files.clamp(1, 512);
    let mut files = Vec::new();
    let mut truncated = false;
    let mut hash_budget = MAX_HASH_BYTES_TOTAL;
    if let Some(rel) = rel_path {
        let trimmed = rel.trim_matches('/');
        if trimmed.is_empty() {
            return GuestResponse::FiemapResult {
                ok: false,
                files: Vec::new(),
                truncated: false,
                error: Some(format!("invalid fiemap rel_path: {rel:?}")),
            };
        }
        let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
        for c in Path::new(trimmed).components() {
            match c {
                std::path::Component::Normal(s) => comps.push(s),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => {
                    return GuestResponse::FiemapResult {
                        ok: false,
                        files: Vec::new(),
                        truncated: false,
                        error: Some(format!("invalid fiemap rel_path: {rel:?}")),
                    };
                }
            }
        }
        if comps.is_empty() {
            return GuestResponse::FiemapResult {
                ok: false,
                files: Vec::new(),
                truncated: false,
                error: Some(format!("invalid fiemap rel_path: {rel:?}")),
            };
        }
        let normalized_rel = comps
            .iter()
            .map(|c| c.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if let Some((fd, st)) = open_confined_under_data_dir(data_dir, &comps) {
            let mode = st.st_mode & libc::S_IFMT;
            if mode == libc::S_IFDIR {
                collect_fiemap_dir_fd(
                    fd,
                    &normalized_rel,
                    cap,
                    probe_unwritten_zeros,
                    include_hashes,
                    &mut hash_budget,
                    &mut files,
                    &mut truncated,
                    0,
                );
            } else if mode == libc::S_IFREG {
                files.push(scan_fd_fiemap(
                    fd,
                    st.st_size.max(0) as u64,
                    normalized_rel,
                    probe_unwritten_zeros,
                    include_hashes,
                    &mut hash_budget,
                ));
            }
            unsafe {
                libc::close(fd);
            }
        }
    } else {
        collect_fiemap_dir(
            data_dir,
            data_dir,
            cap,
            probe_unwritten_zeros,
            include_hashes,
            &mut hash_budget,
            &mut files,
            &mut truncated,
            0,
        );
    }
    GuestResponse::FiemapResult {
        ok: true,
        files,
        truncated,
        error: None,
    }
}

fn read_cmd_version(bin: &str) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace().next().map(|v| v.to_string())
}

fn validate_safe_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.starts_with('-')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("invalid identifier/filename: {name:?}"));
    }
    Ok(())
}

fn handle_kv_put(data_dir: &Path, mode: KvSyncMode, key: &str, value: &str) -> Result<(), String> {
    validate_safe_name(key)?;
    let kv_dir = data_dir.join("kv");
    match fs::symlink_metadata(&kv_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err("kv path exists but is not a directory".to_string()),
        Err(e) if e.kind() == ErrorKind::NotFound => {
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
        Err(e) => return Err(format!("stat kv_dir failed: {e}")),
    }

    let final_path = kv_dir.join(format!("{key}.val"));
    match mode {
        KvSyncMode::NaiveNoFsync => {
            let mut f = File::create(&final_path).map_err(|e| format!("create failed: {e}"))?;
            f.write_all(value.as_bytes())
                .map_err(|e| format!("write failed: {e}"))?;
        }
        KvSyncMode::NoDirFsync => {
            let tmp_path = kv_dir.join(format!("{key}.tmp"));
            {
                let mut f =
                    File::create(&tmp_path).map_err(|e| format!("create tmp failed: {e}"))?;
                f.write_all(value.as_bytes())
                    .map_err(|e| format!("write tmp failed: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("fsync tmp failed: {e}"))?;
            }
            fs::rename(&tmp_path, &final_path).map_err(|e| format!("rename failed: {e}"))?;
        }
        KvSyncMode::FullFsync => {
            let tmp_path = kv_dir.join(format!("{key}.tmp"));
            {
                let mut f =
                    File::create(&tmp_path).map_err(|e| format!("create tmp failed: {e}"))?;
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

fn handle_kv_read_all(data_dir: &Path, block_name: &str, fs_type: &str) -> KvVerifyResult {
    let mut fs_health = read_fs_health(data_dir, block_name, fs_type);
    let kv_dir = data_dir.join("kv");
    let mut entries = BTreeMap::new();
    let mut corrupt_files = Vec::new();
    let mut dir_exists = false;
    let mut error = None;

    match fs::symlink_metadata(&kv_dir) {
        Ok(meta) if meta.is_dir() => {
            dir_exists = true;
            match fs::read_dir(&kv_dir) {
                Ok(dir_iter) => {
                    for item in dir_iter {
                        match item {
                            Ok(entry) => {
                                let os_name = entry.file_name();
                                let Some(name) = os_name.to_str() else {
                                    corrupt_files.push(CorruptFileEntry {
                                        name: os_name.to_string_lossy().into_owned(),
                                        reason: "non-UTF-8 filename in kv dir".to_string(),
                                    });
                                    continue;
                                };
                                let Some(key) = name.strip_suffix(".val") else {
                                    continue;
                                };
                                let path = entry.path();
                                match entry.file_type() {
                                    Ok(ft) if ft.is_file() => match fs::read(&path) {
                                        Ok(bytes) => match String::from_utf8(bytes) {
                                            Ok(val) => {
                                                entries.insert(key.to_string(), val);
                                            }
                                            Err(e) => {
                                                corrupt_files.push(CorruptFileEntry {
                                                    name: name.to_string(),
                                                    reason: format!("invalid UTF-8 bytes ({e})"),
                                                });
                                            }
                                        },
                                        Err(e) => {
                                            corrupt_files.push(CorruptFileEntry {
                                                name: name.to_string(),
                                                reason: format!("read error: {e}"),
                                            });
                                        }
                                    },
                                    Ok(_) => {
                                        corrupt_files.push(CorruptFileEntry {
                                            name: name.to_string(),
                                            reason: "expected regular file for .val".to_string(),
                                        });
                                    }
                                    Err(e) => {
                                        corrupt_files.push(CorruptFileEntry {
                                            name: name.to_string(),
                                            reason: format!("file_type error: {e}"),
                                        });
                                    }
                                }
                            }
                            Err(e) => {
                                error = Some(format!("read_dir entry failed: {e}"));
                            }
                        }
                    }
                }
                Err(e) => {
                    error = Some(format!("read_dir kv failed: {e}"));
                }
            }
        }
        Ok(_) => {
            error = Some("kv path exists but is not a directory".to_string());
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            dir_exists = false;
        }
        Err(e) => {
            error = Some(format!("stat kv dir failed: {e}"));
        }
    }

    // Re-read filesystem health AFTER scanning kv_dir so read-triggered errors are captured.
    let post_health = read_fs_health(data_dir, block_name, fs_type);
    merge_fs_health(&mut fs_health, &post_health);

    // Report raw `fs_errors_count` separately; nemesis-oracle enforces == 0 (or delta == 0 after live EIO).
    let integrity_ok =
        error.is_none() && corrupt_files.is_empty() && !fs_health.remounted_ro && !fs_health.fs_shutdown;

    KvVerifyResult {
        dir_exists,
        integrity_ok,
        corrupt_files,
        entries,
        fs_health,
        error,
    }
}

fn validate_safe_rel_db_path(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 200
        || name.starts_with('/')
        || name.starts_with('-')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        return Err(format!("invalid relative sqlite db path: {name:?}"));
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid path segment in sqlite db path: {name:?}"));
        }
    }
    Ok(())
}

fn handle_sqlite_verify(
    data_dir: &Path,
    db: &str,
    integrity_only: bool,
    block_name: &str,
    fs_type: &str,
    timeout: Duration,
) -> GuestResponse {
    if let Err(e) = validate_safe_rel_db_path(db) {
        return GuestResponse::Error { ok: false, error: e };
    }
    let mut fs_health = read_fs_health(data_dir, block_name, fs_type);
    let db_path = data_dir.join(db);
    if db_path.exists() {
        if let (Ok(canon_root), Ok(canon_db)) =
            (fs::canonicalize(data_dir), fs::canonicalize(&db_path))
        {
            if !canon_db.starts_with(&canon_root) {
                return GuestResponse::Error {
                    ok: false,
                    error: format!("sqlite db path {db:?} escapes data_dir"),
                };
            }
        }
    }
    let wal_path = data_dir.join(format!("{db}-wal"));
    let shm_path = data_dir.join(format!("{db}-shm"));

    let wal_exists = fs::symlink_metadata(&wal_path).is_ok();
    let shm_exists = fs::symlink_metadata(&shm_path).is_ok();

    let db_meta = match fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let integrity_ok = !fs_health.remounted_ro && !fs_health.fs_shutdown && !wal_exists;
            let err = if wal_exists {
                Some("orphaned -wal file present while main database file is missing".to_string())
            } else {
                None
            };
            return GuestResponse::SqliteState(SqliteVerifyResult {
                db_exists: false,
                db_size_bytes: 0,
                wal_exists,
                shm_exists,
                integrity_ok,
                integrity_output: if wal_exists {
                    "orphaned_wal_db_missing".to_string()
                } else {
                    "db_missing".to_string()
                },
                entries: BTreeMap::new(),
                fs_health,
                error: err,
            });
        }
        Err(e) => {
            return GuestResponse::SqliteState(SqliteVerifyResult {
                db_exists: false,
                db_size_bytes: 0,
                wal_exists,
                shm_exists,
                integrity_ok: false,
                integrity_output: format!("stat db failed: {e}"),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(format!("stat db failed: {e}")),
            });
        }
    };

    let db_size_bytes = db_meta.len();
    let verify_sql = if integrity_only {
        "\
        .bail on\n\
        PRAGMA busy_timeout = 5000;\n\
        SELECT '__IC_START__';\n\
        PRAGMA integrity_check;\n\
        SELECT '__IC_END__';\n"
    } else {
        "\
        .bail on\n\
        PRAGMA busy_timeout = 5000;\n\
        SELECT '__IC_START__';\n\
        PRAGMA integrity_check;\n\
        SELECT '__IC_END__';\n\
        SELECT hex(CAST(k AS BLOB)) || '|' || hex(CAST(v AS BLOB)) FROM kv ORDER BY k;\n"
    };

    let mut cmd = Command::new(SQLITE_BIN);
    cmd.args(["-batch", "-noheader"]).arg(&db_path);
    let out = match run_command_with_timeout(&mut cmd, Some(verify_sql.as_bytes()), timeout) {
        Ok(o) => o,
        Err(OneshotErr::Spawn(e)) => {
            // Binary spawn failure (e.g., ENOENT) is a harness error, NOT database corruption!
            return GuestResponse::Error {
                ok: false,
                error: format!("spawn sqlite3 failed: {e}"),
            };
        }
        Err(OneshotErr::TimedOut) => {
            let post = read_fs_health(data_dir, block_name, fs_type);
            merge_fs_health(&mut fs_health, &post);
            let msg = format!("sqlite3 verify timed out after {}ms", timeout.as_millis());
            return GuestResponse::SqliteState(SqliteVerifyResult {
                db_exists: true,
                db_size_bytes,
                wal_exists,
                shm_exists,
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(msg),
            });
        }
        Err(OneshotErr::Io(e)) => {
            let post = read_fs_health(data_dir, block_name, fs_type);
            merge_fs_health(&mut fs_health, &post);
            let msg = format!("sqlite3 verify failed: {e}");
            return GuestResponse::SqliteState(SqliteVerifyResult {
                db_exists: true,
                db_size_bytes,
                wal_exists,
                shm_exists,
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(msg),
            });
        }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();

    let mut in_ic = false;
    let mut saw_ic_end = false;
    let mut ic_lines = Vec::new();
    let mut entries = BTreeMap::new();
    let mut parse_err: Option<String> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line == "__IC_START__" {
            in_ic = true;
            continue;
        }
        if line == "__IC_END__" {
            in_ic = false;
            saw_ic_end = true;
            continue;
        }
        if in_ic {
            ic_lines.push(line.to_string());
        } else if saw_ic_end && !line.is_empty() {
            if let Some((kh, vh)) = line.split_once('|') {
                match (hex_decode(kh), hex_decode(vh)) {
                    (Ok(kb), Ok(vb)) => match (String::from_utf8(kb), String::from_utf8(vb)) {
                        (Ok(k), Ok(v)) => {
                            if entries.insert(k.clone(), v).is_some() {
                                parse_err = Some(format!("duplicate primary key returned by sqlite3: {k}"));
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            parse_err = Some(format!("corrupt non-UTF-8 row bytes in kv: {e}"));
                        }
                    },
                    (Err(e), _) | (_, Err(e)) => {
                        parse_err = Some(format!("hex decode failed on kv row: {e}"));
                    }
                }
            } else {
                parse_err = Some(format!("unexpected row format from sqlite3: {line:?}"));
            }
        }
    }

    let ic_text = ic_lines.join("\n").trim().to_string();
    let no_such_table = saw_ic_end
        && ic_text == "ok"
        && stderr.contains("no such table: kv")
        && !stderr.to_ascii_lowercase().contains("corrupt")
        && !stderr.to_ascii_lowercase().contains("malformed");
    let query_failed = !out.status.success() && !no_such_table;
    let unexpected_stderr = !stderr.is_empty() && !no_such_table;

    let post = read_fs_health(data_dir, block_name, fs_type);
    merge_fs_health(&mut fs_health, &post);

    let ic_passed = saw_ic_end && ic_text == "ok";
    let integrity_ok = ic_passed
        && !query_failed
        && !unexpected_stderr
        && parse_err.is_none()
        && !fs_health.remounted_ro
        && !fs_health.fs_shutdown;

    let mut diag_parts = Vec::new();
    if !ic_text.is_empty() && ic_text != "ok" {
        diag_parts.push(ic_text.clone());
    }
    if unexpected_stderr || query_failed {
        diag_parts.push(stderr.clone());
    }
    if let Some(pe) = parse_err {
        diag_parts.push(pe);
    }
    if fs_health.remounted_ro || fs_health.fs_shutdown {
        diag_parts.push(format!("{} filesystem degraded/read-only", fs_health.fs_type));
    }

    let error = if integrity_ok {
        None
    } else if diag_parts.is_empty() {
        Some("sqlite integrity_check did not return ok".to_string())
    } else {
        Some(diag_parts.join("; "))
    };

    let integrity_output = if integrity_ok {
        "ok".to_string()
    } else {
        error.clone().unwrap_or(ic_text)
    };

    GuestResponse::SqliteState(SqliteVerifyResult {
        db_exists: true,
        db_size_bytes,
        wal_exists,
        shm_exists,
        integrity_ok,
        integrity_output,
        entries,
        fs_health,
        error,
    })
}

fn handle_duckdb_verify(
    data_dir: &Path,
    db: &str,
    run_checkpoint: bool,
    fsync_mode: Option<&str>,
    block_name: &str,
    fs_type: &str,
    timeout: Duration,
) -> GuestResponse {
    if let Err(e) = validate_safe_name(db) {
        return GuestResponse::Error { ok: false, error: e };
    }
    let validated_fsync = match fsync_mode {
        Some(m) => match validate_duckdb_fsync_mode(m) {
            Ok(v) => Some(v),
            Err(e) => return GuestResponse::Error { ok: false, error: e },
        },
        None => None,
    };
    let mut fs_health = read_fs_health(data_dir, block_name, fs_type);
    let db_path = data_dir.join(db);
    let wal_path = data_dir.join(format!("{db}.wal"));

    let (wal_exists, wal_size_bytes) = match fs::symlink_metadata(&wal_path) {
        Ok(m) => (true, m.len()),
        Err(_) => (false, 0),
    };

    let db_meta = match fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let integrity_ok = !fs_health.remounted_ro && !fs_health.fs_shutdown && !wal_exists;
            let err = if wal_exists {
                Some("orphaned .wal file present while main DuckDB file is missing".to_string())
            } else {
                None
            };
            return GuestResponse::DuckdbState(DuckdbVerifyResult {
                db_exists: false,
                db_size_bytes: 0,
                wal_exists,
                wal_size_bytes,
                integrity_ok,
                integrity_output: if wal_exists {
                    "orphaned_wal_db_missing".to_string()
                } else {
                    "db_missing".to_string()
                },
                entries: BTreeMap::new(),
                fs_health,
                error: err,
            });
        }
        Err(e) => {
            return GuestResponse::DuckdbState(DuckdbVerifyResult {
                db_exists: false,
                db_size_bytes: 0,
                wal_exists,
                wal_size_bytes,
                integrity_ok: false,
                integrity_output: format!("stat duckdb failed: {e}"),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(format!("stat duckdb failed: {e}")),
            });
        }
    };

    let db_size_bytes = db_meta.len();
    let mut verify_sql = String::from(
        ".bail on\n\
         .mode list\n\
         .headers off\n\
         SET memory_limit = '128MB';\n\
         SET threads = 1;\n",
    );
    if let Some(mode) = validated_fsync {
        verify_sql.push_str(&format!("SET fsync_mode = '{mode}';\n"));
    }
    verify_sql.push_str(
        "SELECT '__DUCK_START__';\n\
         SELECT count(*) || '|' || count(DISTINCT k) FROM kv;\n\
         SELECT '__DUCK_ROWS__';\n\
         SELECT hex(encode(k)) || '|' || hex(encode(v)) FROM kv ORDER BY k;\n\
         SELECT '__DUCK_END__';\n",
    );
    if run_checkpoint {
        verify_sql.push_str("CHECKPOINT;\nSELECT '__DUCK_CKPT_OK__';\n");
    }

    let mut cmd = Command::new(DUCKDB_BIN);
    cmd.arg("-batch").arg(&db_path);
    let out = match run_command_with_timeout(&mut cmd, Some(verify_sql.as_bytes()), timeout) {
        Ok(o) => o,
        Err(OneshotErr::Spawn(e)) => {
            // Binary spawn failure (e.g., ENOENT if tools disk missing) is a harness error, NOT DB corruption!
            return GuestResponse::Error {
                ok: false,
                error: format!("spawn duckdb failed: {e}"),
            };
        }
        Err(OneshotErr::TimedOut) => {
            let post = read_fs_health(data_dir, block_name, fs_type);
            merge_fs_health(&mut fs_health, &post);
            let msg = format!("duckdb verify timed out after {}ms", timeout.as_millis());
            return GuestResponse::DuckdbState(DuckdbVerifyResult {
                db_exists: true,
                db_size_bytes,
                wal_exists,
                wal_size_bytes,
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(msg),
            });
        }
        Err(OneshotErr::Io(e)) => {
            let post = read_fs_health(data_dir, block_name, fs_type);
            merge_fs_health(&mut fs_health, &post);
            let msg = format!("duckdb verify failed: {e}");
            return GuestResponse::DuckdbState(DuckdbVerifyResult {
                db_exists: true,
                db_size_bytes,
                wal_exists,
                wal_size_bytes,
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(msg),
            });
        }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();

    let mut stage = 0u8; // 0=pre, 1=counts, 2=rows, 3=done
    let mut saw_end = false;
    let mut saw_ckpt = !run_checkpoint;
    let mut reported_count: Option<usize> = None;
    let mut count_mismatch: Option<String> = None;
    let mut entries = BTreeMap::new();
    let mut parse_err: Option<String> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        match line {
            "__DUCK_START__" => stage = 1,
            "__DUCK_ROWS__" => stage = 2,
            "__DUCK_END__" => {
                stage = 3;
                saw_end = true;
            }
            "__DUCK_CKPT_OK__" => saw_ckpt = true,
            "" => {}
            other => {
                if stage == 1 {
                    if let Some((c_all, c_dist)) = other.split_once('|') {
                        if let Ok(n) = c_all.trim().parse::<usize>() {
                            reported_count = Some(n);
                        } else {
                            count_mismatch = Some(format!("malformed count(*) line: {other:?}"));
                        }
                        if c_all != c_dist {
                            count_mismatch = Some(format!(
                                "PK uniqueness/index corruption: count(*)={c_all} != count(DISTINCT k)={c_dist}"
                            ));
                        }
                    } else {
                        count_mismatch = Some(format!("unexpected count format: {other:?}"));
                    }
                } else if stage == 2 {
                    if let Some((kh, vh)) = other.split_once('|') {
                        match (hex_decode(kh), hex_decode(vh)) {
                            (Ok(kb), Ok(vb)) => match (String::from_utf8(kb), String::from_utf8(vb))
                            {
                                (Ok(k), Ok(v)) => {
                                    if entries.insert(k.clone(), v).is_some() {
                                        parse_err = Some(format!(
                                            "duplicate primary key returned by duckdb: {k}"
                                        ));
                                    }
                                }
                                (Err(e), _) | (_, Err(e)) => {
                                    parse_err =
                                        Some(format!("corrupt non-UTF-8 row bytes in duckdb: {e}"));
                                }
                            },
                            (Err(e), _) | (_, Err(e)) => {
                                parse_err = Some(format!("hex decode failed on duckdb row: {e}"));
                            }
                        }
                    } else {
                        parse_err = Some(format!("unexpected row format from duckdb: {other:?}"));
                    }
                }
            }
        }
    }

    if saw_end {
        match reported_count {
            Some(c) if c != entries.len() => {
                count_mismatch = Some(format!(
                    "row scan count mismatch: count(*)={c} != scanned rows={}",
                    entries.len()
                ));
            }
            None => {
                count_mismatch = Some("missing count(*) row from duckdb".to_string());
            }
            Some(_) => {}
        }
    }

    let stderr_lc = stderr.to_ascii_lowercase();
    let has_fatal_marker = stderr_lc.contains("corrupt")
        || stderr_lc.contains("io error")
        || stderr_lc.contains("wal")
        || stderr_lc.contains("fatal")
        || stderr_lc.contains("internal error")
        || stderr_lc.contains("checksum");
    // Only treat missing `kv` table as benign if DuckDB opened & printed __DUCK_START__ cleanly with no corruption warnings
    let no_such_table = stage >= 1
        && stderr.contains("Table with name kv does not exist")
        && !has_fatal_marker;
    let query_failed = !out.status.success() && !no_such_table;
    let unexpected_stderr = !stderr.is_empty() && !no_such_table;

    let post = read_fs_health(data_dir, block_name, fs_type);
    merge_fs_health(&mut fs_health, &post);

    let structural_ok = (saw_end && saw_ckpt) || no_such_table;
    let integrity_ok = structural_ok
        && !query_failed
        && !unexpected_stderr
        && count_mismatch.is_none()
        && parse_err.is_none()
        && !fs_health.remounted_ro
        && !fs_health.fs_shutdown;

    let mut diag_parts = Vec::new();
    if query_failed {
        diag_parts.push(format!("duckdb exit={:?}: {stderr}", out.status));
    } else if unexpected_stderr {
        diag_parts.push(stderr.clone());
    }
    if let Some(cm) = count_mismatch {
        diag_parts.push(cm);
    }
    if let Some(pe) = parse_err {
        diag_parts.push(pe);
    }
    if !structural_ok {
        diag_parts.push(format!(
            "duckdb verification incomplete (saw_end={saw_end}, saw_ckpt={saw_ckpt})"
        ));
    }
    if fs_health.remounted_ro || fs_health.fs_shutdown {
        diag_parts.push(format!("{} filesystem degraded/read-only", fs_health.fs_type));
    }

    let error = if integrity_ok {
        None
    } else if diag_parts.is_empty() {
        Some("duckdb verification failed".to_string())
    } else {
        Some(diag_parts.join("; "))
    };

    let integrity_output = if integrity_ok {
        "ok".to_string()
    } else {
        error.clone().unwrap_or_else(|| "duckdb_corrupt".to_string())
    };

    GuestResponse::DuckdbState(DuckdbVerifyResult {
        db_exists: true,
        db_size_bytes,
        wal_exists,
        wal_size_bytes,
        integrity_ok,
        integrity_output,
        entries,
        fs_health,
        error,
    })
}

fn trigger_writeback_dir(dir: &Path, errors: &mut Vec<String>) -> usize {
    let mut count = 0usize;
    let dir_iter = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) => {
            errors.push(format!("read_dir {} failed: {e}", dir.display()));
            return 0;
        }
    };
    for entry_res in dir_iter {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("dir entry error in {}: {e}", dir.display()));
                continue;
            }
        };
        if entry.file_name() == "lost+found" || entry.file_name() == ".nemesis-enospc-filler" {
            continue;
        }
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("file_type error for {:?}: {e}", entry.file_name()));
                continue;
            }
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            count += trigger_writeback_dir(&path, errors);
        } else if ft.is_file() {
            match File::open(&path) {
                Ok(f) => {
                    let flags = libc::SYNC_FILE_RANGE_WAIT_BEFORE
                        | libc::SYNC_FILE_RANGE_WRITE
                        | libc::SYNC_FILE_RANGE_WAIT_AFTER;
                    let rc = unsafe { libc::sync_file_range(f.as_raw_fd(), 0, 0, flags) };
                    if rc == 0 {
                        count += 1;
                    } else {
                        errors.push(format!(
                            "sync_file_range {} failed: {}",
                            path.display(),
                            io::Error::last_os_error()
                        ));
                    }
                }
                Err(e) => {
                    errors.push(format!("open {} failed: {e}", path.display()));
                }
            }
        }
    }
    count
}

fn query_fs_space(fd: libc::c_int, use_bavail: bool) -> Result<(u64, u64), String> {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatvfs(fd, &mut st) };
    if rc != 0 {
        return Err(format!("fstatvfs failed: {}", io::Error::last_os_error()));
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else if st.f_bsize > 0 {
        st.f_bsize as u64
    } else {
        4096
    };
    let blocks = if use_bavail {
        st.f_bavail as u64
    } else {
        st.f_bfree as u64
    };
    let avail_bytes = blocks.saturating_mul(frsize);
    Ok((frsize, avail_bytes))
}

fn query_file_allocated_bytes(fd: libc::c_int) -> u64 {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc == 0 && st.st_blocks > 0 {
        (st.st_blocks as u64).saturating_mul(512)
    } else {
        0
    }
}

fn align_down(val: u64, unit: u64) -> u64 {
    val.checked_div(unit).map_or(val, |q| q * unit)
}

fn cleanup_enospc_filler_if_present(data_dir: &Path) {
    let filler_path = data_dir.join(".nemesis-enospc-filler");
    let _ = fs::remove_file(&filler_path);
}

/// Detect whether any running guest process currently executes with a non-zero effective UID.
/// Catches UID-0 container entrypoints (e.g. `postgres:18-alpine` via `gosu`) that drop privileges
/// internally after launch so `FillDisk` respects ext4's non-root `f_bavail` space accounting.
fn guest_has_non_root_process() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let status_path = entry.path().join("status");
        let Ok(content) = fs::read_to_string(status_path) else {
            continue;
        };
        if proc_status_has_non_root_euid(&content) {
            return true;
        }
    }
    false
}

fn proc_status_has_non_root_euid(status_text: &str) -> bool {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next();
            if let Some(euid) = parts.next() {
                if euid != "0" {
                    return true;
                }
            }
        }
    }
    false
}

fn handle_fill_disk(data_dir: &Path, leave_bytes: u64, use_bavail: bool) -> GuestResponse {
    let filler_path = data_dir.join(".nemesis-enospc-filler");
    let _ = fs::remove_file(&filler_path);

    let mut file = match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&filler_path)
    {
        Ok(f) => f,
        Err(e) => {
            return GuestResponse::DiskFillResult {
                ok: false,
                allocated_bytes: 0,
                avail_bytes: 0,
                error: Some(format!("open filler {} failed: {e}", filler_path.display())),
            };
        }
    };
    let fd = file.as_raw_fd();
    let (block_sz, mut avail) = match query_fs_space(fd, use_bavail) {
        Ok(v) => v,
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(&filler_path);
            return GuestResponse::DiskFillResult {
                ok: false,
                allocated_bytes: 0,
                avail_bytes: 0,
                error: Some(e),
            };
        }
    };

    let mut allocated: u64 = 0;
    let mut step = align_down(avail.saturating_sub(leave_bytes), block_sz);
    let zeros = vec![0u8; block_sz.clamp(512, 65536) as usize];

    while avail >= leave_bytes.saturating_add(block_sz) && step >= block_sz {
        let rc = unsafe { libc::fallocate(fd, 0, allocated as libc::off_t, step as libc::off_t) };
        if rc == 0 {
            allocated = allocated.saturating_add(step);
            avail = query_fs_space(fd, use_bavail).map(|(_, b)| b).unwrap_or(0);
            let want = align_down(avail.saturating_sub(leave_bytes), block_sz);
            step = step.min(want);
        } else {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::ENOSPC {
                // Linux ext4_alloc_file_blocks may retain partial extents before returning -ENOSPC.
                // Reconcile actual allocated bytes via fstat; if ext4 overshot below `leave_bytes`,
                // truncate back to restore `leave_bytes` before retrying with a smaller step.
                let actual = query_file_allocated_bytes(fd);
                let now_avail = query_fs_space(fd, use_bavail).map(|(_, b)| b).unwrap_or(0);
                if actual > allocated {
                    allocated = actual;
                }
                if now_avail < leave_bytes && allocated > 0 {
                    let deficit = leave_bytes.saturating_sub(now_avail);
                    let shrink = align_down(deficit.saturating_add(block_sz - 1), block_sz);
                    let new_len = allocated.saturating_sub(shrink);
                    let _ = unsafe { libc::ftruncate(fd, new_len as libc::off_t) };
                    allocated = query_file_allocated_bytes(fd);
                    avail = query_fs_space(fd, use_bavail).map(|(_, b)| b).unwrap_or(now_avail);
                } else {
                    avail = now_avail;
                }
                step = align_down(step / 2, block_sz);
            } else if raw == libc::EOPNOTSUPP || raw == libc::ENOSYS {
                // Fallback to block-sized zero writes if filesystem rejects fallocate.
                while avail >= leave_bytes.saturating_add(block_sz) {
                    if file.write_all(&zeros).is_err() {
                        break;
                    }
                    allocated = allocated.saturating_add(zeros.len() as u64);
                    avail = query_fs_space(fd, use_bavail).map(|(_, b)| b).unwrap_or(0);
                }
                break;
            } else {
                drop(file);
                let _ = fs::remove_file(&filler_path);
                return GuestResponse::DiskFillResult {
                    ok: false,
                    allocated_bytes: 0,
                    avail_bytes: avail,
                    error: Some(format!("fallocate({step}) failed: {err}")),
                };
            }
        }
    }

    let final_allocated = query_file_allocated_bytes(fd).max(allocated);
    let final_avail = query_fs_space(fd, use_bavail).map(|(_, b)| b).unwrap_or(avail);
    GuestResponse::DiskFillResult {
        ok: true,
        allocated_bytes: final_allocated,
        avail_bytes: final_avail,
        error: None,
    }
}

fn handle_release_disk(data_dir: &Path, use_bavail: bool) -> GuestResponse {
    let filler_path = data_dir.join(".nemesis-enospc-filler");
    if let Err(e) = fs::remove_file(&filler_path) {
        if e.kind() != ErrorKind::NotFound {
            return GuestResponse::DiskFillResult {
                ok: false,
                allocated_bytes: 0,
                avail_bytes: 0,
                error: Some(format!("unlink filler {} failed: {e}", filler_path.display())),
            };
        }
    }
    // Intentionally do NOT call d.sync_all() here: fsync(/mnt/data) emits a device-wide
    // NBD_CMD_FLUSH that would silently commit unrelated target volatile_ops before a power cut.
    let avail = match File::open(data_dir) {
        Ok(d) => query_fs_space(d.as_raw_fd(), use_bavail).map(|(_, b)| b).unwrap_or(0),
        Err(_) => 0,
    };
    GuestResponse::DiskFillResult {
        ok: true,
        allocated_bytes: 0,
        avail_bytes: avail,
        error: None,
    }
}

fn write_response_with_retry(
    writer: &mut File,
    resp: &RpcResponse,
    retry_epipe: bool,
) -> io::Result<()> {
    let mut line = serde_json::to_string(resp).map_err(io::Error::other)?;
    line.push('\n');
    let bytes = line.as_bytes();
    let attempts = if retry_epipe { 40 } else { 1 };
    for attempt in 0..attempts {
        match writer.write_all(bytes).and_then(|()| writer.flush()) {
            Ok(()) => return Ok(()),
            Err(e)
                if retry_epipe
                    && e.kind() == ErrorKind::BrokenPipe
                    && attempt + 1 < attempts =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn validate_adapter_rel_path(adapter: &str) -> Result<PathBuf, String> {
    if adapter.is_empty()
        || adapter.len() > 200
        || adapter.starts_with('/')
        || adapter.contains("..")
        || !adapter
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        return Err(format!("invalid GenericPack adapter path: {adapter:?}"));
    }
    let tools_root = PathBuf::from("/mnt/tools");
    let candidate = tools_root.join(adapter);
    if candidate.exists() {
        let canon_root = fs::canonicalize(&tools_root).unwrap_or(tools_root);
        let canon_cand = fs::canonicalize(&candidate)
            .map_err(|e| format!("failed to canonicalize adapter {}: {e}", candidate.display()))?;
        if !canon_cand.starts_with(&canon_root) {
            return Err(format!(
                "adapter symlink {} escapes /mnt/tools ({})",
                candidate.display(),
                canon_cand.display()
            ));
        }
        return Ok(canon_cand);
    }
    Ok(candidate)
}

#[derive(Debug, Deserialize)]
struct AdapterOpenResp {
    ok: bool,
    #[serde(default)]
    info: String,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AdapterStepResp {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AdapterVerifyResp {
    integrity_ok: bool,
    #[serde(default)]
    integrity_output: String,
    #[serde(default)]
    entries: BTreeMap<String, String>,
    #[serde(default)]
    error: Option<String>,
}

/// Persistent NDJSON stdio adapter process for `GenericPack` targets (`/mnt/tools/<adapter> open ...`).
struct PersistentPackAdapter {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: ChildStderr,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    cgroup_dir: Option<PathBuf>,
    timeout: Duration,
    exited: bool,
}

impl PersistentPackAdapter {
    fn open(
        adapter: &str,
        data_dir: &Path,
        config_json: &str,
        data2_mounted: bool,
        node_id: Option<u8>,
        timeout: Duration,
    ) -> Result<(Self, String), String> {
        let bin = validate_adapter_rel_path(adapter)?;
        let mut cmd = Command::new(&bin);
        cmd.args(["open", "--data"])
            .arg(data_dir)
            .args(["--config", config_json])
            .env("NEMESIS_DATA", data_dir)
            .env("NEMESIS_TOOLS", "/mnt/tools")
            .env("NEMESIS_ASSERTIONS_FILE", props::PROPS_FILE_PATH)
            .env("NEMESIS_COV_SHM", coverage::COV_SHM_PATH)
            .env("LD_LIBRARY_PATH", "/mnt/tools/lib:/usr/lib:/lib")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if data2_mounted {
            cmd.env("NEMESIS_DATA2", "/mnt/data2");
        } else {
            cmd.env_remove("NEMESIS_DATA2");
        }
        client_ops::apply_node_env(&mut cmd, node_id);
        let cgroup_dir = cgroup::ensure_target_cgroup("pack").ok();
        let mut child = match spawn_in_new_pgroup_in_cgroup(&mut cmd, cgroup_dir.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                if let Some(cg) = &cgroup_dir {
                    cgroup::remove_target_cgroup(cg);
                }
                return Err(format!("failed to spawn adapter {}: {e}", bin.display()));
            }
        };

        let stdin = child.stdin.take().ok_or("missing adapter stdin")?;
        let stdout = child.stdout.take().ok_or("missing adapter stdout")?;
        let stderr = child.stderr.take().ok_or("missing adapter stderr")?;
        if let Err(e) = set_nonblocking(stdin.as_raw_fd())
            .and_then(|()| set_nonblocking(stdout.as_raw_fd()))
            .and_then(|()| set_nonblocking(stderr.as_raw_fd()))
        {
            let _ = kill_pgroup_and_reap(&mut child);
            if let Some(cg) = &cgroup_dir {
                cgroup::remove_target_cgroup(cg);
            }
            return Err(e);
        }

        let mut sess = Self {
            child,
            stdin: Some(stdin),
            stdout,
            stderr,
            stdout_buf: Vec::new(),
            stderr_buf: Vec::new(),
            cgroup_dir,
            timeout,
            exited: false,
        };
        let line = sess.write_and_read_line_with_timeout(None, timeout)?;
        let parsed: AdapterOpenResp = serde_json::from_str(&line).map_err(|e| {
            sess.close_graceful(false);
            format!("invalid adapter open JSON ({e}): {line:?}")
        })?;
        if !parsed.ok {
            sess.close_graceful(true);
            return Err(parsed
                .error
                .unwrap_or_else(|| "adapter open returned ok=false".to_string()));
        }
        Ok((sess, parsed.info))
    }

    fn step(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String> {
        // Clear stale per-step stderr so bounded error diagnostics always belong to the current step.
        self.stderr_buf.clear();
        let req = serde_json::json!({
            "cmd": "put",
            "seq": seq,
            "key": key,
            "value": value,
            "delete_key": delete_key,
        });
        let mut wire = serde_json::to_string(&req).map_err(|e| format!("json encode failed: {e}"))?;
        wire.push('\n');
        let line = self.write_and_read_line_with_timeout(Some(wire.as_bytes()), self.timeout)?;
        let parsed: AdapterStepResp = serde_json::from_str(&line).map_err(|e| {
            self.close_graceful(false);
            format!("invalid adapter step JSON ({e}): {line:?}")
        })?;
        if !parsed.ok {
            self.close_graceful(true);
            return Err(parsed
                .error
                .unwrap_or_else(|| format!("adapter step #{seq} returned ok=false")));
        }
        Ok(())
    }

    fn write_and_read_line_with_timeout(
        &mut self,
        wire: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<String, String> {
        let write_slice = wire.unwrap_or(&[]);
        let mut write_pos = 0usize;
        let in_fd = if !write_slice.is_empty() {
            self.stdin
                .as_ref()
                .ok_or_else(|| "adapter stdin already closed".to_string())?
                .as_raw_fd()
        } else {
            -1
        };
        let out_fd = self.stdout.as_raw_fd();
        let err_fd = self.stderr.as_raw_fd();
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        let deadline = Instant::now() + timeout;

        loop {
            if write_pos >= write_slice.len() {
                while let Some(line) = take_line(&mut self.stdout_buf) {
                    if !line.trim().is_empty() {
                        return Ok(line);
                    }
                }
            }
            if stdout_eof {
                let _ = self.stdin.take();
                let _ = read_nonblocking_capped(&mut self.stderr, &mut self.stderr_buf, MAX_STDERR_BYTES, None);
                let status = reap_with_deadline(&mut self.child, Duration::from_millis(500));
                self.exited = true;
                let err_txt = String::from_utf8_lossy(&self.stderr_buf).trim().to_string();
                return Err(format!(
                    "adapter exited unexpectedly ({status:?}): {err_txt}"
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                self.close_graceful(false);
                let err_txt = String::from_utf8_lossy(&self.stderr_buf).trim().to_string();
                return Err(format!("adapter timed out waiting for JSON response (stderr={err_txt:?})"));
            }
            let rem_ms = (deadline - now).as_millis().clamp(1, 5_000) as libc::c_int;
            let mut fds = [
                libc::pollfd {
                    fd: out_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if stderr_eof { -1 } else { err_fd },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if write_pos < write_slice.len() {
                        in_fd
                    } else {
                        -1
                    },
                    events: libc::POLLOUT,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 3, rem_ms) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                self.close_graceful(false);
                return Err(format!("adapter poll failed: {e}"));
            }
            if rc == 0 {
                continue;
            }
            if fds[2].revents != 0 && write_pos < write_slice.len() {
                if let Some(stdin) = self.stdin.as_mut() {
                    match stdin.write(&write_slice[write_pos..]) {
                        Ok(0) => {
                            self.close_graceful(false);
                            return Err("adapter stdin closed mid-write".to_string());
                        }
                        Ok(n) => {
                            write_pos += n;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                        Err(e) => {
                            self.close_graceful(false);
                            return Err(format!("adapter stdin write failed: {e}"));
                        }
                    }
                }
            }
            if fds[0].revents != 0 {
                let mut trunc = false;
                match read_nonblocking_capped(
                    &mut self.stdout,
                    &mut self.stdout_buf,
                    MAX_ONESHOT_OUTPUT_BYTES,
                    Some(&mut trunc),
                ) {
                    Ok(true) => {
                        if trunc {
                            self.close_graceful(false);
                            return Err(format!(
                                "adapter stdout exceeded {MAX_ONESHOT_OUTPUT_BYTES} byte cap (truncated)"
                            ));
                        }
                    }
                    Ok(false) => {
                        if trunc {
                            self.close_graceful(false);
                            return Err(format!(
                                "adapter stdout exceeded {MAX_ONESHOT_OUTPUT_BYTES} byte cap (truncated)"
                            ));
                        }
                        stdout_eof = true;
                    }
                    Err(e) => {
                        self.close_graceful(false);
                        return Err(format!("adapter stdout read failed: {e}"));
                    }
                }
            }
            if fds[1].revents != 0 {
                match read_nonblocking_capped(&mut self.stderr, &mut self.stderr_buf, MAX_STDERR_BYTES, None) {
                    Ok(true) => {}
                    Ok(false) => stderr_eof = true,
                    Err(_) => stderr_eof = true,
                }
            }
        }
    }

    fn close_graceful(&mut self, send_close: bool) {
        if self.exited {
            return;
        }
        if let Some(mut stdin) = self.stdin.take() {
            if send_close {
                let _ = stdin.write(b"{\"cmd\":\"close\"}\n");
            }
            drop(stdin);
        }
        if !send_close {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGTERM);
                }
            }
        }
        let _ = reap_with_deadline(&mut self.child, Duration::from_millis(500));
        if let Some(cg) = self.cgroup_dir.take() {
            cgroup::remove_target_cgroup(&cg);
        }
        self.exited = true;
    }
}

impl Drop for PersistentPackAdapter {
    fn drop(&mut self) {
        self.close_graceful(true);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_pack_verify(
    data_dir: &Path,
    adapter: &str,
    config_json: &str,
    block_name: &str,
    block_name2: Option<&str>,
    fs_type: &str,
    data2_mounted: bool,
    data2_mount_err: Option<&str>,
    node_id: Option<u8>,
    timeout: Duration,
) -> GuestResponse {
    let bin = match validate_adapter_rel_path(adapter) {
        Ok(p) => p,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };
    let mut h1 = read_fs_health(data_dir, block_name, fs_type);
    let mut h2_opt: Option<FsHealthInfo> = None;
    if let Some(b2) = block_name2 {
        if !data2_mounted {
            let msg = format!(
                "attached data2 device /dev/{b2} failed to mount at /mnt/data2: {}",
                data2_mount_err.unwrap_or("unknown mount failure")
            );
            return GuestResponse::PackState(PackVerifyResult {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health: h1,
                error: Some(msg),
            });
        }
        h2_opt = Some(read_fs_health(Path::new("/mnt/data2"), b2, fs_type));
    }

    let combine_h = |h1: &FsHealthInfo, h2_opt: &Option<FsHealthInfo>| -> FsHealthInfo {
        let mut out = h1.clone();
        if let Some(h2) = h2_opt {
            sum_fs_health(&mut out, h2);
        }
        out
    };

    let mut cmd = Command::new(&bin);
    cmd.args(["verify", "--data"])
        .arg(data_dir)
        .args(["--config", config_json])
        .env("NEMESIS_DATA", data_dir)
        .env("NEMESIS_TOOLS", "/mnt/tools")
        .env("LD_LIBRARY_PATH", "/mnt/tools/lib:/usr/lib:/lib");
    if data2_mounted {
        cmd.env("NEMESIS_DATA2", "/mnt/data2");
    } else {
        cmd.env_remove("NEMESIS_DATA2");
    }
    client_ops::apply_node_env(&mut cmd, node_id);

    let out = match run_command_with_timeout(&mut cmd, None, timeout) {
        Ok(o) => o,
        Err(OneshotErr::Spawn(e)) => {
            return GuestResponse::Error {
                ok: false,
                error: format!("spawn adapter {} verify failed: {e}", bin.display()),
            };
        }
        Err(OneshotErr::TimedOut) => {
            let p1 = read_fs_health(data_dir, block_name, fs_type);
            merge_fs_health(&mut h1, &p1);
            if data2_mounted {
                if let Some(b2) = block_name2 {
                    let p2 = read_fs_health(Path::new("/mnt/data2"), b2, fs_type);
                    if let Some(h2) = h2_opt.as_mut() {
                        merge_fs_health(h2, &p2);
                    }
                }
            }
            let msg = format!(
                "adapter {} verify timed out after {}ms",
                bin.display(),
                timeout.as_millis()
            );
            return GuestResponse::PackState(PackVerifyResult {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health: combine_h(&h1, &h2_opt),
                error: Some(msg),
            });
        }
        Err(OneshotErr::Io(e)) => {
            let msg = format!("adapter {} verify I/O failed: {e}", bin.display());
            return GuestResponse::PackState(PackVerifyResult {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health: combine_h(&h1, &h2_opt),
                error: Some(msg),
            });
        }
    };

    let p1 = read_fs_health(data_dir, block_name, fs_type);
    merge_fs_health(&mut h1, &p1);
    if data2_mounted {
        if let Some(b2) = block_name2 {
            let p2 = read_fs_health(Path::new("/mnt/data2"), b2, fs_type);
            if let Some(h2) = h2_opt.as_mut() {
                merge_fs_health(h2, &p2);
            }
        }
    }
    let fs_health = combine_h(&h1, &h2_opt);

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let last_line = stdout.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");

    match serde_json::from_str::<AdapterVerifyResp>(last_line) {
        Ok(parsed) => {
            let mut diag = Vec::new();
            if !parsed.integrity_ok {
                diag.push(
                    parsed
                        .error
                        .clone()
                        .unwrap_or_else(|| parsed.integrity_output.clone()),
                );
            }
            if !out.status.success() && parsed.integrity_ok {
                diag.push(format!("adapter exited {:?}: {stderr}", out.status));
            }
            if fs_health.remounted_ro || fs_health.fs_shutdown {
                diag.push(format!("{} filesystem degraded/read-only", fs_health.fs_type));
            }
            let ok = parsed.integrity_ok
                && out.status.success()
                && !fs_health.remounted_ro
                && !fs_health.fs_shutdown;
            let out_msg = if ok {
                if parsed.integrity_output.is_empty() {
                    "ok".to_string()
                } else {
                    parsed.integrity_output
                }
            } else {
                diag.join("; ")
            };
            GuestResponse::PackState(PackVerifyResult {
                integrity_ok: ok,
                integrity_output: out_msg.clone(),
                entries: parsed.entries,
                fs_health,
                error: if ok { None } else { Some(out_msg) },
            })
        }
        Err(e) => {
            let msg = format!(
                "adapter verify failed (exit={:?}, parse_err={e}): stdout={stdout:?} stderr={stderr:?}",
                out.status
            );
            GuestResponse::PackState(PackVerifyResult {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                fs_health,
                error: Some(msg),
            })
        }
    }
}

struct AgentArgs {
    ctl: PathBuf,
    props: Option<PathBuf>,
    data: PathBuf,
    block_name: String,
    block_name2: Option<String>,
    fs_type: String,
    tools_mounted: bool,
    data2_mounted: bool,
    data2_mount_err: Option<String>,
    node_id: Option<u8>,
    mount_ok: bool,
    mount_err: Option<String>,
    rpc_timeout_ms: u64,
    container_disks: BTreeMap<String, String>,
}

fn parse_args() -> AgentArgs {
    let mut out = AgentArgs {
        ctl: PathBuf::from("/dev/vport0p1"),
        props: None,
        data: PathBuf::from("/mnt/data"),
        block_name: "vda".to_string(),
        block_name2: None,
        fs_type: "ext4".to_string(),
        tools_mounted: false,
        data2_mounted: false,
        data2_mount_err: None,
        node_id: None,
        mount_ok: true,
        mount_err: None,
        rpc_timeout_ms: 8_000,
        container_disks: BTreeMap::new(),
    };

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--ctl" if i + 1 < args.len() => {
                out.ctl = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--props" if i + 1 < args.len() => {
                out.props = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--data" if i + 1 < args.len() => {
                out.data = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--block-name" if i + 1 < args.len() => {
                out.block_name = args[i + 1].clone();
                i += 2;
            }
            "--block-name2" if i + 1 < args.len() => {
                out.block_name2 = Some(args[i + 1].clone());
                i += 2;
            }
            "--fs-type" if i + 1 < args.len() => {
                out.fs_type = args[i + 1].clone();
                i += 2;
            }
            "--tools-mounted" => {
                out.tools_mounted = true;
                i += 1;
            }
            "--data2-mounted" => {
                out.data2_mounted = true;
                i += 1;
            }
            "--data2-mount-failed" if i + 1 < args.len() => {
                out.data2_mounted = false;
                out.data2_mount_err = Some(args[i + 1].clone());
                i += 2;
            }
            "--node-id" if i + 1 < args.len() => {
                out.node_id = args[i + 1].parse::<u8>().ok();
                i += 2;
            }
            "--mount-failed" if i + 1 < args.len() => {
                out.mount_ok = false;
                out.mount_err = Some(args[i + 1].clone());
                i += 2;
            }
            "--rpc-timeout-ms" if i + 1 < args.len() => {
                if let Ok(ms) = args[i + 1].parse::<u64>() {
                    out.rpc_timeout_ms = ms.clamp(2_000, 120_000);
                }
                i += 2;
            }
            "--container-disks" if i + 1 < args.len() => {
                for pair in args[i + 1].split(',') {
                    if let Some((slot, dev)) = pair.split_once('=') {
                        if !slot.is_empty() && dev.starts_with("/dev/vd") {
                            out.container_disks
                                .insert(slot.to_string(), dev.to_string());
                        }
                    }
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

fn umount_with_timeout(target: &Path) -> bool {
    let mut cmd = Command::new("/bin/umount");
    cmd.arg(target);
    matches!(
        run_command_with_timeout(&mut cmd, None, Duration::from_secs(5)),
        Ok(out) if out.status.success()
    )
}

fn main() {
    // Multicall / single-threaded self-re-exec subcommands:
    // MUST execute BEFORE spawning any worker threads or opening `/dev/vport*`!
    let all_args: Vec<String> = std::env::args().collect();
    if let Some(arg0) = all_args.first() {
        let base = Path::new(arg0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if base == "nemesis-http" {
            std::process::exit(http_client::run_http_cli(&all_args[1..]));
        }
    }
    if let Some(first) = all_args.get(1).map(String::as_str) {
        if first == "--http-client" {
            std::process::exit(http_client::run_http_cli(&all_args[2..]));
        }
        if first == "--container-supervisor" {
            std::process::exit(container::run_supervisor_cli());
        }
        if first == "--container-exec" {
            let payload_path = all_args.get(2).map(String::as_str);
            std::process::exit(container::run_exec_cli(payload_path));
        }
        if first == "--timens-exec" {
            std::process::exit(run_timens_exec_cli(&all_args[2..]));
        }
    }
    let exit_code = run_agent();
    std::process::exit(exit_code);
}

pub(crate) const CLONE_NEWTIME: libc::c_int = 0x0000_0080;
const MAX_MONOTONIC_OFFSET_MS: i64 = 315_360_000_000; // ~10 years

/// Synchronously validate `monotonic_offset_ms` bounds and negative underflow against live
/// `CLOCK_MONOTONIC` BEFORE spawning a child process.
pub(crate) fn validate_monotonic_offset_ms(offset_ms: i64) -> Result<(), String> {
    if offset_ms == 0 {
        return Ok(());
    }
    if !(-MAX_MONOTONIC_OFFSET_MS..=MAX_MONOTONIC_OFFSET_MS).contains(&offset_ms) {
        return Err(format!(
            "monotonic_offset_ms={offset_ms} out of bounds (expected -{MAX_MONOTONIC_OFFSET_MS}..={MAX_MONOTONIC_OFFSET_MS})"
        ));
    }
    if !Path::new("/proc/self/ns/time").exists() {
        return Err("guest kernel lacks Linux time namespace support (/proc/self/ns/time missing)".to_string());
    }
    if offset_ms < 0 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
            let now_ms = (ts.tv_sec as i128) * 1000 + (ts.tv_nsec as i128) / 1_000_000;
            if now_ms + (offset_ms as i128) < 0 {
                return Err(format!(
                    "monotonic_offset_ms={offset_ms} would underflow CLOCK_MONOTONIC (uptime={now_ms}ms); use a non-negative offset on sibling nodes instead"
                ));
            }
        }
    }
    Ok(())
}

/// Unshare a fresh Linux time namespace (`CLONE_NEWTIME`) for future child processes and configure
/// both `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` offsets via `/proc/self/timens_offsets`.
/// Calling process stays on the host monotonic clock so guest-agent timeouts never desync.
pub(crate) fn apply_timens_offset_for_children(offset_ms: i64) -> Result<(), String> {
    if offset_ms == 0 {
        return Ok(());
    }
    validate_monotonic_offset_ms(offset_ms)?;
    if unsafe { libc::unshare(CLONE_NEWTIME) } != 0 {
        return Err(format!(
            "unshare(CLONE_NEWTIME) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let sec = offset_ms.div_euclid(1000);
    let nsec = offset_ms.rem_euclid(1000) * 1_000_000;
    let body = format!("monotonic {sec} {nsec}\nboottime {sec} {nsec}\n");
    fs::write("/proc/self/timens_offsets", body.as_bytes()).map_err(|e| {
        format!("write /proc/self/timens_offsets (offset_ms={offset_ms}, sec={sec}, nsec={nsec}) failed: {e}")
    })
}

fn run_timens_exec_cli(args: &[String]) -> i32 {
    // Format: `--timens-exec <offset_ms> <cgroup_procs_or_dash> -- <program> [args...]`
    if args.len() < 4 || args[2] != "--" {
        eprintln!("usage: --timens-exec <offset_ms> <cgroup_procs|-> -- <program> [args...]");
        return 126;
    }
    let offset_ms: i64 = match args[0].parse() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid --timens-exec offset {:?}: {e}", args[0]);
            return 126;
        }
    };
    let cgroup_procs_cstr: Option<Vec<u8>> = if args[1] == "-" || args[1].is_empty() {
        None
    } else {
        let mut b = args[1].as_bytes().to_vec();
        b.push(0);
        Some(b)
    };
    if let Err(e) = apply_timens_offset_for_children(offset_ms) {
        eprintln!("--timens-exec setup failed: {e}");
        return 126;
    }
    // Keep `--timens-exec` protected in `/sys/fs/cgroup/agent` at `oom_score_adj=-1000`, and
    // ignore SIGTERM/SIGINT on the wrapper itself so `kill(-pgid, SIGTERM)` delivers exactly ONE
    // SIGTERM directly to the forked target child (which resets SIG_DFL in pre_exec) — zero
    // signal-loss race and zero duplicate SIGTERM!
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    let mut cmd = Command::new(&args[3]);
    cmd.args(&args[4..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            if let Some(ref p) = cgroup_procs_cstr {
                cgroup::enter_self_cgroup_raw(p);
            }
            cgroup::set_self_oom_score_adj_raw(b"0\n");
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("--timens-exec failed to spawn {:?}: {e}", args[3]);
            return 127;
        }
    };
    match child.wait() {
        Ok(st) => {
            use std::os::unix::process::ExitStatusExt as _;
            st.code()
                .unwrap_or_else(|| st.signal().map(|s| 128 + s).unwrap_or(1))
        }
        Err(_) => 1,
    }
}

fn run_agent() -> i32 {
    let start = Instant::now();
    let cfg = parse_args();
    let ctl_path = cfg.ctl;
    let props_path = cfg.props;
    let data_dir = cfg.data;
    let block_name = cfg.block_name;
    let block_name2 = cfg.block_name2;
    let fs_type = cfg.fs_type;
    let tools_mounted = cfg.tools_mounted;
    let mut data2_mounted = cfg.data2_mounted;
    let data2_mount_err = cfg.data2_mount_err;
    let node_id = cfg.node_id;
    let mount_ok = cfg.mount_ok;
    let mount_err = cfg.mount_err;
    let child_timeout = Duration::from_millis(cfg.rpc_timeout_ms);
    let container_disks = cfg.container_disks;

    let mut props_fwd = props::PropsForwarder::start(props_path);
    coverage::ensure_cov_shm_file();
    let cgroup2_ready = cgroup::cgroup2_ready();
    let psi_enabled = cgroup::psi_enabled();

    let ctl_read = match OpenOptions::new().read(true).write(true).open(&ctl_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("nemesis-guest-agent: failed to open {}: {e}", ctl_path.display());
            return 1;
        }
    };
    let ctl_write_file = match ctl_read.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("nemesis-guest-agent: failed to clone ctl fd: {e}");
            return 1;
        }
    };
    let ctl_write = Arc::new(Mutex::new(ctl_write_file));

    let mut fs_health = if mount_ok {
        read_fs_health(&data_dir, &block_name, &fs_type)
    } else {
        FsHealthInfo {
            fs_type: fs_type.clone(),
            ..Default::default()
        }
    };
    if data2_mounted {
        if let Some(b2) = block_name2.as_deref() {
            let h2 = read_fs_health(Path::new("/mnt/data2"), b2, &fs_type);
            sum_fs_health(&mut fs_health, &h2);
        }
    }
    let data2_write_cache = block_name2.as_deref().map(read_write_cache);

    let ebpf_cov_ready = coverage::init_ebpf_syscall_coverage();
    let ready = RpcResponse {
        id: 0,
        payload: GuestResponse::Ready(ReadyInfo {
            protocol_version: PROTOCOL_VERSION,
            write_cache: read_write_cache(&block_name),
            mount_ok,
            mount_err,
            fs_health,
            tools_mounted,
            data2_mounted,
            data2_mount_err: data2_mount_err.clone(),
            data2_write_cache,
            node_id,
            sqlite_version: read_cmd_version(SQLITE_BIN),
            duckdb_version: read_cmd_version(DUCKDB_BIN),
            container_disks: container_disks.clone(),
            cgroup2_ready,
            props_port_ready: props_fwd.is_port_ready(),
            psi_enabled,
            timens_supported: Path::new("/proc/self/ns/time").exists(),
            ebpf_cov_ready,
            uptime_ms: start.elapsed().as_millis() as u64,
        }),
    };
    if let Err(e) = write_response_with_retry(
        &mut ctl_write.lock().unwrap_or_else(|p| p.into_inner()),
        &ready,
        true,
    ) {
        eprintln!("nemesis-guest-agent: failed to send ready: {e}");
        return 1;
    }

    let mut ctl_reader = CtlLineReader::new(ctl_read);
    let mut sqlite_sess: Option<PersistentSqlCli> = None;
    let mut duckdb_sess: Option<PersistentSqlCli> = None;
    let mut pack_sess: Option<PersistentPackAdapter> = None;
    let mut services: Vec<client_ops::ManagedService> = Vec::new();
    let mut containers: Vec<container::ManagedContainer> = Vec::new();
    let client_pool = Arc::new(client_ops::ClientWorkerPool::new());
    let current_marker: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut mock_mgr = mock_server::MockManager::new(Arc::clone(&current_marker));
    let mut mounted = mount_ok;
    let mut clean_shutdown = false;

    loop {
        let line = match ctl_reader.read_line_blocking() {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                eprintln!("nemesis-guest-agent: read error: {e}");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let rpc: RpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_response_with_retry(
                    &mut ctl_write.lock().unwrap_or_else(|p| p.into_inner()),
                    &RpcResponse {
                        id: 0,
                        payload: GuestResponse::Error {
                            ok: false,
                            error: format!("invalid request JSON: {e}"),
                        },
                    },
                    false,
                );
                continue;
            }
        };

        let req_id = rpc.id;
        // Ignore any late one-way `CmdMarkerAck` delivered after `RunCommand` already terminated.
        if matches!(rpc.payload, GuestRequest::CmdMarkerAck { .. }) {
            continue;
        }
        // Concurrent ClientOp runs on a bounded worker thread so overlapping HTTP/cluster
        // operations never block ctl_read or stall other workers.
        if let GuestRequest::ClientOp {
            worker_id,
            adapter,
            op_json,
            timeout_ms,
        } = rpc.payload
        {
            let Some(active_guard) = client_pool.try_acquire_slot() else {
                let _ = write_response_with_retry(
                    &mut ctl_write.lock().unwrap_or_else(|p| p.into_inner()),
                    &RpcResponse {
                        id: req_id,
                        payload: GuestResponse::ClientOpResult {
                            ok: false,
                            timed_out: false,
                            result_json: String::new(),
                            error: Some("guest ClientWorkerPool saturated or shutting down".to_string()),
                        },
                    },
                    false,
                );
                continue;
            };
            let pool = Arc::clone(&client_pool);
            let cw = Arc::clone(&ctl_write);
            let dd = data_dir.clone();
            let d2 = data2_mounted;
            let nid = node_id;
            let op_timeout = Duration::from_millis(timeout_ms.clamp(100, 120_000));
            let spawn_res = thread::Builder::new()
                .name(format!("client-op-{worker_id}"))
                .spawn(move || {
                    let _guard = active_guard;
                    let payload = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        pool.execute(worker_id, &adapter, &op_json, op_timeout, &dd, d2, nid)
                    })) {
                        Ok(p) => p,
                        Err(_) => GuestResponse::ClientOpResult {
                            ok: false,
                            timed_out: false,
                            result_json: String::new(),
                            error: Some("guest client worker panicked".to_string()),
                        },
                    };
                    let resp = RpcResponse {
                        id: req_id,
                        payload,
                    };
                    let mut f = cw.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = write_response_with_retry(&mut f, &resp, false);
                });
            if let Err(e) = spawn_res {
                let _ = write_response_with_retry(
                    &mut ctl_write.lock().unwrap_or_else(|p| p.into_inner()),
                    &RpcResponse {
                        id: req_id,
                        payload: GuestResponse::ClientOpResult {
                            ok: false,
                            timed_out: false,
                            result_json: String::new(),
                            error: Some(format!("failed to spawn client worker thread: {e}")),
                        },
                    },
                    false,
                );
            }
            continue;
        }

        let payload = match rpc.payload {
            GuestRequest::ClientOp { .. } | GuestRequest::CmdMarkerAck { .. } => unreachable!(),
            GuestRequest::Ping => GuestResponse::Pong { ok: true },
            GuestRequest::KvPut { mode, key, value } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    match handle_kv_put(&data_dir, mode, &key, &value) {
                        Ok(()) => GuestResponse::Ack {
                            ok: true,
                            key: Some(key),
                            seq: None,
                        },
                        Err(error) => GuestResponse::Error { ok: false, error },
                    }
                }
            }
            GuestRequest::KvReadAll => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    GuestResponse::KvState(handle_kv_read_all(&data_dir, &block_name, &fs_type))
                }
            }
            GuestRequest::SqliteOpen {
                db,
                journal_mode,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
            } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    if let Some(mut old) = sqlite_sess.take() {
                        old.close_graceful(true);
                    }
                    match validate_safe_name(&db) {
                        Err(error) => GuestResponse::Error { ok: false, error },
                        Ok(()) => {
                            let db_path = data_dir.join(&db);
                            match open_sqlite(
                                &db_path,
                                &journal_mode,
                                &synchronous,
                                wal_autocheckpoint,
                                bootstrap_durable,
                                child_timeout,
                            ) {
                                Ok((sess, actual_jm, actual_sync)) => {
                                    sqlite_sess = Some(sess);
                                    GuestResponse::SqliteOpened {
                                        ok: true,
                                        journal_mode: actual_jm,
                                        synchronous: actual_sync,
                                    }
                                }
                                Err(error) => GuestResponse::Error { ok: false, error },
                            }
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
                    let k_hex = hex_encode(key.as_bytes());
                    let v_hex = hex_encode(value.as_bytes());
                    let mut sql = format!(
                        "BEGIN IMMEDIATE;\n\
                         INSERT INTO kv(k, v) VALUES(CAST(X'{k_hex}' AS TEXT), CAST(X'{v_hex}' AS TEXT)) \
                         ON CONFLICT(k) DO UPDATE SET v = excluded.v;\n\
                         COMMIT;"
                    );
                    if checkpoint {
                        sql.push_str("\nPRAGMA wal_checkpoint(TRUNCATE);");
                    }
                    match sess.exec_and_wait(&sql) {
                        Ok(out) => {
                            if checkpoint {
                                if let Some(last) =
                                    out.lines().rev().find(|l| !l.trim().is_empty())
                                {
                                    if last.trim().split('|').next() != Some("0") {
                                        GuestResponse::Error {
                                            ok: false,
                                            error: format!(
                                                "wal_checkpoint(TRUNCATE) reported busy: {last:?}"
                                            ),
                                        }
                                    } else {
                                        GuestResponse::Ack {
                                            ok: true,
                                            key: Some(key),
                                            seq: Some(seq),
                                        }
                                    }
                                } else {
                                    GuestResponse::Ack {
                                        ok: true,
                                        key: Some(key),
                                        seq: Some(seq),
                                    }
                                }
                            } else {
                                GuestResponse::Ack {
                                    ok: true,
                                    key: Some(key),
                                    seq: Some(seq),
                                }
                            }
                        }
                        Err(error) => {
                            if sess.exited {
                                sqlite_sess = None;
                            }
                            GuestResponse::Error { ok: false, error }
                        }
                    }
                } else {
                    GuestResponse::Error {
                        ok: false,
                        error: "sqlite session not open".to_string(),
                    }
                }
            }
            GuestRequest::SqliteVerify { db, integrity_only } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    if let Some(mut old) = sqlite_sess.take() {
                        old.close_graceful(true);
                    }
                    cleanup_enospc_filler_if_present(&data_dir);
                    handle_sqlite_verify(
                        &data_dir,
                        &db,
                        integrity_only,
                        &block_name,
                        &fs_type,
                        child_timeout,
                    )
                }
            }
            GuestRequest::DuckdbOpen {
                db,
                fsync_mode,
                wal_autocheckpoint_entries,
                bootstrap_durable,
            } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    if let Some(mut old) = duckdb_sess.take() {
                        old.close_graceful(true);
                    }
                    if let Some(mut old) = pack_sess.take() {
                        old.close_graceful(true);
                    }
                    for mut svc in services.drain(..).rev() {
                        svc.stop_graceful();
                    }
                    for mut ctr in containers.drain(..).rev() {
                        ctr.stop_graceful();
                    }
                    client_pool.shutdown_all(false);
                    match validate_safe_name(&db) {
                        Err(error) => GuestResponse::Error { ok: false, error },
                        Ok(()) => {
                            let db_path = data_dir.join(&db);
                            match open_duckdb(
                                &db_path,
                                &fsync_mode,
                                wal_autocheckpoint_entries,
                                bootstrap_durable,
                                child_timeout,
                            ) {
                                Ok((sess, actual_fsync)) => {
                                    duckdb_sess = Some(sess);
                                    GuestResponse::DuckdbOpened {
                                        ok: true,
                                        fsync_mode: actual_fsync,
                                    }
                                }
                                Err(error) => GuestResponse::Error { ok: false, error },
                            }
                        }
                    }
                }
            }
            GuestRequest::DuckdbPut {
                seq,
                key,
                value,
                delete_key,
                checkpoint,
            } => {
                if let Some(sess) = duckdb_sess.as_mut() {
                    let k_hex = hex_encode(key.as_bytes());
                    let v_hex = hex_encode(value.as_bytes());
                    let mut sql = format!(
                        "BEGIN TRANSACTION;\n\
                         INSERT INTO kv(k, v) VALUES(decode(from_hex('{k_hex}')), decode(from_hex('{v_hex}'))) \
                         ON CONFLICT(k) DO UPDATE SET v = excluded.v;\n"
                    );
                    if let Some(dk) = delete_key {
                        let dk_hex = hex_encode(dk.as_bytes());
                        sql.push_str(&format!(
                            "DELETE FROM kv WHERE k = decode(from_hex('{dk_hex}'));\n"
                        ));
                    }
                    sql.push_str("COMMIT;");
                    if checkpoint {
                        sql.push_str("\nCHECKPOINT;");
                    }
                    match sess.exec_and_wait(&sql) {
                        Ok(_) => GuestResponse::Ack {
                            ok: true,
                            key: Some(key),
                            seq: Some(seq),
                        },
                        Err(error) => {
                            if sess.exited {
                                duckdb_sess = None;
                            }
                            GuestResponse::Error { ok: false, error }
                        }
                    }
                } else {
                    GuestResponse::Error {
                        ok: false,
                        error: "duckdb session not open".to_string(),
                    }
                }
            }
            GuestRequest::DuckdbVerify {
                db,
                run_checkpoint,
                fsync_mode,
            } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    if let Some(mut old) = duckdb_sess.take() {
                        old.close_graceful(true);
                    }
                    cleanup_enospc_filler_if_present(&data_dir);
                    handle_duckdb_verify(
                        &data_dir,
                        &db,
                        run_checkpoint,
                        fsync_mode.as_deref(),
                        &block_name,
                        &fs_type,
                        child_timeout,
                    )
                }
            }
            GuestRequest::PackOpen {
                adapter,
                config_json,
            } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    if let Some(mut old) = pack_sess.take() {
                        old.close_graceful(true);
                    }
                    for mut svc in services.drain(..).rev() {
                        svc.stop_graceful();
                    }
                    for mut ctr in containers.drain(..).rev() {
                        ctr.stop_graceful();
                    }
                    client_pool.shutdown_all(false);
                    match PersistentPackAdapter::open(
                        &adapter,
                        &data_dir,
                        &config_json,
                        data2_mounted,
                        node_id,
                        child_timeout,
                    ) {
                        Ok((sess, info)) => {
                            pack_sess = Some(sess);
                            GuestResponse::PackOpened { ok: true, info }
                        }
                        Err(error) => GuestResponse::Error { ok: false, error },
                    }
                }
            }
            GuestRequest::PackStep {
                seq,
                key,
                value,
                delete_key,
            } => {
                if let Some(sess) = pack_sess.as_mut() {
                    match sess.step(seq, &key, &value, delete_key.as_deref()) {
                        Ok(()) => GuestResponse::Ack {
                            ok: true,
                            key: Some(key),
                            seq: Some(seq),
                        },
                        Err(error) => {
                            if sess.exited {
                                pack_sess = None;
                            }
                            GuestResponse::Error { ok: false, error }
                        }
                    }
                } else {
                    GuestResponse::Error {
                        ok: false,
                        error: "GenericPack adapter session not open".to_string(),
                    }
                }
            }
            GuestRequest::PackVerify {
                adapter,
                config_json,
            } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    if let Some(mut old) = pack_sess.take() {
                        old.close_graceful(true);
                    }
                    for mut svc in services.drain(..).rev() {
                        svc.stop_graceful();
                    }
                    for mut ctr in containers.drain(..).rev() {
                        ctr.stop_graceful();
                    }
                    client_pool.shutdown_all(false);
                    cleanup_enospc_filler_if_present(&data_dir);
                    handle_pack_verify(
                        &data_dir,
                        &adapter,
                        &config_json,
                        &block_name,
                        block_name2.as_deref(),
                        &fs_type,
                        data2_mounted,
                        data2_mount_err.as_deref(),
                        node_id,
                        child_timeout,
                    )
                }
            }
            GuestRequest::Exec { program, args } => {
                let mut cmd = Command::new(&program);
                cmd.args(&args);
                match run_command_with_timeout(&mut cmd, None, child_timeout) {
                    Ok(out) => GuestResponse::ExecResult {
                        ok: out.status.success(),
                        exit_code: out.status.code().unwrap_or(-1),
                        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                    },
                    Err(OneshotErr::TimedOut) => GuestResponse::Error {
                        ok: false,
                        error: format!(
                            "exec {program} timed out after {}ms",
                            child_timeout.as_millis()
                        ),
                    },
                    Err(OneshotErr::Spawn(e)) => GuestResponse::Error {
                        ok: false,
                        error: format!("exec {program} failed: {e}"),
                    },
                    Err(OneshotErr::Io(e)) => GuestResponse::Error {
                        ok: false,
                        error: format!("exec {program} I/O failed: {e}"),
                    },
                }
            }
            GuestRequest::Fsck { device } => {
                let primary_dev = format!("/dev/{block_name}");
                let data2_dev = block_name2.as_deref().map(|b| format!("/dev/{b}"));
                let target_dev = device.unwrap_or_else(|| primary_dev.clone());
                if !target_dev.starts_with("/dev/") || target_dev.contains("..") {
                    GuestResponse::Error {
                        ok: false,
                        error: format!("invalid block device path for fsck: {target_dev:?}"),
                    }
                } else if target_dev != primary_dev
                    && data2_dev.as_deref() != Some(target_dev.as_str())
                {
                    GuestResponse::Error {
                        ok: false,
                        error: format!(
                            "refusing to run e2fsck on unrecognized device {target_dev:?} (known: {primary_dev:?}, {data2_dev:?})"
                        ),
                    }
                } else {
                    if let Some(mut old) = sqlite_sess.take() {
                        old.close_graceful(true);
                    }
                    if let Some(mut old) = duckdb_sess.take() {
                        old.close_graceful(true);
                    }
                    if let Some(mut old) = pack_sess.take() {
                        old.close_graceful(true);
                    }
                    for mut svc in services.drain(..).rev() {
                        svc.stop_graceful();
                    }
                    for mut ctr in containers.drain(..).rev() {
                        ctr.stop_graceful();
                    }
                    client_pool.shutdown_all(true);
                    let umount_res: Result<(), String> = if target_dev == primary_dev {
                        if mounted {
                            if umount_with_timeout(&data_dir) {
                                mounted = false;
                                Ok(())
                            } else {
                                Err(
                                    "umount /mnt/data failed or timed out; refusing to run e2fsck on mounted fs"
                                        .to_string(),
                                )
                            }
                        } else {
                            Ok(())
                        }
                    } else if data2_mounted {
                        if umount_with_timeout(Path::new("/mnt/data2")) {
                            data2_mounted = false;
                            Ok(())
                        } else {
                            Err(
                                "umount /mnt/data2 failed or timed out; refusing to run e2fsck on mounted fs"
                                    .to_string(),
                            )
                        }
                    } else {
                        Ok(())
                    };
                    match umount_res {
                        Err(error) => GuestResponse::Error { ok: false, error },
                        Ok(()) => {
                            // Verify exclusive ownership via `O_EXCL` before e2fsck so a leaked
                            // mount namespace can never cause e2fsck on a live mounted fs (`K-2`).
                            let excl_ok = std::ffi::CString::new(target_dev.as_bytes())
                                .ok()
                                .map(|c| unsafe {
                                    let fd = libc::open(
                                        c.as_ptr(),
                                        libc::O_RDONLY | libc::O_EXCL | libc::O_CLOEXEC,
                                    );
                                    if fd >= 0 {
                                        libc::close(fd);
                                        true
                                    } else {
                                        false
                                    }
                                })
                                .unwrap_or(false);
                            if !excl_ok {
                                GuestResponse::Error {
                                    ok: false,
                                    error: format!(
                                        "block device {target_dev:?} is still busy (O_EXCL failed); refusing to run e2fsck"
                                    ),
                                }
                            } else {
                                // Detect on-disk superblock magic (`XFSB` vs ext4) and run read-only check.
                                let is_xfs = File::open(&target_dev)
                                    .and_then(|mut f| {
                                        let mut hdr = [0u8; 4];
                                        f.read_exact(&mut hdr)?;
                                        Ok(&hdr == b"XFSB")
                                    })
                                    .unwrap_or_else(|_| fs_type == "xfs");
                                let (fsck_bin, mut cmd) = if is_xfs {
                                    let mut c = Command::new("/sbin/xfs_repair");
                                    c.args(["-n", &target_dev]);
                                    ("xfs_repair", c)
                                } else {
                                    let mut c = Command::new("/sbin/e2fsck");
                                    c.args(["-f", "-n", "--", &target_dev]);
                                    ("e2fsck", c)
                                };
                                match run_command_with_timeout(&mut cmd, None, child_timeout) {
                                    Ok(out) => {
                                        let mut combined =
                                            String::from_utf8_lossy(&out.stdout).to_string();
                                        combined.push_str(&String::from_utf8_lossy(&out.stderr));
                                        GuestResponse::FsckResult {
                                            ok: out.status.success(),
                                            exit_code: out.status.code().unwrap_or(-1),
                                            output: combined,
                                        }
                                    }
                                    Err(OneshotErr::TimedOut) => GuestResponse::Error {
                                        ok: false,
                                        error: format!(
                                            "{fsck_bin} timed out after {}ms",
                                            child_timeout.as_millis()
                                        ),
                                    },
                                    Err(OneshotErr::Spawn(e)) => GuestResponse::Error {
                                        ok: false,
                                        error: format!("{fsck_bin} spawn failed: {e}"),
                                    },
                                    Err(OneshotErr::Io(e)) => GuestResponse::Error {
                                        ok: false,
                                        error: format!("{fsck_bin} I/O failed: {e}"),
                                    },
                                }
                            }
                        }
                    }
                }
            }
            GuestRequest::ServiceStart {
                name,
                program,
                args,
                env,
                ready_tcp,
                ready_http_path,
                ready_timeout_ms,
                monotonic_offset_ms,
            } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    cleanup_enospc_filler_if_present(&data_dir);
                    let ready_to = Duration::from_millis(ready_timeout_ms.clamp(500, 60_000));
                    match client_ops::ManagedService::start(
                        name.as_deref(),
                        &program,
                        &args,
                        &env,
                        &data_dir,
                        data2_mounted,
                        node_id,
                        ready_tcp.as_deref(),
                        ready_http_path.as_deref(),
                        ready_to,
                        monotonic_offset_ms,
                    ) {
                        Ok((svc, pid, info)) => {
                            services.push(svc);
                            GuestResponse::ServiceStarted {
                                ok: true,
                                pid,
                                info,
                            }
                        }
                        Err(error) => GuestResponse::Error { ok: false, error },
                    }
                }
            }
            GuestRequest::ContainerStart { spec } => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    cleanup_enospc_filler_if_present(&data_dir);
                    match container::ManagedContainer::start(&spec, &container_disks, &data_dir) {
                        Ok((ctr, pid, info)) => {
                            containers.push(ctr);
                            GuestResponse::ServiceStarted {
                                ok: true,
                                pid,
                                info,
                            }
                        }
                        Err(error) => GuestResponse::Error { ok: false, error },
                    }
                }
            }
            GuestRequest::ContainerExec {
                name,
                argv,
                timeout_ms,
            } => {
                if let Some(ctr) = containers.iter_mut().rev().find(|c| c.name == name) {
                    let to = Duration::from_millis(timeout_ms.clamp(200, 120_000));
                    match ctr.exec(&argv, to) {
                        Ok((exit_code, stdout, stderr)) => GuestResponse::ContainerExecResult {
                            ok: exit_code == 0,
                            exit_code,
                            stdout,
                            stderr,
                        },
                        Err(error) => GuestResponse::Error { ok: false, error },
                    }
                } else {
                    GuestResponse::Error {
                        ok: false,
                        error: format!("container {name:?} is not running"),
                    }
                }
            }
            GuestRequest::ServiceStop => {
                cgroup::reset_all_targets();
                let stopped = services.len() + containers.len();
                for mut svc in services.drain(..).rev() {
                    svc.stop_graceful();
                }
                for mut ctr in containers.drain(..).rev() {
                    ctr.stop_graceful();
                }
                GuestResponse::ServiceStopped { ok: true, stopped }
            }
            GuestRequest::FsHealth => {
                let mut health = if mounted {
                    read_fs_health(&data_dir, &block_name, &fs_type)
                } else {
                    FsHealthInfo {
                        fs_type: fs_type.clone(),
                        ..Default::default()
                    }
                };
                if data2_mounted {
                    if let Some(b2) = block_name2.as_deref() {
                        let h2 = read_fs_health(Path::new("/mnt/data2"), b2, &fs_type);
                        sum_fs_health(&mut health, &h2);
                    }
                }
                GuestResponse::FsHealthState { ok: true, health }
            }
            GuestRequest::OpMarker { marker_id, fence } => {
                *current_marker.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(marker_id.clone());
                let mut files_drained = 0usize;
                let mut inflight_quiesced = true;
                match fence {
                    MarkerFence::None => {}
                    MarkerFence::QuiesceInflight => {
                        inflight_quiesced = quiesce_block_inflight(&block_name);
                        if data2_mounted {
                            if let Some(b2) = block_name2.as_deref() {
                                inflight_quiesced &= quiesce_block_inflight(b2);
                            }
                        }
                    }
                    MarkerFence::DrainDataWriteback => {
                        if mounted {
                            let mut errs = Vec::new();
                            files_drained = trigger_writeback_dir(&data_dir, &mut errs);
                            if data2_mounted {
                                files_drained +=
                                    trigger_writeback_dir(Path::new("/mnt/data2"), &mut errs);
                            }
                        }
                        inflight_quiesced = quiesce_block_inflight(&block_name);
                        if data2_mounted {
                            if let Some(b2) = block_name2.as_deref() {
                                inflight_quiesced &= quiesce_block_inflight(b2);
                            }
                        }
                    }
                }
                GuestResponse::OpMarkerAck {
                    ok: true,
                    marker_id,
                    files_drained,
                    inflight_quiesced,
                }
            }
            GuestRequest::FiemapScan {
                rel_path,
                max_files,
                probe_unwritten_zeros,
                include_hashes,
            } => {
                if !mounted {
                    GuestResponse::FiemapResult {
                        ok: false,
                        files: Vec::new(),
                        truncated: false,
                        error: Some("data filesystem is not mounted".to_string()),
                    }
                } else {
                    handle_fiemap_scan(
                        &data_dir,
                        rel_path.as_deref(),
                        max_files,
                        probe_unwritten_zeros,
                        include_hashes,
                    )
                }
            }
            GuestRequest::FillDisk { leave_bytes } => {
                if !mounted {
                    GuestResponse::DiskFillResult {
                        ok: false,
                        allocated_bytes: 0,
                        avail_bytes: 0,
                        error: Some("data filesystem is not mounted".to_string()),
                    }
                } else {
                    // When `leave_bytes == 0`, drain `f_bfree` (including ext4's 5% root-reserved pool)
                    // so BOTH root targets (e.g. generic_pack) and non-root pods hit true `-ENOSPC`.
                    // When `leave_bytes > 0` with an active non-root container OR any live non-root
                    // process (e.g. UID-0 Postgres entrypoint after `gosu`), target `f_bavail` (`PP-3`).
                    let use_bavail = leave_bytes > 0
                        && (containers.iter().any(|c| c.is_non_root())
                            || guest_has_non_root_process());
                    handle_fill_disk(&data_dir, leave_bytes, use_bavail)
                }
            }
            GuestRequest::ReleaseDisk => {
                if !mounted {
                    GuestResponse::DiskFillResult {
                        ok: false,
                        allocated_bytes: 0,
                        avail_bytes: 0,
                        error: Some("data filesystem is not mounted".to_string()),
                    }
                } else {
                    let use_bavail = containers.iter().any(|c| c.is_non_root())
                        || guest_has_non_root_process();
                    handle_release_disk(&data_dir, use_bavail)
                }
            }
            GuestRequest::TriggerWriteback => {
                if !mounted {
                    GuestResponse::Error {
                        ok: false,
                        error: "data filesystem is not mounted".to_string(),
                    }
                } else {
                    let mut errors = Vec::new();
                    let mut files_flushed = trigger_writeback_dir(&data_dir, &mut errors);
                    if data2_mounted {
                        files_flushed += trigger_writeback_dir(Path::new("/mnt/data2"), &mut errors);
                    }
                    GuestResponse::WritebackDone {
                        ok: errors.is_empty(),
                        files_flushed,
                        errors,
                    }
                }
            }
            GuestRequest::RunCommand {
                target,
                argv,
                env,
                receipt_content,
                ambiguous_content,
                watch_receipt_read,
                capture_effects_out,
                stream_markers,
                strip_tools_lib_path,
                marker_fault_actions,
                timeout_ms,
            } => handle_run_command(
                req_id,
                target,
                argv,
                env,
                receipt_content,
                ambiguous_content,
                watch_receipt_read,
                capture_effects_out,
                stream_markers,
                strip_tools_lib_path,
                marker_fault_actions,
                timeout_ms,
                mounted,
                &data_dir,
                &block_name,
                block_name2.as_deref(),
                data2_mounted,
                &mut containers,
                &current_marker,
                &mock_mgr,
                &mut ctl_reader,
                &ctl_write,
            ),
            GuestRequest::MockStart {
                specs,
                seed_effects,
            } => {
                let mut host_aliases: Vec<String> = Vec::new();
                for sp in &specs {
                    for h in &sp.hosts {
                        let ht = h.trim();
                        if !ht.is_empty()
                            && ht != "localhost"
                            && ht.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
                            })
                            && !host_aliases.iter().any(|x| x == ht)
                        {
                            host_aliases.push(ht.to_string());
                        }
                    }
                }
                match mock_mgr.start(specs, seed_effects) {
                    Ok(endpoints) => {
                        if !host_aliases.is_empty() {
                            let mut hosts_txt = String::from("127.0.0.1 localhost");
                            for h in &host_aliases {
                                hosts_txt.push(' ');
                                hosts_txt.push_str(h);
                            }
                            hosts_txt.push('\n');
                            let _ = fs::write("/etc/hosts", hosts_txt.as_bytes());
                        }
                        GuestResponse::MockStarted {
                            ok: true,
                            endpoints,
                        }
                    }
                    Err(error) => GuestResponse::Error { ok: false, error },
                }
            }
            GuestRequest::MockDrain { reset } => {
                let (records, dropped) = mock_mgr.drain(reset);
                GuestResponse::MockLog {
                    ok: true,
                    records,
                    dropped,
                }
            }
            GuestRequest::MockStop => {
                let stopped = mock_mgr.stop();
                GuestResponse::MockStopped { ok: true, stopped }
            }
            GuestRequest::ClockSet {
                unix_sec,
                unix_nsec,
            } => handle_clock_set(unix_sec, unix_nsec),
            GuestRequest::ClockStep { delta_ms } => handle_clock_step(delta_ms),
            GuestRequest::ProcessFreeze {
                target,
                frozen,
                max_duration_ms,
            } => cgroup::handle_process_freeze(target.as_deref(), frozen, max_duration_ms),
            GuestRequest::CpuThrottle {
                target,
                quota_pct,
                period_us,
            } => cgroup::handle_cpu_throttle(target.as_deref(), quota_pct, period_us),
            GuestRequest::MemoryLimit {
                target,
                high_bytes,
                max_bytes,
                relative_unreclaimable_pct,
                headroom_bytes,
                oom_group,
                clear,
            } => cgroup::handle_memory_limit(
                target.as_deref(),
                high_bytes,
                max_bytes,
                relative_unreclaimable_pct,
                headroom_bytes,
                oom_group,
                clear,
            ),
            GuestRequest::MemoryStats { target } => cgroup::handle_memory_stats(target.as_deref()),
            GuestRequest::DrainProperties { reset } => props_fwd.drain(reset),
            GuestRequest::ReadCoverage { reset } => coverage::handle_read_coverage(reset),
            GuestRequest::ReseedRng { seed_bytes } => handle_reseed_rng(&seed_bytes),
            GuestRequest::ProcessJitter {
                target,
                duration_ms,
                seed,
            } => cgroup::handle_process_jitter(target.as_deref(), duration_ms, seed),
            GuestRequest::Shutdown => {
                coverage::shutdown_ebpf_syscall_coverage();
                cgroup::reset_all_targets();
                props_fwd.stop();
                let _ = mock_mgr.stop();
                if let Some(mut old) = sqlite_sess.take() {
                    old.close_graceful(true);
                }
                if let Some(mut old) = duckdb_sess.take() {
                    old.close_graceful(true);
                }
                if let Some(mut old) = pack_sess.take() {
                    old.close_graceful(true);
                }
                for mut svc in services.drain(..).rev() {
                    svc.stop_graceful();
                }
                for mut ctr in containers.drain(..).rev() {
                    ctr.stop_graceful();
                }
                client_pool.shutdown_all(true);
                if data2_mounted {
                    let _ = umount_with_timeout(Path::new("/mnt/data2"));
                    data2_mounted = false;
                }
                if mounted {
                    let _ = umount_with_timeout(&data_dir);
                    mounted = false;
                }
                clean_shutdown = true;
                GuestResponse::Bye { ok: true }
            }
        };

        let resp = RpcResponse {
            id: req_id,
            payload,
        };
        if let Err(e) = write_response_with_retry(
            &mut ctl_write.lock().unwrap_or_else(|p| p.into_inner()),
            &resp,
            false,
        ) {
            eprintln!("nemesis-guest-agent: write error: {e}");
            break;
        }
        if clean_shutdown {
            thread::sleep(Duration::from_millis(15));
            break;
        }
    }

    // Ensure all child sessions, services, mock servers, and client pool workers tear down cleanly even on EOF/error.
    coverage::shutdown_ebpf_syscall_coverage();
    cgroup::reset_all_targets();
    props_fwd.stop();
    let _ = mock_mgr.stop();
    client_pool.shutdown_all(true);
    if clean_shutdown { 0 } else { 1 }
}

/// Linux `RNDADDENTROPY` (`_IOW('R', 0x03, int[2])`) and `RNDRESEEDCRNG` (`_IO('R', 0x07)`).
const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
const RNDRESEEDCRNG: libc::c_ulong = 0x0000_5207;

/// Mix `seed_bytes` into the guest kernel entropy pool and force an immediate CRNG + vDSO
/// `getrandom` generation bump so `MAP_PRIVATE` CoW sibling VM forks never share cloned PRNG state.
fn handle_reseed_rng(seed_bytes: &[u8]) -> GuestResponse {
    if seed_bytes.is_empty() || seed_bytes.len() > 1024 {
        return GuestResponse::Error {
            ok: false,
            error: format!(
                "ReseedRng seed_bytes length ({}) must be in 1..=1024",
                seed_bytes.len()
            ),
        };
    }
    let file = match OpenOptions::new().read(true).write(true).open("/dev/urandom") {
        Ok(f) => f,
        Err(e) => {
            return GuestResponse::Error {
                ok: false,
                error: format!("failed opening /dev/urandom for ReseedRng: {e}"),
            };
        }
    };
    let entropy_bits = (seed_bytes.len() as u32).saturating_mul(8);
    // `struct rand_pool_info { int entropy_count; int buf_size; __u32 buf[]; }`
    // Use `Vec<u32>` so alignment is strictly >= align_of::<libc::c_int>().
    let word_count = 2 + seed_bytes.len().div_ceil(4);
    let mut words = vec![0u32; word_count];
    words[0] = entropy_bits;
    words[1] = seed_bytes.len() as u32;
    unsafe {
        std::ptr::copy_nonoverlapping(
            seed_bytes.as_ptr(),
            words.as_mut_ptr().add(2) as *mut u8,
            seed_bytes.len(),
        );
    }
    let fd = file.as_raw_fd();
    let rc_add = unsafe { libc::ioctl(fd, RNDADDENTROPY as _, words.as_ptr()) };
    if rc_add != 0 {
        return GuestResponse::Error {
            ok: false,
            error: format!(
                "ioctl(RNDADDENTROPY) failed on /dev/urandom: {}",
                io::Error::last_os_error()
            ),
        };
    }
    let rc_reseed = unsafe { libc::ioctl(fd, RNDRESEEDCRNG as _, 0 as libc::c_ulong) };
    let crng_reseeded = if rc_reseed == 0 {
        true
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENODATA) {
            // Early boot without virtio-rng (<256 init bits yet): entropy was credited cleanly.
            false
        } else {
            return GuestResponse::Error {
                ok: false,
                error: format!("ioctl(RNDRESEEDCRNG) failed on /dev/urandom: {err}"),
            };
        }
    };
    GuestResponse::RngReseeded {
        ok: true,
        entropy_added_bits: entropy_bits,
        crng_reseeded,
    }
}

const MIN_CLOCK_UNIX_SEC: i64 = 946_684_800; // 2000-01-01T00:00:00Z
const MAX_CLOCK_UNIX_SEC: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z

fn read_realtime_ns() -> Result<i64, String> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } != 0 {
        return Err(format!("clock_gettime(CLOCK_REALTIME) failed: {}", io::Error::last_os_error()));
    }
    Ok(ts
        .tv_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec))
}

fn handle_clock_set(unix_sec: i64, unix_nsec: u32) -> GuestResponse {
    let pre_unix_ns = match read_realtime_ns() {
        Ok(v) => v,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };
    let clamped_sec = unix_sec.clamp(MIN_CLOCK_UNIX_SEC, MAX_CLOCK_UNIX_SEC);
    let clamped_nsec = unix_nsec.min(999_999_999);
    let target = libc::timespec {
        tv_sec: clamped_sec as _,
        tv_nsec: clamped_nsec as libc::c_long,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &target) } != 0 {
        return GuestResponse::Error {
            ok: false,
            error: format!(
                "clock_settime(CLOCK_REALTIME) failed: {}",
                io::Error::last_os_error()
            ),
        };
    }
    let post_unix_ns = read_realtime_ns().unwrap_or(
        clamped_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(clamped_nsec as i64),
    );
    GuestResponse::ClockState {
        ok: true,
        pre_unix_ns,
        post_unix_ns,
    }
}

fn handle_clock_step(delta_ms: i64) -> GuestResponse {
    let pre_unix_ns = match read_realtime_ns() {
        Ok(v) => v,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };
    let delta_ns = (delta_ms as i128).saturating_mul(1_000_000);
    let target_ns = (pre_unix_ns as i128).saturating_add(delta_ns);
    let min_ns = (MIN_CLOCK_UNIX_SEC as i128) * 1_000_000_000;
    let max_ns = (MAX_CLOCK_UNIX_SEC as i128) * 1_000_000_000;
    let clamped_ns = target_ns.clamp(min_ns, max_ns);
    let sec = (clamped_ns / 1_000_000_000) as i64;
    let nsec = (clamped_ns % 1_000_000_000) as u32;
    let target = libc::timespec {
        tv_sec: sec as _,
        tv_nsec: nsec as libc::c_long,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &target) } != 0 {
        return GuestResponse::Error {
            ok: false,
            error: format!(
                "clock_settime(CLOCK_REALTIME) step failed: {}",
                io::Error::last_os_error()
            ),
        };
    }
    let post_unix_ns = read_realtime_ns().unwrap_or(clamped_ns as i64);
    GuestResponse::ClockState {
        ok: true,
        pre_unix_ns,
        post_unix_ns,
    }
}

struct CtlLineReader {
    file: File,
    buf: Vec<u8>,
}

impl CtlLineReader {
    fn new(file: File) -> Self {
        Self {
            file,
            buf: Vec::with_capacity(4096),
        }
    }

    fn as_raw_fd(&self) -> libc::c_int {
        self.file.as_raw_fd()
    }

    fn take_buffered_line(&mut self) -> Option<String> {
        take_line(&mut self.buf)
    }

    /// Perform a single `read(2)` on the blocking control fd (safe after `poll(2)` reports `POLLIN`).
    fn read_once(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 4096];
        loop {
            match self.file.read(&mut tmp) {
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn read_line_blocking(&mut self) -> io::Result<Option<String>> {
        loop {
            if let Some(line) = self.take_buffered_line() {
                return Ok(Some(line));
            }
            let n = self.read_once()?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let rem = std::mem::take(&mut self.buf);
                return Ok(Some(String::from_utf8_lossy(&rem).into_owned()));
            }
        }
    }
}

struct GuestTmpFiles {
    receipt_path: Option<PathBuf>,
    ambiguous_path: Option<PathBuf>,
    effects_path: Option<PathBuf>,
    inotify_fd: libc::c_int,
}

impl GuestTmpFiles {
    fn collect_and_cleanup(mut self) -> (bool, Option<String>) {
        let receipt_opened = if self.inotify_fd >= 0 {
            let opened = container::drain_inotify_opened(self.inotify_fd);
            unsafe { libc::close(self.inotify_fd) };
            self.inotify_fd = -1;
            opened
        } else {
            false
        };
        let effects_json = self.effects_path.as_deref().and_then(|p| {
            let f = File::open(p).ok()?;
            let mut buf = Vec::new();
            f.take(MAX_CMD_EFFECTS_BYTES as u64).read_to_end(&mut buf).ok()?;
            let s = String::from_utf8_lossy(&buf).trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        });
        if let Some(ref p) = self.receipt_path {
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = self.ambiguous_path {
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = self.effects_path {
            let _ = fs::remove_file(p);
        }
        (receipt_opened, effects_json)
    }
}

impl Drop for GuestTmpFiles {
    fn drop(&mut self) {
        if self.inotify_fd >= 0 {
            unsafe { libc::close(self.inotify_fd) };
            self.inotify_fd = -1;
        }
        if let Some(ref p) = self.receipt_path {
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = self.ambiguous_path {
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = self.effects_path {
            let _ = fs::remove_file(p);
        }
    }
}

fn chmod_path(path: &Path, mode: u32) {
    if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::chmod(c.as_ptr(), mode as libc::mode_t);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_run_command(
    req_id: u64,
    target: CommandExecTarget,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    receipt_content: Option<String>,
    ambiguous_content: Option<String>,
    watch_receipt_read: bool,
    capture_effects_out: bool,
    stream_markers: bool,
    strip_tools_lib_path: bool,
    marker_fault_actions: Vec<GuestMarkerAction>,
    timeout_ms: u64,
    mounted: bool,
    data_dir: &Path,
    block_name: &str,
    block_name2: Option<&str>,
    data2_mounted: bool,
    containers: &mut [container::ManagedContainer],
    current_marker: &Arc<Mutex<Option<String>>>,
    mock_manager: &mock_server::MockManager,
    ctl_reader: &mut CtlLineReader,
    ctl_write: &Arc<Mutex<File>>,
) -> GuestResponse {
    if argv.is_empty() || argv[0].is_empty() {
        return GuestResponse::Error {
            ok: false,
            error: "RunCommand argv must not be empty".to_string(),
        };
    }

    let timeout = Duration::from_millis(timeout_ms.clamp(200, 300_000));
    let any_non_root_container = containers.iter().any(|c| c.is_non_root());

    enum ActiveExec {
        Guest {
            child: Child,
            tmp: GuestTmpFiles,
        },
        Container {
            exec: container::StreamingContainerExec,
            name: String,
        },
    }

    let mut active = match target {
        CommandExecTarget::Guest => {
            let seq = RUN_CMD_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut tmp = GuestTmpFiles {
                receipt_path: None,
                ambiguous_path: None,
                effects_path: None,
                inotify_fd: -1,
            };
            let _ = fs::create_dir_all("/run");
            let mut cmd_env = env;
            cmd_env
                .entry("NEMESIS_TOOLS".to_string())
                .or_insert_with(|| "/mnt/tools".to_string());
            cmd_env
                .entry("PYTHONUNBUFFERED".to_string())
                .or_insert_with(|| "1".to_string());
            if strip_tools_lib_path {
                // Locked `verify_cmd`: never let candidate `/mnt/tools/lib` hijack guest binaries.
                cmd_env.insert("LD_LIBRARY_PATH".to_string(), "/usr/lib:/lib".to_string());
            } else {
                cmd_env
                    .entry("LD_LIBRARY_PATH".to_string())
                    .or_insert_with(|| "/mnt/tools/lib:/usr/lib:/lib".to_string());
            }
            if mounted {
                cmd_env
                    .entry("NEMESIS_DATA".to_string())
                    .or_insert_with(|| data_dir.to_string_lossy().into_owned());
            }

            if let Some(rcpt) = receipt_content.as_deref() {
                let p = PathBuf::from(format!("/run/nemesis-cmd-rcpt-{seq}"));
                if let Err(e) = fs::write(&p, rcpt.as_bytes()) {
                    return GuestResponse::Error {
                        ok: false,
                        error: format!("write guest receipt file failed: {e}"),
                    };
                }
                chmod_path(&p, 0o444);
                let cnt = rcpt.lines().filter(|l| !l.trim().is_empty()).count();
                cmd_env.insert("NEMESIS_RECEIPT".to_string(), p.to_string_lossy().into_owned());
                cmd_env.insert("NEMESIS_RECEIPT_COUNT".to_string(), cnt.to_string());
                if watch_receipt_read {
                    let ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
                    if ifd >= 0 {
                        if let Ok(cp) = std::ffi::CString::new(p.to_string_lossy().as_bytes()) {
                            let wd = unsafe {
                        libc::inotify_add_watch(
                            ifd,
                            cp.as_ptr(),
                            libc::IN_OPEN | libc::IN_DONT_FOLLOW,
                        )
                    };
                            if wd >= 0 {
                                tmp.inotify_fd = ifd;
                            } else {
                                unsafe { libc::close(ifd) };
                            }
                        } else {
                            unsafe { libc::close(ifd) };
                        }
                    }
                }
                tmp.receipt_path = Some(p);
            }

            if let Some(amb) = ambiguous_content.as_deref() {
                let p = PathBuf::from(format!("/run/nemesis-cmd-amb-{seq}"));
                if let Err(e) = fs::write(&p, amb.as_bytes()) {
                    return GuestResponse::Error {
                        ok: false,
                        error: format!("write guest ambiguous file failed: {e}"),
                    };
                }
                chmod_path(&p, 0o444);
                let cnt = amb.lines().filter(|l| !l.trim().is_empty()).count();
                cmd_env.insert("NEMESIS_AMBIGUOUS".to_string(), p.to_string_lossy().into_owned());
                cmd_env.insert("NEMESIS_AMBIGUOUS_COUNT".to_string(), cnt.to_string());
                tmp.ambiguous_path = Some(p);
            }

            if capture_effects_out {
                let p = PathBuf::from(format!("/run/nemesis-cmd-eff-{seq}.json"));
                if let Err(e) = fs::write(&p, b"") {
                    return GuestResponse::Error {
                        ok: false,
                        error: format!("create guest effects file failed: {e}"),
                    };
                }
                chmod_path(&p, 0o666);
                cmd_env.insert("NEMESIS_EFFECTS_OUT".to_string(), p.to_string_lossy().into_owned());
                tmp.effects_path = Some(p);
            }

            let mut cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..])
                .env("NEMESIS_ASSERTIONS_FILE", props::PROPS_FILE_PATH)
                .env("NEMESIS_COV_SHM", coverage::COV_SHM_PATH)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if stream_markers {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            for (k, v) in &cmd_env {
                cmd.env(k, v);
            }
            let child = match spawn_in_new_pgroup(&mut cmd) {
                Ok(c) => c,
                Err(e) => {
                    return GuestResponse::Error {
                        ok: false,
                        error: format!("spawn RunCommand {:?} failed: {e}", argv[0]),
                    };
                }
            };
            ActiveExec::Guest { child, tmp }
        }
        CommandExecTarget::Container { name } => {
            let Some(ctr) = containers.iter_mut().rev().find(|c| c.name == name) else {
                return GuestResponse::Error {
                    ok: false,
                    error: format!("container {name:?} is not running"),
                };
            };
            match ctr.spawn_exec_streaming(
                &argv,
                &env,
                receipt_content.as_deref(),
                ambiguous_content.as_deref(),
                watch_receipt_read,
                capture_effects_out,
                stream_markers,
            ) {
                Ok(exec) => ActiveExec::Container { exec, name },
                Err(error) => return GuestResponse::Error { ok: false, error },
            }
        }
    };

    let child_ref: &mut Child = match &mut active {
        ActiveExec::Guest { child, .. } => child,
        ActiveExec::Container { exec, .. } => &mut exec.child,
    };
    let mut stdin_pipe = if stream_markers {
        child_ref.stdin.take()
    } else {
        None
    };
    let Some(mut stdout_pipe) = child_ref.stdout.take() else {
        return GuestResponse::Error {
            ok: false,
            error: "RunCommand missing stdout pipe".to_string(),
        };
    };
    let Some(mut stderr_pipe) = child_ref.stderr.take() else {
        return GuestResponse::Error {
            ok: false,
            error: "RunCommand missing stderr pipe".to_string(),
        };
    };
    if let Err(e) = set_nonblocking(stdout_pipe.as_raw_fd())
        .and_then(|()| set_nonblocking(stderr_pipe.as_raw_fd()))
        .and_then(|()| {
            if let Some(ref s) = stdin_pipe {
                set_nonblocking(s.as_raw_fd())
            } else {
                Ok(())
            }
        })
    {
        return GuestResponse::Error { ok: false, error: e };
    }

    let mut out_buf: Vec<u8> = Vec::new();
    let mut err_buf: Vec<u8> = Vec::new();
    let mut err_truncated = false;
    let mut line_buf: Vec<u8> = Vec::new();
    let mut stdin_pending: Vec<u8> = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let mut timed_out = false;
    let mut protocol_error: Option<String> = None;

    let mut stream_seq: u64 = 0;
    let mut marker_ordinal: usize = 0;
    let mut receipt_count: usize = 0;
    // `(ack_seq, write_ok_to_stdin)`: `true` for `NEMESIS_MARKER_SYNC`, `false` for `NEMESIS_RECEIPT`/`AMBIGUOUS`.
    let mut waiting_ack: Option<(u64, bool)> = None;
    let mock_hook_guard = if stream_markers {
        mock_manager.install_effect_hook().ok()
    } else {
        None
    };
    let mock_hook_fd: libc::c_int = mock_hook_guard
        .as_ref()
        .map(|g| g.read_fd())
        .unwrap_or(-1);
    type MockAckSlot = Arc<(Mutex<Option<bool>>, std::sync::Condvar)>;
    let mut pending_mock_acks: BTreeMap<u64, MockAckSlot> = BTreeMap::new();

    let emit_event = |seq: u64, event: CmdStreamEventKind| -> Result<(), String> {
        let resp = RpcResponse {
            id: req_id,
            payload: GuestResponse::CmdStreamEvent { seq, event },
        };
        write_response_with_retry(
            &mut ctl_write.lock().unwrap_or_else(|p| p.into_inner()),
            &resp,
            false,
        )
        .map_err(|e| format!("failed sending CmdStreamEvent over ctl: {e}"))
    };

    let process_protocol_line = |raw_line: &str,
                                 stream_seq: &mut u64,
                                 marker_ordinal: &mut usize,
                                 receipt_count: &mut usize,
                                 waiting_ack: &mut Option<(u64, bool)>|
     -> Result<bool, String> {
        if raw_line.len() > MAX_CMD_LINE_BYTES {
            return Err(format!(
                "RunCommand stdout line exceeded {MAX_CMD_LINE_BYTES}B cap ({} bytes)",
                raw_line.len()
            ));
        }
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line
            .strip_prefix("NEMESIS_MARKER_SYNC ")
            .or_else(|| line.strip_prefix("NEMESIS_MARKER "))
        {
            let sync = line.starts_with("NEMESIS_MARKER_SYNC ");
            let marker_id = rest.trim().to_string();
            if marker_id.is_empty() {
                return Err("empty marker_id in NEMESIS_MARKER line".to_string());
            }
            if marker_id.starts_with("__nemesis_") {
                return Err(format!(
                    "reserved marker prefix `__nemesis_` forbidden in workload stdout: {marker_id:?}"
                ));
            }
            let _ = quiesce_block_inflight(block_name);
            if data2_mounted {
                if let Some(b2) = block_name2 {
                    let _ = quiesce_block_inflight(b2);
                }
            }
            *current_marker.lock().unwrap_or_else(|p| p.into_inner()) = Some(marker_id.clone());

            let cur_ord = *marker_ordinal;
            *marker_ordinal += 1;

            // Execute synchronous guest-side fault actions (e.g. FillDiskAtOrdinal) with zero RTT race.
            for act in &marker_fault_actions {
                match *act {
                    GuestMarkerAction::FillDiskAtOrdinal {
                        ordinal,
                        leave_bytes,
                    } if ordinal == cur_ord => {
                        let (ok, allocated_bytes, avail_bytes, error) = if !mounted {
                            (
                                false,
                                0,
                                0,
                                Some("data filesystem is not mounted".to_string()),
                            )
                        } else {
                            let use_bavail = leave_bytes > 0
                                && (any_non_root_container || guest_has_non_root_process());
                            match handle_fill_disk(data_dir, leave_bytes, use_bavail) {
                                GuestResponse::DiskFillResult {
                                    ok,
                                    allocated_bytes,
                                    avail_bytes,
                                    error,
                                } => (ok, allocated_bytes, avail_bytes, error),
                                other => (false, 0, 0, Some(format!("unexpected fill response: {other:?}"))),
                            }
                        };
                        *stream_seq += 1;
                        emit_event(
                            *stream_seq,
                            CmdStreamEventKind::MarkerActionResult {
                                ordinal: cur_ord,
                                ok,
                                allocated_bytes,
                                avail_bytes,
                                error,
                            },
                        )?;
                    }
                    _ => {}
                }
            }

            *stream_seq += 1;
            let seq_now = *stream_seq;
            emit_event(seq_now, CmdStreamEventKind::Marker { marker_id, sync })?;
            if sync {
                *waiting_ack = Some((seq_now, true));
            }
            return Ok(true);
        } else if let Some(rest) = line.strip_prefix("NEMESIS_RECEIPT ") {
            let trimmed = rest.trim();
            let (rid, payload) = match trimmed.split_once(char::is_whitespace) {
                Some((id, rest_p)) => (id.trim(), rest_p.trim()),
                None => (trimmed, ""),
            };
            if rid.is_empty() {
                return Err("empty receipt_id in NEMESIS_RECEIPT line".to_string());
            }
            *receipt_count += 1;
            if *receipt_count > MAX_CMD_RECEIPTS {
                return Err(format!(
                    "RunCommand exceeded {MAX_CMD_RECEIPTS} receipt cap"
                ));
            }
            let _ = quiesce_block_inflight(block_name);
            if data2_mounted {
                if let Some(b2) = block_name2 {
                    let _ = quiesce_block_inflight(b2);
                }
            }
            *current_marker.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!("after_{rid}"));
            *stream_seq += 1;
            let seq_now = *stream_seq;
            emit_event(
                seq_now,
                CmdStreamEventKind::Receipt {
                    receipt_id: rid.to_string(),
                    payload: payload.to_string(),
                },
            )?;
            *waiting_ack = Some((seq_now, false));
            return Ok(true);
        } else if let Some(rest) = line.strip_prefix("NEMESIS_AMBIGUOUS ") {
            let trimmed = rest.trim();
            let (rid, payload) = match trimmed.split_once(char::is_whitespace) {
                Some((id, rest_p)) => (id.trim(), rest_p.trim()),
                None => (trimmed, ""),
            };
            if rid.is_empty() {
                return Err("empty receipt_id in NEMESIS_AMBIGUOUS line".to_string());
            }
            *receipt_count += 1;
            if *receipt_count > MAX_CMD_RECEIPTS {
                return Err(format!(
                    "RunCommand exceeded {MAX_CMD_RECEIPTS} receipt cap"
                ));
            }
            let _ = quiesce_block_inflight(block_name);
            *stream_seq += 1;
            let seq_now = *stream_seq;
            emit_event(
                seq_now,
                CmdStreamEventKind::Ambiguous {
                    receipt_id: rid.to_string(),
                    payload: payload.to_string(),
                },
            )?;
            *waiting_ack = Some((seq_now, false));
            return Ok(true);
        }
        Ok(false)
    };

    let deadline = Instant::now() + timeout;
    let out_fd = stdout_pipe.as_raw_fd();
    let err_fd = stderr_pipe.as_raw_fd();
    let ctl_fd = ctl_reader.as_raw_fd();
    let mut read_tmp = [0u8; 4096];

    loop {
        // 1. Drain any already-buffered CmdMarkerAck lines before sleeping in poll.
        if waiting_ack.is_some() || !pending_mock_acks.is_empty() {
            while let Some(ctl_line) = ctl_reader.take_buffered_line() {
                let t = ctl_line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(RpcRequest {
                    payload: GuestRequest::CmdMarkerAck { req_id: r, seq: s },
                    ..
                }) = serde_json::from_str::<RpcRequest>(t)
                {
                    if r == req_id {
                        if let Some((expected, write_ok)) = waiting_ack {
                            if s == expected {
                                waiting_ack = None;
                                if write_ok {
                                    stdin_pending.extend_from_slice(b"OK\n");
                                }
                                continue;
                            }
                        }
                        if let Some(done) = pending_mock_acks.remove(&s) {
                            let (lock, cvar) = &*done;
                            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
                            *g = Some(true);
                            cvar.notify_all();
                        }
                    }
                }
            }
        }

        // 2. Process complete stdout protocol lines whenever not paused waiting for a sync ack.
        if stream_markers {
            while waiting_ack.is_none() {
                let Some(pos) = line_buf.iter().position(|&b| b == b'\n') else {
                    break;
                };
                let raw: Vec<u8> = line_buf.drain(..=pos).collect();
                let line_str = String::from_utf8_lossy(&raw[..raw.len().saturating_sub(1)]);
                match process_protocol_line(
                    &line_str,
                    &mut stream_seq,
                    &mut marker_ordinal,
                    &mut receipt_count,
                    &mut waiting_ack,
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        if out_buf.len().saturating_add(raw.len()) > MAX_CMD_STDOUT_BYTES {
                            protocol_error = Some(format!(
                                "RunCommand stdout exceeded {MAX_CMD_STDOUT_BYTES}B cap"
                            ));
                            break;
                        }
                        out_buf.extend_from_slice(&raw);
                    }
                    Err(e) => {
                        protocol_error = Some(e);
                        break;
                    }
                }
            }
            if protocol_error.is_some() {
                break;
            }
            if line_buf.len() > MAX_CMD_LINE_BYTES {
                protocol_error = Some(format!(
                    "RunCommand unterminated stdout line exceeded {MAX_CMD_LINE_BYTES}B cap"
                ));
                break;
            }
        }

        // 3. Exit loop once child closed both pipes and no sync ack is still pending.
        if out_eof && err_eof && waiting_ack.is_none() && pending_mock_acks.is_empty() {
            if stream_markers && !line_buf.is_empty() {
                let tail = String::from_utf8_lossy(&line_buf).into_owned();
                let raw_tail = std::mem::take(&mut line_buf);
                match process_protocol_line(
                    &tail,
                    &mut stream_seq,
                    &mut marker_ordinal,
                    &mut receipt_count,
                    &mut waiting_ack,
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        if out_buf.len().saturating_add(raw_tail.len()) > MAX_CMD_STDOUT_BYTES {
                            protocol_error = Some(format!(
                                "RunCommand stdout exceeded {MAX_CMD_STDOUT_BYTES}B cap"
                            ));
                            break;
                        }
                        out_buf.extend_from_slice(&raw_tail);
                    }
                    Err(e) => {
                        protocol_error = Some(e);
                        break;
                    }
                }
                // If the trailing line itself was a NEMESIS_MARKER_SYNC, continue loop to drain ack.
                if waiting_ack.is_some() {
                    continue;
                }
            }
            break;
        }

        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            break;
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, 5_000) as libc::c_int;

        let in_fd = if !stdin_pending.is_empty() {
            stdin_pipe.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1)
        } else {
            -1
        };
        let need_ctl_ack = waiting_ack.is_some() || !pending_mock_acks.is_empty();
        let mut fds = [
            libc::pollfd {
                fd: if out_eof || (stream_markers && waiting_ack.is_some()) {
                    -1
                } else {
                    out_fd
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if err_eof { -1 } else { err_fd },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: in_fd,
                events: libc::POLLOUT,
                revents: 0,
            },
            libc::pollfd {
                fd: if need_ctl_ack { ctl_fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: mock_hook_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 5, rem_ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            protocol_error = Some(format!("RunCommand poll failed: {e}"));
            break;
        }
        if rc == 0 {
            continue;
        }

        if fds[4].revents != 0 {
            let mut drain_buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        mock_hook_fd,
                        drain_buf.as_mut_ptr() as *mut libc::c_void,
                        drain_buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
            if let Some(ref guard) = mock_hook_guard {
                let pending = guard.pop_pending();
                if !pending.is_empty() {
                    let _ = quiesce_block_inflight(block_name);
                    if data2_mounted {
                        if let Some(b2) = block_name2 {
                            let _ = quiesce_block_inflight(b2);
                        }
                    }
                    for item in pending {
                        stream_seq += 1;
                        let seq_now = stream_seq;
                        pending_mock_acks.insert(seq_now, item.done);
                        if let Err(e) = emit_event(
                            seq_now,
                            CmdStreamEventKind::MockEffect {
                                mock: item.mock,
                                seq: item.effect_seq,
                            },
                        ) {
                            protocol_error = Some(e);
                            break;
                        }
                    }
                    if protocol_error.is_some() {
                        break;
                    }
                }
            }
        }

        if fds[2].revents != 0 && !stdin_pending.is_empty() {
            if let Some(s) = stdin_pipe.as_mut() {
                match s.write(&stdin_pending) {
                    Ok(0) => {
                        stdin_pending.clear();
                        stdin_pipe = None;
                    }
                    Ok(n) => {
                        stdin_pending.drain(..n);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        stdin_pending.clear();
                        stdin_pipe = None;
                    }
                }
            }
        }

        if fds[3].revents != 0 && need_ctl_ack {
            match ctl_reader.read_once() {
                Ok(0) => {
                    protocol_error = Some("virtio-serial EOF while waiting for CmdMarkerAck".to_string());
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    protocol_error = Some(format!("ctl read failed during CmdMarkerAck: {e}"));
                    break;
                }
            }
        }

        // One bounded read per poll wakeup on stdout and stderr so a stderr/stdout flood
        // can NEVER starve the deadline check, mock_hook_fd, or ctl_read acks!
        if fds[0].revents != 0 && !out_eof {
            match stdout_pipe.read(&mut read_tmp) {
                Ok(0) => {
                    out_eof = true;
                }
                Ok(n) => {
                    let slice = &read_tmp[..n];
                    if stream_markers {
                        line_buf.extend_from_slice(slice);
                    } else {
                        if out_buf.len().saturating_add(n) > MAX_CMD_STDOUT_BYTES {
                            protocol_error = Some(format!(
                                "RunCommand stdout exceeded {MAX_CMD_STDOUT_BYTES}B cap"
                            ));
                            break;
                        }
                        out_buf.extend_from_slice(slice);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    protocol_error = Some(format!("RunCommand stdout read failed: {e}"));
                    break;
                }
            }
        }

        if fds[1].revents != 0 && !err_eof {
            match stderr_pipe.read(&mut read_tmp) {
                Ok(0) => {
                    err_eof = true;
                }
                Ok(n) => {
                    let rem = MAX_CMD_STDERR_BYTES.saturating_sub(err_buf.len());
                    if rem > 0 {
                        err_buf.extend_from_slice(&read_tmp[..n.min(rem)]);
                    }
                    if n > rem {
                        err_truncated = true;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    err_eof = true;
                }
            }
        }
    }

    drop(stdin_pipe);
    drop(stdout_pipe);
    drop(stderr_pipe);

    // Explicitly fail any still-pending mock acks so no mock thread blocks on exit.
    for (_, done) in pending_mock_acks.into_iter() {
        let (lock, cvar) = &*done;
        let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_none() {
            *g = Some(false);
        }
        cvar.notify_all();
    }
    drop(mock_hook_guard);

    let (exit_code, receipt_opened, effects_json, harness_err) = match active {
        ActiveExec::Guest { mut child, tmp } => {
            let st = if timed_out || protocol_error.is_some() {
                kill_pgroup_and_reap(&mut child)
            } else {
                reap_with_deadline(&mut child, Duration::from_secs(2))
            };
            let code = st.and_then(|s| s.code()).unwrap_or(if timed_out { 124 } else { 1 });
            let (opened, eff) = tmp.collect_and_cleanup();
            (code, opened, eff, None)
        }
        ActiveExec::Container { mut exec, name } => {
            let kill_container_exec = |child: &mut Child| {
                // Send SIGTERM first so `--container-exec` handler runs `kill(-inner_pgid, SIGKILL)`.
                unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                }
                let grace = Instant::now() + Duration::from_millis(250);
                while Instant::now() < grace {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                let _ = child.kill();
                let _ = child.wait();
            };
            let code = if timed_out || protocol_error.is_some() {
                kill_container_exec(&mut exec.child);
                if timed_out { 124 } else { 1 }
            } else {
                let wait_deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match exec.child.try_wait() {
                        Ok(Some(st)) => break st.code().unwrap_or(1),
                        Ok(None) => {
                            if Instant::now() >= wait_deadline {
                                kill_container_exec(&mut exec.child);
                                break 1;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break 1,
                    }
                }
            };
            let (st_err, meta) = exec.read_status_and_meta();
            exec.cleanup_files();
            let h_err = if !timed_out && protocol_error.is_none() {
                st_err.map(|m| format!("Container RunCommand harness error in {name:?}: {m}"))
            } else {
                None
            };
            (code, meta.receipt_opened, meta.effects_json, h_err)
        }
    };

    if let Some(error) = harness_err {
        return GuestResponse::Error { ok: false, error };
    }

    let mut stderr_str = String::from_utf8_lossy(&err_buf).into_owned();
    if err_truncated {
        stderr_str.push_str("\n[stderr truncated at 64 KiB]");
    }

    GuestResponse::CmdResult {
        ok: !timed_out && protocol_error.is_none() && exit_code == 0,
        exit_code,
        stdout: String::from_utf8_lossy(&out_buf).into_owned(),
        stderr: stderr_str,
        timed_out,
        receipt_opened,
        effects_json,
        protocol_error,
    }
}
