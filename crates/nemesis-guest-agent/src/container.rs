//! Rootless Linux Container Pod Runtime inside QEMU `microvm` (`nemesis-guest-agent`).
//!
//! Runs unmodified OCI container images (Python, Node, Go, Postgres, Redis, etc.) mounted from
//! read-only EROFS block devices (`nemesis-c0..c3`) + writable `tmpfs` `overlayfs` upper layer
//! + bind-mounted NBD-backed ext4 stateful volumes under `/mnt/data/<host_subdir>`.
//!
//! Hardened against multi-threaded fork UB, FD leaks, host-NS symlink escapes, chroot escapes,
//! PID reuse, orphaned exec children, unbounded RAM logs, and `umount /mnt/data` EBUSY races:
//! - Both supervisor (`--container-supervisor`) and exec (`--container-exec`) launch via
//!   single-threaded self-re-exec (`Command::spawn` with `O_CLOEXEC` pipes).
//! - All rootfs path setup resolves symlinks strictly inside `merged_dir` (never host `/`).
//! - Container PID-1 switches root via `pivot_root` (or `MS_MOVE` onto `/` when host is initramfs)
//!   before signaling readiness, mounts `/sys` read-only, and caps container logs to 512 KiB.

use crate::client_ops::{probe_tcp, read_log_tail, single_http_request, SingleHttpResult};
use crate::set_nonblocking;
use nemesis_protocol::ContainerSpec;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);
static MINI_INIT_APP_PID: AtomicI32 = AtomicI32::new(0);

const MAX_CONTAINER_LOG_BYTES: usize = 512 * 1024;
const MAX_SYMLINK_HOPS: usize = 32;

extern "C" fn mini_init_forward_signal(sig: libc::c_int) {
    let app = MINI_INIT_APP_PID.load(Ordering::Relaxed);
    if app > 0 {
        unsafe {
            libc::kill(app, sig);
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SupervisorLaunchPayload {
    spec: ContainerSpec,
    block_dev: String,
    data_dir: String,
    run_dir: String,
    stderr_log: String,
}

#[derive(Serialize, Deserialize)]
struct ExecLaunchPayload {
    init_pid: i32,
    working_dir: String,
    uid: u32,
    gid: u32,
    supp_gids: Vec<u32>,
    env: BTreeMap<String, String>,
    argv: Vec<String>,
    status_file: String,
    #[serde(default)]
    keep_stdin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ambiguous_content: Option<String>,
    #[serde(default)]
    watch_receipt_read: bool,
    #[serde(default)]
    capture_effects_out: bool,
    #[serde(default)]
    meta_file: String,
    #[serde(default)]
    expect_time_ns: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ExecMetaOutput {
    #[serde(default)]
    pub receipt_opened: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effects_json: Option<String>,
}

pub struct StreamingContainerExec {
    pub child: Child,
    pub payload_file: PathBuf,
    pub status_file: PathBuf,
    pub meta_file: PathBuf,
}

impl StreamingContainerExec {
    pub fn read_status_and_meta(&self) -> (Option<String>, ExecMetaOutput) {
        let err = fs::read_to_string(&self.status_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let meta = fs::read_to_string(&self.meta_file)
            .ok()
            .and_then(|s| serde_json::from_str::<ExecMetaOutput>(&s).ok())
            .unwrap_or_default();
        (err, meta)
    }

    pub fn cleanup_files(&self) {
        let _ = fs::remove_file(&self.payload_file);
        let _ = fs::remove_file(&self.status_file);
        let _ = fs::remove_file(&self.meta_file);
    }
}

impl Drop for StreamingContainerExec {
    fn drop(&mut self) {
        self.cleanup_files();
    }
}

#[derive(Serialize, Deserialize)]
struct SupervisorHandshakeOk {
    init_pid: i32,
    uid: u32,
    gid: u32,
    supp_gids: Vec<u32>,
    env: BTreeMap<String, String>,
}

pub struct ManagedContainer {
    pub name: String,
    sup_child: Child,
    init_pid: libc::pid_t,
    cgroup_dir: Option<PathBuf>,
    run_dir: PathBuf,
    working_dir: String,
    uid: u32,
    gid: u32,
    supp_gids: Vec<u32>,
    env: BTreeMap<String, String>,
    stderr_log: PathBuf,
    has_time_ns: bool,
    stopped: bool,
}

impl ManagedContainer {
    pub fn is_non_root(&self) -> bool {
        self.uid != 0
    }

    pub fn start(
        spec: &ContainerSpec,
        container_disks: &BTreeMap<String, String>,
        data_dir: &Path,
    ) -> Result<(Self, u32, String), String> {
        validate_container_name(&spec.name)?;
        if !spec.idle_init && (spec.argv.is_empty() || spec.argv[0].is_empty()) {
            return Err("ContainerSpec.argv must not be empty unless idle_init=true".to_string());
        }
        let block_dev = container_disks
            .get(&spec.disk_slot)
            .ok_or_else(|| {
                format!(
                    "container disk slot {:?} not attached (available: {:?})",
                    spec.disk_slot,
                    container_disks.keys().collect::<Vec<_>>()
                )
            })?
            .clone();

        let seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let run_dir = PathBuf::from(format!("/run/nemesis-ctr/{}-{seq}", spec.name));
        let stderr_log = PathBuf::from(format!("/tmp/nemesis-ctr-{}-{seq}.log", spec.name));
        let workdir = if spec.working_dir.trim().is_empty() {
            "/".to_string()
        } else {
            spec.working_dir.clone()
        };

        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving guest-agent current_exe: {e}"))?;
        let payload = SupervisorLaunchPayload {
            spec: spec.clone(),
            block_dev,
            data_dir: data_dir.to_string_lossy().into_owned(),
            run_dir: run_dir.to_string_lossy().into_owned(),
            stderr_log: stderr_log.to_string_lossy().into_owned(),
        };
        let payload_json =
            serde_json::to_vec(&payload).map_err(|e| format!("serialize supervisor payload: {e}"))?;

        let mut child = Command::new(&exe)
            .arg("--container-supervisor")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn --container-supervisor failed: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(&payload_json) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&stderr_log);
                return Err(format!("failed writing supervisor payload: {e}"));
            }
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "supervisor stdout missing".to_string())?;
        let stderr = child.stderr.take();
        let handshake = match read_fd_until_eof_with_timeout(
            stdout.as_raw_fd(),
            Duration::from_secs(15),
            64 * 1024,
        ) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let sup_err = stderr
                    .and_then(|s| read_fd_until_eof_with_timeout(s.as_raw_fd(), Duration::from_millis(200), 8192).ok())
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                    .unwrap_or_default();
                let _ = fs::remove_file(&stderr_log);
                let _ = fs::remove_dir_all(&run_dir);
                crate::cgroup::remove_target_cgroup(&PathBuf::from(format!(
                    "/sys/fs/cgroup/target/ctr-{}",
                    spec.name
                )));
                return Err(format!(
                    "container {:?} startup handshake failed: {e}{}",
                    spec.name,
                    if sup_err.is_empty() { String::new() } else { format!(" [sup_stderr: {sup_err}]") }
                ));
            }
        };
        drop(stdout);

        let trimmed = handshake.trim();
        let hs: SupervisorHandshakeOk = if let Some(rest) = trimmed.strip_prefix("OK:") {
            drop(stderr);
            serde_json::from_str(rest).map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&stderr_log);
                let _ = fs::remove_dir_all(&run_dir);
                crate::cgroup::remove_target_cgroup(&PathBuf::from(format!(
                    "/sys/fs/cgroup/target/ctr-{}",
                    spec.name
                )));
                format!("corrupt container handshake JSON: {e} (raw={trimmed:?})")
            })?
        } else {
            let pre_status = child.try_wait().ok().flatten();
            if pre_status.is_none() {
                let _ = child.kill();
            }
            let status = pre_status.or_else(|| child.wait().ok());
            let sup_err = stderr
                .and_then(|s| read_fd_until_eof_with_timeout(s.as_raw_fd(), Duration::from_millis(500), 8192).ok())
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .unwrap_or_default();
            let tail = read_log_tail(&stderr_log);
            let _ = fs::remove_file(&stderr_log);
            let _ = fs::remove_dir_all(&run_dir);
            crate::cgroup::remove_target_cgroup(&PathBuf::from(format!(
                "/sys/fs/cgroup/target/ctr-{}",
                spec.name
            )));
            let detail = trimmed.strip_prefix("ERR:").unwrap_or(trimmed);
            return Err(format!(
                "container {:?} startup failed: {detail} (status={status:?}{}{})",
                spec.name,
                if sup_err.is_empty() {
                    String::new()
                } else {
                    format!(", sup_stderr={sup_err:?}")
                },
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(", log={tail:?}")
                }
            ));
        };

        if hs.init_pid <= 0 {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&stderr_log);
            let _ = fs::remove_dir_all(&run_dir);
            return Err(format!("invalid container init_pid in handshake: {}", hs.init_pid));
        }

        let init_pid = hs.init_pid as libc::pid_t;
        // Move ONLY `mini_init` + its descendants into `/sys/fs/cgroup/target/ctr-<name>` so
        // `--container-supervisor` remains protected in `/sys/fs/cgroup/agent/` (never frozen/OOM-killed).
        let cgroup_dir = crate::cgroup::ensure_target_cgroup(&format!("ctr-{}", spec.name)).ok();
        if let Some(cg) = &cgroup_dir {
            let _ = crate::cgroup::move_pid_to_cgroup(cg, init_pid as u32);
        }
        let mut ctr = Self {
            name: spec.name.clone(),
            sup_child: child,
            init_pid,
            cgroup_dir,
            run_dir,
            working_dir: workdir,
            uid: hs.uid,
            gid: hs.gid,
            supp_gids: hs.supp_gids,
            env: hs.env,
            stderr_log,
            has_time_ns: spec.monotonic_offset_ms.is_some_and(|m| m != 0),
            stopped: false,
        };

        // Poll readiness: ready_cmd (if set) AND ready_tcp/ready_http_path (if set).
        let ready_timeout = Duration::from_millis(spec.ready_timeout_ms.clamp(500, 180_000));
        let deadline = Instant::now() + ready_timeout;
        let has_ready_cmd = spec.ready_cmd.as_ref().is_some_and(|c| !c.is_empty());
        let has_ready_tcp = spec.ready_tcp.as_deref().is_some_and(|s| !s.is_empty());

        let info = if has_ready_cmd || has_ready_tcp {
            let mut last_cmd_err = String::new();
            loop {
                if let Some(exit_code) = ctr.try_wait_exited() {
                    let tail = read_log_tail(&ctr.stderr_log);
                    ctr.stop_graceful();
                    return Err(format!(
                        "container {:?} exited prematurely (code={exit_code}) before becoming ready: {tail}",
                        spec.name
                    ));
                }

                let tcp_ok = match spec.ready_tcp.as_deref() {
                    Some(addr) if !addr.is_empty() => {
                        if let Some(path) = spec.ready_http_path.as_deref() {
                            let norm_path = if path.starts_with('/') {
                                path.to_string()
                            } else {
                                format!("/{path}")
                            };
                            let url = format!("http://{addr}{norm_path}");
                            matches!(
                                single_http_request(
                                    "GET",
                                    &url,
                                    &BTreeMap::new(),
                                    "",
                                    Duration::from_millis(500),
                                ),
                                SingleHttpResult {
                                    status: Some(200..=299),
                                    error: None,
                                    ..
                                }
                            )
                        } else {
                            probe_tcp(addr, Duration::from_millis(250))
                        }
                    }
                    _ => true,
                };

                let cmd_ok = if tcp_ok {
                    match spec.ready_cmd.as_deref() {
                        Some(argv) if !argv.is_empty() => {
                            let rem = deadline
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_secs(3))
                                .max(Duration::from_millis(200));
                            match ctr.exec(argv, rem) {
                                Ok((0, _, _)) => true,
                                Ok((rc, out, err)) => {
                                    last_cmd_err = format!(
                                        "rc={rc} out={:?} err={:?}",
                                        out.trim(),
                                        err.trim()
                                    );
                                    false
                                }
                                Err(e) => {
                                    last_cmd_err = format!("exec_err={e}");
                                    false
                                }
                            }
                        }
                        _ => true,
                    }
                } else {
                    false
                };

                if tcp_ok && cmd_ok {
                    break format!(
                        "container ready name={} init_pid={init_pid} uid={}:{}",
                        spec.name, ctr.uid, ctr.gid
                    );
                }

                if Instant::now() >= deadline {
                    let tail = read_log_tail(&ctr.stderr_log);
                    ctr.stop_graceful();
                    return Err(format!(
                        "container {:?} did not become ready within {}ms (tcp={:?}, http={:?}, cmd={:?}, last_cmd={}): {tail}",
                        spec.name,
                        ready_timeout.as_millis(),
                        spec.ready_tcp,
                        spec.ready_http_path,
                        spec.ready_cmd,
                        last_cmd_err
                    ));
                }
                thread::sleep(Duration::from_millis(40));
            }
        } else {
            thread::sleep(Duration::from_millis(60));
            if let Some(exit_code) = ctr.try_wait_exited() {
                let tail = read_log_tail(&ctr.stderr_log);
                ctr.stop_graceful();
                return Err(format!(
                    "container {:?} exited immediately (code={exit_code}): {tail}",
                    spec.name
                ));
            }
            format!("container started name={} init_pid={init_pid}", spec.name)
        };

        Ok((ctr, init_pid as u32, info))
    }

    pub fn try_wait_exited(&mut self) -> Option<i32> {
        if self.stopped {
            return Some(0);
        }
        match self.sup_child.try_wait() {
            Ok(Some(st)) => {
                self.stopped = true;
                Some(st.code().unwrap_or(1))
            }
            Ok(None) => None,
            Err(_) => {
                self.stopped = true;
                Some(1)
            }
        }
    }

    /// Execute `argv` inside this container's mount & PID namespaces via a single-threaded
    /// `--container-exec` helper (`O_CLOEXEC` pipes, `poll(2)` draining, `PR_SET_PDEATHSIG`).
    pub fn exec(&mut self, argv: &[String], timeout: Duration) -> Result<(i32, String, String), String> {
        if self.try_wait_exited().is_some() {
            return Err(format!("container {:?} is not running", self.name));
        }
        if argv.is_empty() || argv[0].is_empty() {
            return Err("ContainerExec argv must not be empty".to_string());
        }
        if !Path::new(&format!("/proc/{}", self.init_pid)).exists() {
            return Err(format!(
                "container {:?} init pid {} is no longer alive",
                self.name, self.init_pid
            ));
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving guest-agent current_exe: {e}"))?;
        let exec_seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let status_file = format!("/tmp/nemesis-exec-st-{exec_seq}.txt");
        let _ = fs::remove_file(&status_file);
        let payload = ExecLaunchPayload {
            init_pid: self.init_pid,
            working_dir: self.working_dir.clone(),
            uid: self.uid,
            gid: self.gid,
            supp_gids: self.supp_gids.clone(),
            env: self.env.clone(),
            argv: argv.to_vec(),
            status_file: status_file.clone(),
            keep_stdin: false,
            receipt_content: None,
            ambiguous_content: None,
            watch_receipt_read: false,
            capture_effects_out: false,
            meta_file: String::new(),
            expect_time_ns: self.has_time_ns,
        };
        let payload_json =
            serde_json::to_vec(&payload).map_err(|e| format!("serialize exec payload: {e}"))?;

        let mut helper = Command::new(&exe)
            .arg("--container-exec")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn --container-exec failed: {e}"))?;

        if let Some(mut stdin) = helper.stdin.take() {
            let _ = stdin.write_all(&payload_json);
        }

        let mut out_pipe = helper
            .stdout
            .take()
            .ok_or_else(|| "exec stdout missing".to_string())?;
        let mut err_pipe = helper
            .stderr
            .take()
            .ok_or_else(|| "exec stderr missing".to_string())?;

        let (out_buf, err_buf, timed_out) = drain_two_fds_poll(
            &mut out_pipe,
            &mut err_pipe,
            timeout,
            256 * 1024,
            64 * 1024,
        );
        drop(out_pipe);
        drop(err_pipe);

        if timed_out {
            let _ = helper.kill();
            let _ = helper.wait();
            let _ = fs::remove_file(&status_file);
            return Err(format!(
                "ContainerExec {:?} in {:?} timed out after {}ms",
                argv,
                self.name,
                timeout.as_millis()
            ));
        }

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        let code = loop {
            match helper.try_wait() {
                Ok(Some(st)) => break st.code().unwrap_or(1),
                Ok(None) => {
                    if Instant::now() >= wait_deadline {
                        let _ = helper.kill();
                        let _ = helper.wait();
                        let _ = fs::remove_file(&status_file);
                        return Err(format!(
                            "ContainerExec {:?} in {:?} failed to exit within 2s after closing stdio",
                            argv, self.name
                        ));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break 1,
            }
        };

        // Read out-of-band status file (never collides with user exit codes like `timeout`'s 124!).
        let helper_err = fs::read_to_string(&status_file).ok();
        let _ = fs::remove_file(&status_file);
        if let Some(msg) = helper_err.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            return Err(format!("ContainerExec harness error in {:?}: {msg}", self.name));
        }

        Ok((
            code,
            String::from_utf8_lossy(&out_buf).to_string(),
            String::from_utf8_lossy(&err_buf).to_string(),
        ))
    }

    /// Spawn a streaming `RunCommand` inside this container's mount & PID namespaces, passing the
    /// launch payload via a `0o600` file so child stdin remains free for `NEMESIS_MARKER_SYNC`.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_exec_streaming(
        &mut self,
        argv: &[String],
        extra_env: &BTreeMap<String, String>,
        receipt_content: Option<&str>,
        ambiguous_content: Option<&str>,
        watch_receipt_read: bool,
        capture_effects_out: bool,
        keep_stdin: bool,
    ) -> Result<StreamingContainerExec, String> {
        if self.try_wait_exited().is_some() {
            return Err(format!("container {:?} is not running", self.name));
        }
        if argv.is_empty() || argv[0].is_empty() {
            return Err("RunCommand argv must not be empty".to_string());
        }
        if !Path::new(&format!("/proc/{}", self.init_pid)).exists() {
            return Err(format!(
                "container {:?} init pid {} is no longer alive",
                self.name, self.init_pid
            ));
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving guest-agent current_exe: {e}"))?;
        let exec_seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let payload_file = PathBuf::from(format!("/tmp/nemesis-exec-pl-{exec_seq}.json"));
        let status_file = PathBuf::from(format!("/tmp/nemesis-exec-st-{exec_seq}.txt"));
        let meta_file = PathBuf::from(format!("/tmp/nemesis-exec-meta-{exec_seq}.json"));
        let _ = fs::remove_file(&payload_file);
        let _ = fs::remove_file(&status_file);
        let _ = fs::remove_file(&meta_file);

        let mut merged_env = self.env.clone();
        for (k, v) in extra_env {
            merged_env.insert(k.clone(), v.clone());
        }

        let payload = ExecLaunchPayload {
            init_pid: self.init_pid,
            working_dir: self.working_dir.clone(),
            uid: self.uid,
            gid: self.gid,
            supp_gids: self.supp_gids.clone(),
            env: merged_env,
            argv: argv.to_vec(),
            status_file: status_file.to_string_lossy().into_owned(),
            keep_stdin,
            receipt_content: receipt_content.map(str::to_string),
            ambiguous_content: ambiguous_content.map(str::to_string),
            watch_receipt_read,
            capture_effects_out,
            meta_file: meta_file.to_string_lossy().into_owned(),
            expect_time_ns: self.has_time_ns,
        };
        let payload_json =
            serde_json::to_vec(&payload).map_err(|e| format!("serialize exec payload: {e}"))?;
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&payload_file)
                .map_err(|e| format!("write exec payload file failed: {e}"))?;
            f.write_all(&payload_json)
                .map_err(|e| format!("write exec payload bytes failed: {e}"))?;
        }

        let mut cmd = Command::new(&exe);
        cmd.arg("--container-exec")
            .arg(&payload_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if keep_stdin {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let child = cmd.spawn().map_err(|e| {
            let _ = fs::remove_file(&payload_file);
            format!("spawn --container-exec failed: {e}")
        })?;

        Ok(StreamingContainerExec {
            child,
            payload_file,
            status_file,
            meta_file,
        })
    }

    pub fn stop_graceful(&mut self) {
        if let Some(cg) = &self.cgroup_dir {
            crate::cgroup::reset_cgroup(cg);
        }
        if self.try_wait_exited().is_some() {
            if let Some(cg) = self.cgroup_dir.take() {
                crate::cgroup::remove_target_cgroup(&cg);
            }
            let _ = fs::remove_file(&self.stderr_log);
            let _ = fs::remove_dir_all(&self.run_dir);
            return;
        }
        // Forward SIGTERM to container mini-init (PID 1 in PID NS) so Postgres/FastAPI/Node flush cleanly.
        if self.init_pid > 0 {
            unsafe {
                libc::kill(self.init_pid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_millis(2_500);
        let mut exited = false;
        while Instant::now() < deadline {
            if self.try_wait_exited().is_some() {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if !exited {
            // Kill init_pid FIRST and wait up to 3s for sup_child to reap init_pid and exit naturally,
            // guaranteeing the kernel finishes tearing down the container mount namespace and releasing
            // `/mnt/data/<vol>` BEFORE `Fsck` runs `umount /mnt/data` (zero EBUSY!).
            if self.init_pid > 0 {
                unsafe {
                    libc::kill(self.init_pid, libc::SIGKILL);
                }
            }
            let reap_deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < reap_deadline {
                if self.try_wait_exited().is_some() {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if !exited {
                let _ = self.sup_child.kill();
                let _ = self.sup_child.wait();
                self.stopped = true;
            }
        }
        if let Some(cg) = self.cgroup_dir.take() {
            crate::cgroup::remove_target_cgroup(&cg);
        }
        let _ = fs::remove_file(&self.stderr_log);
        let _ = fs::remove_dir_all(&self.run_dir);
        self.stopped = true;
    }
}

impl Drop for ManagedContainer {
    fn drop(&mut self) {
        self.stop_graceful();
    }
}

// =========================================================================
// Single-Threaded Self-Re-Exec Entrypoints (`--container-supervisor`, `--container-exec`)
// =========================================================================

pub fn run_supervisor_cli() -> i32 {
    let mut raw = Vec::new();
    if io::stdin().read_to_end(&mut raw).is_err() {
        write_stdout_err("failed reading supervisor payload from stdin");
        return 1;
    }
    let payload: SupervisorLaunchPayload = match serde_json::from_slice(&raw) {
        Ok(p) => p,
        Err(e) => {
            write_stdout_err(&format!("invalid supervisor payload JSON: {e}"));
            return 1;
        }
    };
    run_container_supervisor_single_threaded(payload)
}

pub fn run_exec_cli(payload_path: Option<&str>) -> i32 {
    let raw = if let Some(p) = payload_path {
        let data = fs::read(p);
        let _ = fs::remove_file(p);
        match data {
            Ok(b) => b,
            Err(_) => return 125,
        }
    } else {
        let mut buf = Vec::new();
        if io::stdin().read_to_end(&mut buf).is_err() {
            return 125;
        }
        buf
    };
    let payload: ExecLaunchPayload = match serde_json::from_slice(&raw) {
        Ok(p) => p,
        Err(_) => return 125,
    };
    let report_err = |msg: &str| {
        if !payload.status_file.is_empty() {
            let _ = fs::write(&payload.status_file, msg);
        }
    };

    let mnt_ns = match File::open(format!("/proc/{}/ns/mnt", payload.init_pid)) {
        Ok(f) => f,
        Err(e) => {
            report_err(&format!("container PID namespace exited (open ns/mnt: {e})"));
            return 1;
        }
    };
    let pid_ns = match File::open(format!("/proc/{}/ns/pid", payload.init_pid)) {
        Ok(f) => f,
        Err(e) => {
            report_err(&format!("container PID namespace exited (open ns/pid: {e})"));
            return 1;
        }
    };
    let root_path = match CString::new(format!("/proc/{}/root", payload.init_pid)) {
        Ok(s) => s,
        Err(_) => {
            report_err("invalid init_pid root path");
            return 1;
        }
    };
    let root_fd = unsafe {
        libc::open(
            root_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        report_err(&format!("container root unavailable: {}", io::Error::last_os_error()));
        return 1;
    }

    // Open status_file and meta_file FDs BEFORE entering container mount namespace so post-setns
    // errors and inotify/effects metadata still write back to host guest `/tmp`!
    let status_fd = if !payload.status_file.is_empty() {
        CString::new(payload.status_file.as_bytes())
            .ok()
            .map(|c| unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                    0o600,
                )
            })
            .unwrap_or(-1)
    } else {
        -1
    };
    let meta_fd = if !payload.meta_file.is_empty() {
        CString::new(payload.meta_file.as_bytes())
            .ok()
            .map(|c| unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                    0o600,
                )
            })
            .unwrap_or(-1)
    } else {
        -1
    };
    let report_fd_err = |msg: &str| {
        if status_fd >= 0 {
            write_all_fd(status_fd, msg.as_bytes());
        }
    };
    let close_fds = |sfd: libc::c_int, mfd: libc::c_int, rfd: libc::c_int| unsafe {
        if sfd >= 0 {
            libc::close(sfd);
        }
        if mfd >= 0 {
            libc::close(mfd);
        }
        if rfd >= 0 {
            libc::close(rfd);
        }
    };

    let ctr_time_path = format!("/proc/{}/ns/time", payload.init_pid);
    let time_ns = match File::open(&ctr_time_path) {
        Ok(f) => {
            let ctr_id = match f.metadata() {
                Ok(m) => (m.dev(), m.ino()),
                Err(e) => {
                    report_fd_err(&format!("fstat {ctr_time_path} failed: {e}"));
                    close_fds(status_fd, meta_fd, root_fd);
                    return 1;
                }
            };
            let self_id = match fs::metadata("/proc/self/ns/time") {
                Ok(m) => (m.dev(), m.ino()),
                Err(e) => {
                    report_fd_err(&format!("stat /proc/self/ns/time failed: {e}"));
                    close_fds(status_fd, meta_fd, root_fd);
                    return 1;
                }
            };
            if ctr_id != self_id {
                Some(f)
            } else if payload.expect_time_ns {
                report_fd_err("container expected isolated CLONE_NEWTIME namespace but shares host time namespace");
                close_fds(status_fd, meta_fd, root_fd);
                return 1;
            } else {
                None
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound && !payload.expect_time_ns => None,
        Err(e) => {
            report_fd_err(&format!("open {ctr_time_path} failed: {e}"));
            close_fds(status_fd, meta_fd, root_fd);
            return 1;
        }
    };

    unsafe {
        if let Some(ref tns) = time_ns {
            if libc::setns(tns.as_raw_fd(), crate::CLONE_NEWTIME) != 0 {
                let msg = format!("setns(CLONE_NEWTIME) failed: {}", io::Error::last_os_error());
                report_fd_err(&msg);
                close_fds(status_fd, meta_fd, root_fd);
                return 1;
            }
        }
        if libc::setns(mnt_ns.as_raw_fd(), libc::CLONE_NEWNS) != 0 {
            let msg = format!("setns(CLONE_NEWNS) failed: {}", io::Error::last_os_error());
            report_fd_err(&msg);
            close_fds(status_fd, meta_fd, root_fd);
            return 1;
        }
        if libc::setns(pid_ns.as_raw_fd(), libc::CLONE_NEWPID) != 0 {
            let msg = format!("setns(CLONE_NEWPID) failed: {}", io::Error::last_os_error());
            report_fd_err(&msg);
            close_fds(status_fd, meta_fd, root_fd);
            return 1;
        }
    }
    drop(time_ns);
    drop(mnt_ns);
    drop(pid_ns);

    // Switch root of helper into container rootfs BEFORE forking so we can materialize RAM tmpfs
    // receipt/ambiguous/effects files under container `/dev/shm` and attach `inotify(IN_OPEN)`.
    unsafe {
        if libc::fchdir(root_fd) != 0
            || libc::chroot(c".".as_ptr()) != 0
            || libc::chdir(c"/".as_ptr()) != 0
        {
            let msg = format!(
                "chroot into container rootfs failed: {}",
                io::Error::last_os_error()
            );
            report_fd_err(&msg);
            close_fds(status_fd, meta_fd, root_fd);
            return 1;
        }
        libc::close(root_fd);
    }

    let mut exec_env = payload.env.clone();
    let mut shm_dir: Option<String> = None;
    let mut receipt_path: Option<String> = None;
    let mut ambiguous_path: Option<String> = None;
    let mut effects_path: Option<String> = None;
    let mut inotify_fd: libc::c_int = -1;

    let need_shm = payload.receipt_content.is_some()
        || payload.ambiguous_content.is_some()
        || payload.capture_effects_out;

    if need_shm {
        let _ = fs::create_dir_all("/dev/shm");
        match create_private_shm_dir() {
            Ok(d) => shm_dir = Some(d),
            Err(e) => {
                report_fd_err(&format!("create private /dev/shm dir failed: {e}"));
                close_fds(status_fd, meta_fd, -1);
                return 1;
            }
        }
    }

    let cleanup_shm = |rcpt: &Option<String>,
                       amb: &Option<String>,
                       eff: &Option<String>,
                       dir: &Option<String>,
                       ifd: libc::c_int| {
        if ifd >= 0 {
            unsafe { libc::close(ifd) };
        }
        if let Some(ref p) = rcpt {
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = amb {
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = eff {
            let _ = fs::remove_file(p);
        }
        if let Some(ref d) = dir {
            let _ = fs::remove_dir(d);
        }
    };

    if let Some(rcpt) = payload.receipt_content.as_deref() {
        let p = format!("{}/receipt", shm_dir.as_deref().unwrap());
        if let Err(e) = write_exclusive_nofollow_file(&p, rcpt.as_bytes(), 0, 0, 0o444) {
            cleanup_shm(&receipt_path, &ambiguous_path, &effects_path, &shm_dir, inotify_fd);
            report_fd_err(&format!("write container receipt file failed: {e}"));
            close_fds(status_fd, meta_fd, -1);
            return 1;
        }
        let cnt = rcpt.lines().filter(|l| !l.trim().is_empty()).count();
        exec_env.insert("NEMESIS_RECEIPT".to_string(), p.clone());
        exec_env.insert("NEMESIS_RECEIPT_COUNT".to_string(), cnt.to_string());
        if payload.watch_receipt_read {
            let ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if ifd >= 0 {
                if let Ok(cp) = CString::new(p.as_bytes()) {
                    let wd = unsafe {
                        libc::inotify_add_watch(
                            ifd,
                            cp.as_ptr(),
                            libc::IN_OPEN | libc::IN_DONT_FOLLOW,
                        )
                    };
                    if wd >= 0 {
                        inotify_fd = ifd;
                    } else {
                        unsafe { libc::close(ifd) };
                    }
                } else {
                    unsafe { libc::close(ifd) };
                }
            }
        }
        receipt_path = Some(p);
    }

    if let Some(amb) = payload.ambiguous_content.as_deref() {
        let p = format!("{}/ambiguous", shm_dir.as_deref().unwrap());
        if let Err(e) = write_exclusive_nofollow_file(&p, amb.as_bytes(), 0, 0, 0o444) {
            cleanup_shm(&receipt_path, &ambiguous_path, &effects_path, &shm_dir, inotify_fd);
            report_fd_err(&format!("write container ambiguous file failed: {e}"));
            close_fds(status_fd, meta_fd, -1);
            return 1;
        }
        let cnt = amb.lines().filter(|l| !l.trim().is_empty()).count();
        exec_env.insert("NEMESIS_AMBIGUOUS".to_string(), p.clone());
        exec_env.insert("NEMESIS_AMBIGUOUS_COUNT".to_string(), cnt.to_string());
        ambiguous_path = Some(p);
    }

    if payload.capture_effects_out {
        let p = format!("{}/effects.json", shm_dir.as_deref().unwrap());
        if let Err(e) =
            write_exclusive_nofollow_file(&p, b"", payload.uid, payload.gid, 0o600)
        {
            cleanup_shm(&receipt_path, &ambiguous_path, &effects_path, &shm_dir, inotify_fd);
            report_fd_err(&format!("create container effects file failed: {e}"));
            close_fds(status_fd, meta_fd, -1);
            return 1;
        }
        exec_env.insert("NEMESIS_EFFECTS_OUT".to_string(), p.clone());
        effects_path = Some(p);
    }

    // Fork into the target PID namespace (100% single-threaded here!).
    let inner = unsafe { libc::fork() };
    if inner < 0 {
        let err = io::Error::last_os_error();
        cleanup_shm(&receipt_path, &ambiguous_path, &effects_path, &shm_dir, inotify_fd);
        if err.raw_os_error() == Some(libc::ENOMEM) {
            report_fd_err("container PID namespace exited (fork ENOMEM)");
        } else {
            report_fd_err(&format!("fork into container PID NS failed: {err}"));
        }
        close_fds(status_fd, meta_fd, -1);
        return 1;
    }
    if inner == 0 {
        unsafe {
            // Put exec child in its own process group so parent can reap any background grandchildren.
            libc::setpgid(0, 0);
            if status_fd >= 0 {
                libc::close(status_fd);
            }
            if meta_fd >= 0 {
                libc::close(meta_fd);
            }
            if inotify_fd >= 0 {
                libc::close(inotify_fd);
            }
            // Atomic parent-death kill so timing out the exec helper NEVER orphans `inner`!
            // Re-applied AFTER `setuid()` inside `drop_privs_and_exec` because Linux `commit_creds`
            // clears `pdeath_signal` on UID changes.
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() != 0 {
                libc::_exit(137);
            }
            if !payload.keep_stdin {
                let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                if devnull >= 0 {
                    libc::dup2(devnull, 0);
                    if devnull > 2 {
                        libc::close(devnull);
                    }
                }
            }
        }
        let rc = drop_privs_and_exec(
            &payload.working_dir,
            payload.uid,
            payload.gid,
            &payload.supp_gids,
            &exec_env,
            &payload.argv,
            true,
        );
        unsafe { libc::_exit(rc) };
    }

    let exit_code = unsafe {
        // Mirror setpgid in parent too to avoid any race before child runs setpgid.
        libc::setpgid(inner, inner);
        if status_fd >= 0 {
            libc::close(status_fd);
        }
        // Install a minimal SIGTERM handler that kills the inner process group on timeout/cancel.
        INNER_EXEC_PGID.store(inner, std::sync::atomic::Ordering::Release);
        libc::signal(
            libc::SIGTERM,
            handle_container_exec_sigterm as *const () as usize,
        );
        let mut st: libc::c_int = 0;
        let mut waited_ok = true;
        while libc::waitpid(inner, &mut st, 0) < 0 {
            if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                waited_ok = false;
                break;
            }
        }
        // Ensure no background grandchild spawned by the container exec outlives RunCommand!
        libc::kill(-inner, libc::SIGKILL);
        INNER_EXEC_PGID.store(0, std::sync::atomic::Ordering::Release);
        if !waited_ok {
            1
        } else if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else if libc::WIFSIGNALED(st) {
            128 + libc::WTERMSIG(st)
        } else {
            1
        }
    };

    let receipt_opened = if inotify_fd >= 0 {
        let opened = drain_inotify_opened(inotify_fd);
        unsafe { libc::close(inotify_fd) };
        inotify_fd = -1;
        opened
    } else {
        false
    };

    let effects_json = effects_path.as_deref().and_then(|p| {
        let f = open_nofollow_readonly(p).ok()?;
        let mut buf = Vec::new();
        f.take(512 * 1024).read_to_end(&mut buf).ok()?;
        let s = String::from_utf8_lossy(&buf).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    });

    cleanup_shm(&receipt_path, &ambiguous_path, &effects_path, &shm_dir, inotify_fd);

    if meta_fd >= 0 {
        let meta = ExecMetaOutput {
            receipt_opened,
            effects_json,
        };
        if let Ok(bytes) = serde_json::to_vec(&meta) {
            write_all_fd(meta_fd, &bytes);
        }
        unsafe { libc::close(meta_fd) };
    }

    exit_code
}

static INNER_EXEC_PGID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn handle_container_exec_sigterm(_sig: libc::c_int) {
    let pgid = INNER_EXEC_PGID.load(std::sync::atomic::Ordering::Acquire);
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

fn fill_csprng_hex8() -> String {
    let mut bytes = [0u8; 8];
    let n = unsafe {
        libc::getrandom(
            bytes.as_mut_ptr() as *mut libc::c_void,
            bytes.len(),
            0,
        )
    };
    if n != 8 {
        if let Ok(mut f) = File::open("/dev/urandom") {
            let _ = f.read_exact(&mut bytes);
        }
    }
    let mut s = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn create_private_shm_dir() -> Result<String, String> {
    for _ in 0..16 {
        let dir = format!("/dev/shm/.nemesis-{}", fill_csprng_hex8());
        let c_dir = CString::new(dir.as_bytes()).map_err(|_| "invalid shm dir".to_string())?;
        // 0o711: root owns and can create files; non-root uid can traverse by exact known path,
        // cannot list or plant symlinks inside the directory.
        let rc = unsafe { libc::mkdir(c_dir.as_ptr(), 0o711) };
        if rc == 0 {
            let _ = unsafe { libc::chmod(c_dir.as_ptr(), 0o711) };
            return Ok(dir);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            continue;
        }
        return Err(format!("mkdir({dir}) failed: {err}"));
    }
    Err("exhausted retries creating private /dev/shm dir".to_string())
}

fn write_exclusive_nofollow_file(
    path: &str,
    data: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), String> {
    use std::os::unix::io::FromRawFd;
    let c_path = CString::new(path.as_bytes()).map_err(|_| "invalid path".to_string())?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open(O_EXCL|O_NOFOLLOW, {path}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    unsafe {
        if libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t) != 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("fchown({path}) failed: {e}"));
        }
        if libc::fchmod(fd, mode as libc::mode_t) != 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("fchmod({path}) failed: {e}"));
        }
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(data)
        .map_err(|e| format!("write({path}) failed: {e}"))?;
    Ok(())
}

fn open_nofollow_readonly(path: &str) -> io::Result<File> {
    use std::os::unix::io::FromRawFd;
    let c_path = CString::new(path.as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid path"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn drain_inotify_opened(inotify_fd: libc::c_int) -> bool {
    let mut buf = [0u8; 4096];
    let min_ev = std::mem::size_of::<libc::inotify_event>();
    let mut opened = false;
    loop {
        let n = unsafe {
            libc::read(
                inotify_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n < min_ev as isize {
            break;
        }
        let total = n as usize;
        let mut off = 0usize;
        while off + min_ev <= total {
            let ev: libc::inotify_event = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off) as *const libc::inotify_event)
            };
            // Strictly require IN_OPEN (ignore IN_IGNORED from unlink/rm spoofing!).
            if (ev.mask & libc::IN_OPEN) != 0 {
                opened = true;
            }
            let step = min_ev.saturating_add(ev.len as usize);
            if step == 0 {
                break;
            }
            off = off.saturating_add(step);
        }
    }
    opened
}

fn run_container_supervisor_single_threaded(payload: SupervisorLaunchPayload) -> i32 {
    let spec = &payload.spec;
    let data_dir = Path::new(&payload.data_dir);
    let run_dir = Path::new(&payload.run_dir);
    let lower_dir = run_dir.join("lower");
    let upper_tmp = run_dir.join("upper_tmp");
    let merged_dir = run_dir.join("merged");
    let stderr_log = PathBuf::from(&payload.stderr_log);
    let workdir = if spec.working_dir.trim().is_empty() {
        "/".to_string()
    } else {
        spec.working_dir.clone()
    };

    // Open the host-namespace log file BEFORE `unshare(CLONE_NEWNS)` / `MS_MOVE` so writes
    // always go to host `/tmp/nemesis-ctr-*.log` where `guest-agent` can inspect diagnostics!
    let log_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&stderr_log)
        .ok();

    let setup = (|| -> Result<(SupervisorHandshakeOk, PathBuf), String> {
        unsafe {
            libc::setsid();
            if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID) != 0 {
                return Err(format!(
                    "unshare(CLONE_NEWNS|CLONE_NEWPID) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if let Some(offset_ms) = spec.monotonic_offset_ms.filter(|&m| m != 0) {
                crate::apply_timens_offset_for_children(offset_ms)?;
            }
            // Isolate mount propagation so all mounts die atomically when this namespace exits.
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return Err(format!(
                    "mount MS_PRIVATE / failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }

        fs::create_dir_all(&lower_dir).map_err(|e| format!("mkdir lower: {e}"))?;
        fs::create_dir_all(&upper_tmp).map_err(|e| format!("mkdir upper_tmp: {e}"))?;
        fs::create_dir_all(&merged_dir).map_err(|e| format!("mkdir merged: {e}"))?;

        mount_sys(&payload.block_dev, &lower_dir, Some("erofs"), libc::MS_RDONLY, None)?;

        let upper_mb = spec.upper_tmpfs_mb.clamp(16, 512);
        let tmpfs_opts = format!("mode=0755,size={upper_mb}m");
        mount_sys(
            "tmpfs",
            &upper_tmp,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&tmpfs_opts),
        )?;
        let upper_dir = upper_tmp.join("upper");
        let work_dir = upper_tmp.join("work");
        fs::create_dir_all(&upper_dir).map_err(|e| format!("mkdir upper: {e}"))?;
        fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work: {e}"))?;

        let ovl_opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            lower_dir.display(),
            upper_dir.display(),
            work_dir.display()
        );
        mount_sys(
            "overlay",
            &merged_dir,
            Some("overlay"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&ovl_opts),
        )?;

        // Mount isolated minimal `/dev`, `/dev/shm`, `/dev/pts`, and read-only `/sys`.
        // Resolve every mountpoint strictly inside `merged_dir` (never follow symlinks into host `/`).
        let dev_dir = ensure_confined_dir(&merged_dir, "dev")?;
        mount_sys(
            "tmpfs",
            &dev_dir,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("mode=0755,size=1m"),
        )?;
        for node in ["null", "zero", "full", "random", "urandom", "tty"] {
            let src = format!("/dev/{node}");
            let dst = dev_dir.join(node);
            if Path::new(&src).exists() {
                let _ = OpenOptions::new().create(true).write(true).truncate(false).open(&dst);
                mount_sys(&src, &dst, None, libc::MS_BIND, None)?;
            }
        }
        let _ = std::os::unix::fs::symlink("/proc/self/fd", dev_dir.join("fd"));
        let _ = std::os::unix::fs::symlink("/proc/self/fd/0", dev_dir.join("stdin"));
        let _ = std::os::unix::fs::symlink("/proc/self/fd/1", dev_dir.join("stdout"));
        let _ = std::os::unix::fs::symlink("/proc/self/fd/2", dev_dir.join("stderr"));

        let shm_dir = dev_dir.join("shm");
        fs::create_dir_all(&shm_dir).map_err(|e| format!("mkdir dev/shm: {e}"))?;
        mount_sys(
            "tmpfs",
            &shm_dir,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some("mode=1777,size=64m"),
        )?;

        let pts_dir = dev_dir.join("pts");
        fs::create_dir_all(&pts_dir).map_err(|e| format!("mkdir dev/pts: {e}"))?;
        let _ = mount_sys(
            "devpts",
            &pts_dir,
            Some("devpts"),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666"),
        );
        let _ = std::os::unix::fs::symlink("pts/ptmx", dev_dir.join("ptmx"));

        let sys_dir = ensure_confined_dir(&merged_dir, "sys")?;
        let _ = mount_sys(
            "sysfs",
            &sys_dir,
            Some("sysfs"),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            None,
        );

        // Ensure `/proc` mountpoint exists confined inside `merged_dir` before PID-1 mounts procfs.
        let confined_proc_dir = ensure_confined_dir(&merged_dir, "proc")?;

        // Resolve container UID/GID/supp_gids/HOME strictly inside `merged_dir`.
        let (uid, gid, supp_gids, home_dir) = resolve_container_user(&merged_dir, &spec.user)?;
        let clean_env = build_clean_container_env(&spec.env, &home_dir);

        // Sort volume mounts by depth ascending so shallower mounts NEVER shadow deeper mounts.
        let mut sorted_vols = spec.volume_mounts.clone();
        sorted_vols.sort_by_key(|v| {
            v.container_path
                .split('/')
                .filter(|s| !s.is_empty())
                .count()
        });

        for vol in &sorted_vols {
            validate_safe_subdir(&vol.host_subdir)?;
            validate_container_rel_path(&vol.container_path)?;
            let rel_cpath = vol.container_path.trim_start_matches('/');
            let host_vol = data_dir.join(&vol.host_subdir);
            let confined_merged_vol = ensure_confined_dir(&merged_dir, rel_cpath)?;
            let confined_rel = confined_merged_vol
                .strip_prefix(&merged_dir)
                .unwrap_or_else(|_| Path::new(rel_cpath));
            let lower_vol = lower_dir.join(confined_rel);

            // Crash-safe atomic volume initialization: stage -> copy seed files from lowerdir ->
            // chown/chmod -> fsync -> atomic rename -> fsync(data_dir), so a sudden power-cut
            // right after mkdir can NEVER leave a permanently `0:0`-owned empty volume directory!
            if !host_vol.exists() {
                init_host_volume_atomic(data_dir, &vol.host_subdir, &lower_vol, uid, gid)?;
            }

            mount_sys(
                &host_vol.to_string_lossy(),
                &confined_merged_vol,
                None,
                libc::MS_BIND,
                None,
            )?;
        }

        // If the host guest mounted a read-only tools/scripts bundle at `/mnt/tools`, expose it
        // read-only inside the container at `/mnt/tools` so `[workload.byo] scripts_dir` executes
        // identically across guest and OCI containers without allowing target tampering.
        let host_tools = Path::new("/mnt/tools");
        if host_tools.is_dir()
            && fs::read_dir(host_tools)
                .ok()
                .and_then(|mut it| it.next())
                .is_some()
        {
            if let Ok(confined_tools) = ensure_confined_dir(&merged_dir, "mnt/tools") {
                if mount_sys("/mnt/tools", &confined_tools, None, libc::MS_BIND, None).is_ok() {
                    let _ = mount_sys(
                        "/mnt/tools",
                        &confined_tools,
                        None,
                        libc::MS_BIND
                            | libc::MS_REMOUNT
                            | libc::MS_RDONLY
                            | libc::MS_NOSUID
                            | libc::MS_NODEV,
                        None,
                    );
                }
            }
        }

        // Bind-mount `/run/nemesis` (0o1777 RAM tmpfs holding `props.jsonl` & `cov.shm`) RW
        // into the container so non-root OCI apps can emit Antithesis-style property assertions
        // and live SanCov edge bitmaps with zero NBD pollution.
        let host_run_nemesis = Path::new(crate::props::RUN_NEMESIS_DIR);
        if host_run_nemesis.is_dir() {
            if let Ok(confined_run_nemesis) = ensure_confined_dir(&merged_dir, "run/nemesis") {
                if mount_sys(
                    crate::props::RUN_NEMESIS_DIR,
                    &confined_run_nemesis,
                    None,
                    libc::MS_BIND,
                    None,
                )
                .is_ok()
                {
                    let _ = mount_sys(
                        crate::props::RUN_NEMESIS_DIR,
                        &confined_run_nemesis,
                        None,
                        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                        None,
                    );
                }
            }
        }

        // Write IPv4-only `/etc/hosts` and fail-fast `/etc/resolv.conf` strictly inside `merged_dir`,
        // unlinking any existing symlink first (e.g. systemd's dangling `/etc/resolv.conf`).
        let etc_dir = ensure_confined_dir(&merged_dir, "etc")?;
        let mut hosts = String::from("127.0.0.1 localhost");
        for h in &spec.pod_hosts {
            if !h.is_empty()
                && h != "localhost"
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                hosts.push(' ');
                hosts.push_str(h);
            }
        }
        hosts.push('\n');
        write_regular_replacing_symlink(&etc_dir.join("hosts"), hosts.as_bytes())?;
        write_regular_replacing_symlink(
            &etc_dir.join("resolv.conf"),
            b"nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
        )?;

        Ok((
            SupervisorHandshakeOk {
                init_pid: 0,
                uid,
                gid,
                supp_gids,
                env: clean_env,
            },
            confined_proc_dir,
        ))
    })();

    let (
        SupervisorHandshakeOk {
            uid,
            gid,
            supp_gids,
            env: clean_env,
            ..
        },
        confined_proc_dir,
    ) = match setup {
        Ok(v) => v,
        Err(msg) => {
            write_stdout_err(&msg);
            return 1;
        }
    };

    // Sync pipe: mini-init writes `R` ONLY AFTER mounting /proc, switching root, and installing
    // SIGTERM/SIGINT handlers (eliminates premature-OK /proc & signal races!).
    let (ready_rd, ready_wr) = match make_cloexec_pipe() {
        Ok(p) => p,
        Err(e) => {
            write_stdout_err(&format!("ready pipe failed: {e}"));
            return 1;
        }
    };
    // Capped log pipe: app stdout/stderr -> supervisor drain thread -> <=512 KiB rolling log file.
    let (log_rd, log_wr) = match make_cloexec_pipe() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(ready_rd);
                libc::close(ready_wr);
            }
            write_stdout_err(&format!("log pipe failed: {e}"));
            return 1;
        }
    };

    // Ensure target cgroup exists BEFORE forking mini_init so mini_init enters it BEFORE execing app!
    let target_cg_procs: Option<Vec<u8>> =
        crate::cgroup::ensure_target_cgroup(&format!("ctr-{}", spec.name))
            .ok()
            .map(|d| {
                let mut b = d.join("cgroup.procs").to_string_lossy().into_owned().into_bytes();
                b.push(0);
                b
            });

    // Fork Mini-Init (PID 1 inside the new PID namespace — 100% single-threaded here!).
    let init_pid = unsafe { libc::fork() };
    if init_pid < 0 {
        let msg = format!("fork mini-init failed: {}", io::Error::last_os_error());
        unsafe {
            libc::close(ready_rd);
            libc::close(ready_wr);
            libc::close(log_rd);
            libc::close(log_wr);
        }
        write_stdout_err(&msg);
        return 1;
    }

    if init_pid == 0 {
        // Inside Container PID-1 Mini-Init!
        // Enter `/sys/fs/cgroup/target/ctr-<name>` BEFORE pivot_root/exec so 100% of container memory
        // is charged to the target memcg, and set mini_init oom_score_adj = -500 so `oom_worker`
        // kills child app processes (score 0) instead of crashing container PID 1.
        drop(log_file);
        unsafe {
            if let Some(ref p) = target_cg_procs {
                crate::cgroup::enter_self_cgroup_raw(p);
            }
            crate::cgroup::set_self_oom_score_adj_raw(b"-500\n");
            // Tie container PID-1 lifetime to supervisor so supervisor kill/timeout ALWAYS kills
            // the container PID namespace & releases `/mnt/data` mounts immediately (`K-2`).
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() != 0 {
                libc::_exit(137);
            }
            libc::close(ready_rd);
            libc::close(log_rd);
            // Close stdout & stderr so guest-agent handshake pipes are held ONLY by supervisor.
            libc::close(1);
            libc::close(2);
        }

        if let Err(e) = mount_sys(
            "proc",
            &confined_proc_dir,
            Some("proc"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        ) {
            write_all_fd(ready_wr, format!("E:mount /proc failed: {e}\n").as_bytes());
            unsafe { libc::close(ready_wr) };
            return 1;
        }

        // Switch root via `pivot_root` (or `MS_MOVE` onto `/` when host is initramfs rootfs)
        // so host mount tree is completely detached from the container!
        if let Err(e) = switch_container_root(&merged_dir) {
            write_all_fd(ready_wr, format!("E:{e}\n").as_bytes());
            unsafe { libc::close(ready_wr) };
            return 1;
        }

        // Remount `/proc/sys` read-only and mask `/proc/sysrq-trigger` so a root container can
        // never rewrite `/proc/sys/kernel/core_pattern` or trigger guest kernel panic (`K-1`).
        let proc_sys = Path::new("/proc/sys");
        if proc_sys.is_dir() && mount_sys("/proc/sys", proc_sys, None, libc::MS_BIND, None).is_ok() {
            let _ = mount_sys(
                "/proc/sys",
                proc_sys,
                None,
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                None,
            );
        }
        let sysrq = Path::new("/proc/sysrq-trigger");
        if sysrq.exists() {
            let _ = mount_sys("/dev/null", sysrq, None, libc::MS_BIND, None);
        }

        if spec.idle_init {
            // Oneshot OCI container mode (including distroless/scratch images with no `sleep`):
            // block SIGTERM/SIGINT BEFORE signaling readiness, keep overlayfs + `/mnt/data` mounts
            // alive for `setns` execs, and reap any orphaned descendants until shutdown.
            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::close(log_wr);
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGTERM);
                libc::sigaddset(&mut set, libc::SIGINT);
                libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            }
            write_all_fd(ready_wr, b"R");
            unsafe {
                libc::close(ready_wr);
            }
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            };
            loop {
                let sig = unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) };
                if sig == libc::SIGTERM || sig == libc::SIGINT {
                    break;
                }
                loop {
                    let mut st: libc::c_int = 0;
                    let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
                    if r <= 0 {
                        break;
                    }
                }
            }
            return 0;
        }

        // Install SIGTERM/SIGINT forwarders BEFORE signaling readiness or forking app!
        install_mini_init_signals();

        let app_pid = unsafe { libc::fork() };
        if app_pid < 0 {
            write_all_fd(ready_wr, b"E:mini-init fork app failed\n");
            unsafe { libc::close(ready_wr) };
            return 1;
        }
        if app_pid == 0 {
            unsafe {
                // Reset app oom_score_adj back to 0 so cgroup OOM kills the app before mini_init (-500).
                crate::cgroup::set_self_oom_score_adj_raw(b"0\n");
                libc::close(ready_wr);
                let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                if devnull >= 0 {
                    libc::dup2(devnull, 0);
                    if devnull > 2 {
                        libc::close(devnull);
                    }
                }
                libc::dup2(log_wr, 1);
                libc::dup2(log_wr, 2);
                if log_wr > 2 {
                    libc::close(log_wr);
                }
            }
            return drop_privs_and_exec(&workdir, uid, gid, &supp_gids, &clean_env, &spec.argv, false);
        }

        MINI_INIT_APP_PID.store(app_pid, Ordering::Relaxed);
        unsafe {
            libc::close(log_wr);
        }
        // Signal supervisor that /proc, root switch, signals, and app fork are all complete!
        write_all_fd(ready_wr, b"R");
        unsafe {
            libc::close(ready_wr);
        }

        let mut app_exit_code = 0i32;
        loop {
            let mut st: libc::c_int = 0;
            let r = unsafe { libc::waitpid(-1, &mut st, 0) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if r == app_pid {
                app_exit_code = if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else if libc::WIFSIGNALED(st) {
                    128 + libc::WTERMSIG(st)
                } else {
                    1
                };
                break;
            }
        }
        return app_exit_code;
    }

    // Supervisor parent: close unused pipe ends, wait for mini-init readiness signal, start capped log drainer.
    unsafe {
        libc::close(ready_wr);
        libc::close(log_wr);
    }

    let init_ready = read_fd_until_eof_with_timeout(ready_rd, Duration::from_secs(10), 4096);
    unsafe { libc::close(ready_rd) };
    match init_ready {
        Ok(bytes) if bytes.starts_with(b"R") => {}
        Ok(bytes) => {
            unsafe {
                libc::kill(init_pid, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                libc::waitpid(init_pid, &mut st, 0);
                libc::close(log_rd);
            }
            let detail = String::from_utf8_lossy(&bytes);
            write_stdout_err(&format!("mini-init setup failed: {}", detail.trim()));
            return 1;
        }
        Err(e) => {
            unsafe {
                libc::kill(init_pid, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                libc::waitpid(init_pid, &mut st, 0);
                libc::close(log_rd);
            }
            write_stdout_err(&format!("mini-init readiness timed out: {e}"));
            return 1;
        }
    }

    // Notify guest-agent of host-NS `init_pid`, resolved uid/gid/supp_gids, and clean env, then close stdout!
    let hs = SupervisorHandshakeOk {
        init_pid,
        uid,
        gid,
        supp_gids,
        env: clean_env,
    };
    let line = format!(
        "OK:{}\n",
        serde_json::to_string(&hs).unwrap_or_else(|_| "{}".to_string())
    );
    write_all_fd(1, line.as_bytes());
    unsafe {
        // Close stdout (and redirect stderr to /dev/null) so guest-agent sees EOF immediately
        // and supervisor never blocks on a closed stderr pipe.
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
        if devnull >= 0 {
            libc::dup2(devnull, 2);
            if devnull > 2 {
                libc::close(devnull);
            }
        }
        libc::close(1);
    }

    // Drain bounded 512 KiB container log directly on this single thread (Linux forbids
    // `clone(CLONE_THREAD)` after `unshare(CLONE_NEWPID)` with EINVAL!). Because PID 1 exiting
    // SIGKILLs all descendants in the PID namespace, `log_rd` reaches EOF as soon as `init_pid` exits.
    drain_capped_container_log(log_rd, log_file, MAX_CONTAINER_LOG_BYTES);

    unsafe {
        let mut st: libc::c_int = 0;
        while libc::waitpid(init_pid, &mut st, 0) < 0 {
            if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                break;
            }
        }
        if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else if libc::WIFSIGNALED(st) {
            128 + libc::WTERMSIG(st)
        } else {
            1
        }
    }
}

/// Switch container PID-1 root completely off the host mount tree:
/// tries `pivot_root` first; when the host root is Linux `initramfs` (`rootfs`, where `pivot_root`
/// returns `EINVAL`), falls back cleanly to `mount(".", "/", NULL, MS_MOVE, NULL)` + `chroot(".")`.
fn switch_container_root(merged_dir: &Path) -> Result<(), String> {
    let c_merged = CString::new(merged_dir.as_os_str().as_bytes())
        .map_err(|e| format!("bad merged_dir: {e}"))?;
    unsafe {
        if libc::chdir(c_merged.as_ptr()) != 0 {
            return Err(format!(
                "chdir({}) failed: {}",
                merged_dir.display(),
                io::Error::last_os_error()
            ));
        }
    }
    let put_old = merged_dir.join(".nemesis_put_old");
    let _ = fs::create_dir(&put_old);
    let c_put_old = CString::new(put_old.as_os_str().as_bytes())
        .map_err(|e| format!("bad put_old: {e}"))?;
    let pr = unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            c".".as_ptr(),
            c_put_old.as_ptr(),
        )
    };
    if pr == 0 {
        unsafe {
            if libc::chdir(c"/".as_ptr()) != 0 {
                return Err(format!("chdir(/) after pivot_root failed: {}", io::Error::last_os_error()));
            }
            let _ = libc::umount2(c"/.nemesis_put_old".as_ptr(), libc::MNT_DETACH);
        }
        let _ = fs::remove_dir("/.nemesis_put_old");
        return Ok(());
    }
    let _ = fs::remove_dir(&put_old);
    // Expected on Linux initramfs rootfs (`EINVAL`): use standard runc MS_MOVE root replacement!
    let mv = unsafe {
        libc::mount(
            c".".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        )
    };
    if mv != 0 {
        return Err(format!(
            "mount(., /, MS_MOVE) failed: {}",
            io::Error::last_os_error()
        ));
    }
    unsafe {
        if libc::chroot(c".".as_ptr()) != 0 {
            return Err(format!("chroot(.) after MS_MOVE failed: {}", io::Error::last_os_error()));
        }
        if libc::chdir(c"/".as_ptr()) != 0 {
            return Err(format!("chdir(/) after chroot failed: {}", io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn install_mini_init_signals() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = mini_init_forward_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Drop dangerous Linux capabilities (Docker-like safe default mask) so a root-UID container
/// cannot `mknod /dev/vda`, load kernel modules, mount host filesystems, or trace guest-agent,
/// while preserving `CAP_CHOWN`/`CAP_DAC_OVERRIDE`/`CAP_FOWNER`/`CAP_SETUID`/`CAP_SETGID`/`CAP_NET_BIND_SERVICE`
/// needed by official entrypoints like `postgres:18-alpine` (`su-exec postgres`).
/// Fails closed if bounding-set drop (other than benign `EINVAL` past `CAP_LAST_CAP`),
/// `capget`/`capset`, or `PR_SET_NO_NEW_PRIVS` returns an error (`B-3`).
fn harden_container_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    // Allowed Docker-default subset (caps 0..=31):
    // 0:CHOWN, 1:DAC_OVERRIDE, 3:FOWNER, 4:FSETID, 5:KILL, 6:SETGID, 7:SETUID,
    // 8:SETPCAP, 10:NET_BIND_SERVICE, 18:SYS_CHROOT, 29:AUDIT_WRITE
    const KEEP_LOW: u32 = (1 << 0)
        | (1 << 1)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 10)
        | (1 << 18)
        | (1 << 29);

    unsafe {
        // Drop every capability outside KEEP_LOW from the bounding set first (caps 0..=63).
        for cap in 0u32..=63 {
            let keep = cap < 32 && ((KEEP_LOW & (1u32 << cap)) != 0);
            if !keep {
                let rc = libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    // `EINVAL` means `cap > CAP_LAST_CAP` on this kernel (benign); fail closed on all else.
                    if err.raw_os_error() != Some(libc::EINVAL) {
                        return Err(format!("prctl(PR_CAPBSET_DROP, {cap}) failed: {err}"));
                    }
                }
            }
        }
        let hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        if libc::syscall(libc::SYS_capget, &hdr as *const CapUserHeader, data.as_mut_ptr()) != 0 {
            return Err(format!("capget failed: {}", io::Error::last_os_error()));
        }
        data[0].effective &= KEEP_LOW;
        data[0].permitted &= KEEP_LOW;
        data[0].inheritable = 0;
        data[1].effective = 0;
        data[1].permitted = 0;
        data[1].inheritable = 0;
        if libc::syscall(libc::SYS_capset, &hdr as *const CapUserHeader, data.as_mut_ptr()) != 0 {
            return Err(format!("capset failed: {}", io::Error::last_os_error()));
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn drop_privs_and_exec(
    workdir: &str,
    uid: u32,
    gid: u32,
    supp_gids: &[u32],
    clean_env: &BTreeMap<String, String>,
    argv: &[String],
    rearm_pdeathsig_cross_pidns: bool,
) -> i32 {
    let Ok(c_wd) = CString::new(workdir.as_bytes()) else {
        return 126;
    };
    unsafe {
        if workdir != "/" && libc::chdir(c_wd.as_ptr()) != 0 {
            let _ = io::stderr().write_all(
                format!("chdir({workdir}) failed: {}\n", io::Error::last_os_error()).as_bytes(),
            );
            return 126;
        }
        if uid != 0 || gid != 0 || !supp_gids.is_empty() {
            let gids: Vec<libc::gid_t> = if supp_gids.is_empty() {
                vec![gid as libc::gid_t]
            } else {
                supp_gids.iter().map(|&g| g as libc::gid_t).collect()
            };
            if libc::setgroups(gids.len(), gids.as_ptr()) != 0 {
                let _ = io::stderr().write_all(
                    format!("setgroups failed: {}\n", io::Error::last_os_error()).as_bytes(),
                );
                return 126;
            }
            if libc::setgid(gid as libc::gid_t) != 0 {
                let _ = io::stderr().write_all(
                    format!("setgid({gid}) failed: {}\n", io::Error::last_os_error()).as_bytes(),
                );
                return 126;
            }
        }
        if uid != 0 {
            if libc::setuid(uid as libc::uid_t) != 0 {
                let _ = io::stderr().write_all(
                    format!("setuid({uid}) failed: {}\n", io::Error::last_os_error()).as_bytes(),
                );
                return 126;
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                let _ = io::stderr().write_all(
                    format!(
                        "prctl(PR_SET_NO_NEW_PRIVS) failed: {}\n",
                        io::Error::last_os_error()
                    )
                    .as_bytes(),
                );
                return 126;
            }
        } else {
            // Root-UID container (including `0:<non-zero-gid>`!): drop dangerous kernel capabilities
            // (CAP_SYS_ADMIN, CAP_MKNOD, etc.) and set NO_NEW_PRIVS while keeping CAP_CHOWN/SETUID/SETGID
            // for entrypoints like Postgres. Fail closed on any capability hardening error (`B-3`).
            if let Err(e) = harden_container_capabilities() {
                let _ = io::stderr().write_all(
                    format!("harden_container_capabilities failed: {e}\n").as_bytes(),
                );
                return 126;
            }
        }
        // Linux `commit_creds()` clears `pdeath_signal` on setuid/setgid/capset (`K-3`): re-arm immediately!
        if rearm_pdeathsig_cross_pidns {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() != 0 {
                return 137;
            }
        }
        // Clean environment: NEVER inherit Alpine guest PATH / LD_LIBRARY_PATH!
        libc::clearenv();
        for (k, v) in clean_env {
            if let (Ok(ck), Ok(cv)) = (CString::new(k.as_bytes()), CString::new(v.as_bytes())) {
                libc::setenv(ck.as_ptr(), cv.as_ptr(), 1);
            }
        }
        let mut c_args: Vec<CString> = Vec::with_capacity(argv.len());
        for a in argv {
            let Ok(ca) = CString::new(a.as_bytes()) else {
                return 126;
            };
            c_args.push(ca);
        }
        let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        libc::execvp(ptrs[0], ptrs.as_ptr());
        let _ = io::stderr().write_all(
            format!("execvp({:?}) failed: {}\n", argv[0], io::Error::last_os_error()).as_bytes(),
        );
    }
    127
}

/// Resolve `rel_path` strictly inside `root`, following symlinks ONLY within `root` (never
/// escaping into host `/`). Returns the resolved path under `root`.
fn resolve_in_root(root: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let mut stack: Vec<String> = Vec::new();
    let mut queue: Vec<String> = rel_path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .rev()
        .map(|s| s.to_string())
        .collect();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            stack.pop();
            continue;
        }
        stack.push(comp);
        let cur = join_root_comps(root, &stack);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(format!("symlink loop resolving {rel_path:?} inside container root"));
                }
                let target = fs::read_link(&cur)
                    .map_err(|e| format!("read_link {} failed: {e}", cur.display()))?;
                let target_str = target.to_string_lossy();
                stack.pop();
                if target_str.starts_with('/') {
                    stack.clear();
                }
                let mut parts: Vec<String> = target_str
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .map(|s| s.to_string())
                    .collect();
                while let Some(p) = parts.pop() {
                    queue.push(p);
                }
            }
        }
    }
    Ok(join_root_comps(root, &stack))
}

fn join_root_comps(root: &Path, comps: &[String]) -> PathBuf {
    let mut p = root.to_path_buf();
    for c in comps {
        p.push(c);
    }
    p
}

/// Resolve `rel_path` strictly inside `root` and ensure every component is a directory (replacing
/// a conflicting regular file leaf only if needed for a volume mountpoint, never escaping `root`).
fn ensure_confined_dir(root: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let resolved = resolve_in_root(root, rel_path)?;
    let rel = resolved
        .strip_prefix(root)
        .map_err(|_| format!("resolved path {} escapes container root", resolved.display()))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                let _ = fs::remove_file(&cur);
                fs::create_dir(&cur).map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
                chown_chmod(&cur, 0, 0, 0o755);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
                chown_chmod(&cur, 0, 0, 0o755);
            }
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }
    Ok(cur)
}

fn write_regular_replacing_symlink(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            fs::remove_file(path)
                .map_err(|e| format!("unlink symlink {}: {e}", path.display()))?;
        }
    }
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Crash-safe atomic host volume initialization:
/// stages under `.init-<subdir>.tmp`, recursively copies pre-existing image seed files from
/// `lower_vol` (preserving uid/gid/mode/symlinks), applies root ownership/mode, fsyncs, and
/// atomically renames to `data_dir/<subdir>` so a sudden power cut can never leave a half-owned dir.
fn init_host_volume_atomic(
    data_dir: &Path,
    host_subdir: &str,
    lower_vol: &Path,
    default_uid: u32,
    default_gid: u32,
) -> Result<(), String> {
    let host_vol = data_dir.join(host_subdir);
    let stage = data_dir.join(format!(".init-{host_subdir}.tmp"));
    if stage.exists() {
        let _ = fs::remove_dir_all(&stage);
    }
    fs::create_dir_all(&stage).map_err(|e| format!("mkdir stage {}: {e}", stage.display()))?;

    let (v_uid, v_gid, v_mode) = match fs::symlink_metadata(lower_vol) {
        Ok(meta) if meta.is_dir() => {
            copy_dir_seed_contents(lower_vol, &stage, 0)?;
            (meta.uid(), meta.gid(), meta.mode() & 0o1777)
        }
        _ => (default_uid, default_gid, 0o755),
    };
    chown_chmod(&stage, v_uid, v_gid, v_mode);
    fsync_path(&stage);
    fs::rename(&stage, &host_vol).map_err(|e| {
        let _ = fs::remove_dir_all(&stage);
        format!("rename {} -> {}: {e}", stage.display(), host_vol.display())
    })?;
    fsync_path(data_dir);
    Ok(())
}

fn copy_dir_seed_contents(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err(format!(
            "container volume seed copy exceeded max nesting depth (64) at {}",
            src.display()
        ));
    }
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| format!("read_dir entry: {e}"))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&from)
            .map_err(|e| format!("lstat {}: {e}", from.display()))?;
        let ft = meta.file_type();
        if ft.is_dir() {
            fs::create_dir_all(&to).map_err(|e| format!("mkdir {}: {e}", to.display()))?;
            copy_dir_seed_contents(&from, &to, depth + 1)?;
            chown_chmod(&to, meta.uid(), meta.gid(), meta.mode() & 0o1777);
        } else if ft.is_symlink() {
            if let Ok(target) = fs::read_link(&from) {
                let _ = std::os::unix::fs::symlink(target, &to);
            }
        } else if ft.is_file() {
            fs::copy(&from, &to).map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
            chown_chmod(&to, meta.uid(), meta.gid(), meta.mode() & 0o1777);
            fsync_path(&to);
        }
    }
    Ok(())
}

fn fsync_path(path: &Path) {
    if let Ok(f) = File::open(path) {
        let _ = f.sync_all();
    }
}

fn build_clean_container_env(
    user_env: &BTreeMap<String, String>,
    home_dir: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    );
    env.insert(
        "HOME".to_string(),
        if home_dir.is_empty() {
            "/root".to_string()
        } else {
            home_dir.to_string()
        },
    );
    env.insert("LANG".to_string(), "C.UTF-8".to_string());
    env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env.insert("PYTHONUNBUFFERED".to_string(), "1".to_string());
    env.insert("CHECKPOINT_DISABLE".to_string(), "1".to_string());
    env.insert("NEXT_TELEMETRY_DISABLED".to_string(), "1".to_string());
    env.insert("DO_NOT_TRACK".to_string(), "1".to_string());
    env.insert(
        "NEMESIS_ASSERTIONS_FILE".to_string(),
        crate::props::PROPS_FILE_PATH.to_string(),
    );
    env.insert(
        "NEMESIS_COV_SHM".to_string(),
        crate::coverage::COV_SHM_PATH.to_string(),
    );
    for (k, v) in user_env {
        env.insert(k.clone(), v.clone());
    }
    env
}

fn mount_sys(
    src: &str,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let c_src = CString::new(src.as_bytes()).map_err(|e| format!("bad mount src {src:?}: {e}"))?;
    let c_tgt = CString::new(target.as_os_str().as_bytes())
        .map_err(|e| format!("bad mount target {}: {e}", target.display()))?;
    let c_fs = match fstype {
        Some(f) => Some(CString::new(f.as_bytes()).map_err(|e| format!("bad fstype {f:?}: {e}"))?),
        None => None,
    };
    let c_data = match data {
        Some(d) => Some(CString::new(d.as_bytes()).map_err(|e| format!("bad mount data: {e}"))?),
        None => None,
    };
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            flags,
            c_data
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr() as *const libc::c_void),
        )
    };
    if rc != 0 {
        return Err(format!(
            "mount({src:?} -> {}, fstype={fstype:?}, flags={flags:#x}) failed: {}",
            target.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn chown_chmod(path: &Path, uid: u32, gid: u32, mode: u32) {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            libc::chown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
            libc::chmod(c_path.as_ptr(), mode as libc::mode_t);
        }
    }
}

fn resolve_container_user(
    merged_dir: &Path,
    user_spec: &str,
) -> Result<(u32, u32, Vec<u32>, String), String> {
    let passwd_path = resolve_in_root(merged_dir, "etc/passwd").unwrap_or_else(|_| merged_dir.join("etc/passwd"));
    let group_path = resolve_in_root(merged_dir, "etc/group").unwrap_or_else(|_| merged_dir.join("etc/group"));
    let passwd_raw = fs::read_to_string(&passwd_path).unwrap_or_default();
    let group_raw = fs::read_to_string(&group_path).unwrap_or_default();

    let trimmed = user_spec.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed == "0:0" || trimmed == "root" || trimmed == "root:root" {
        return Ok((0, 0, vec![0], "/root".to_string()));
    }
    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (trimmed, None),
    };

    let (uid, default_gid, username, home_dir) = if user_part.is_empty() {
        (0u32, 0u32, Some("root".to_string()), "/root".to_string())
    } else if let Ok(num) = user_part.parse::<u32>() {
        let mut g = 0u32;
        let mut uname = None;
        let mut home = if num == 0 { "/root".to_string() } else { "/".to_string() };
        for line in passwd_raw.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 && cols[2].parse::<u32>().ok() == Some(num) {
                g = cols[3].parse::<u32>().unwrap_or(0);
                uname = Some(cols[0].to_string());
                if cols.len() >= 6 && !cols[5].is_empty() {
                    home = cols[5].to_string();
                }
                break;
            }
        }
        (num, g, uname, home)
    } else {
        let mut found = None;
        for line in passwd_raw.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 && cols[0] == user_part {
                if let (Ok(u), Ok(g)) = (cols[2].parse::<u32>(), cols[3].parse::<u32>()) {
                    let home = if cols.len() >= 6 && !cols[5].is_empty() {
                        cols[5].to_string()
                    } else {
                        "/".to_string()
                    };
                    found = Some((u, g, Some(cols[0].to_string()), home));
                    break;
                }
            }
        }
        found.ok_or_else(|| format!("container user {user_part:?} not found in /etc/passwd"))?
    };

    let gid = match group_part {
        Some(gp) if !gp.is_empty() => {
            if let Ok(num) = gp.parse::<u32>() {
                num
            } else {
                let mut found = None;
                for line in group_raw.lines() {
                    let cols: Vec<&str> = line.split(':').collect();
                    if cols.len() >= 3 && cols[0] == gp {
                        if let Ok(g) = cols[2].parse::<u32>() {
                            found = Some(g);
                            break;
                        }
                    }
                }
                found.ok_or_else(|| format!("container group {gp:?} not found in /etc/group"))?
            }
        }
        _ => default_gid,
    };

    // Collect primary gid + all supplementary groups listing `username` in `/etc/group` col 4.
    let mut supp_gids = vec![gid];
    if let Some(ref uname) = username {
        for line in group_raw.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 {
                if let Ok(g) = cols[2].parse::<u32>() {
                    if cols[3].split(',').any(|m| m.trim() == uname) && !supp_gids.contains(&g) {
                        supp_gids.push(g);
                    }
                }
            }
        }
    }

    Ok((uid, gid, supp_gids, home_dir))
}

fn make_cloexec_pipe() -> Result<(libc::c_int, libc::c_int), String> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe2 failed: {}", io::Error::last_os_error()));
    }
    Ok((fds[0], fds[1]))
}

fn read_fd_until_eof_with_timeout(
    fd: libc::c_int,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let _ = set_nonblocking(fd);
    let mut out = Vec::new();
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("timed out after {}ms", timeout.as_millis()));
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if r < 0 {
            if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll failed: {}", io::Error::last_os_error()));
        }
        if r == 0 {
            return Err(format!("timed out after {}ms", timeout.as_millis()));
        }
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                let take = (n as usize).min(max_bytes.saturating_sub(out.len()));
                out.extend_from_slice(&buf[..take]);
            } else if n == 0 {
                return Ok(out);
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Ok(out);
            }
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return Ok(out);
        }
    }
}

fn drain_two_fds_poll(
    out_f: &mut impl AsRawFd,
    err_f: &mut impl AsRawFd,
    timeout: Duration,
    max_out: usize,
    max_err: usize,
) -> (Vec<u8>, Vec<u8>, bool) {
    let fd1 = out_f.as_raw_fd();
    let fd2 = err_f.as_raw_fd();
    let _ = set_nonblocking(fd1);
    let _ = set_nonblocking(fd2);
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut eof1 = false;
    let mut eof2 = false;
    let deadline = Instant::now() + timeout;
    let mut tmp = [0u8; 8192];

    while !(eof1 && eof2) {
        let now = Instant::now();
        if now >= deadline {
            return (out_buf, err_buf, true);
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;
        let mut pfds = [
            libc::pollfd {
                fd: if eof1 { -1 } else { fd1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if eof2 { -1 } else { fd2 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), 2, rem_ms) };
        if r < 0 {
            if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if r == 0 {
            return (out_buf, err_buf, true);
        }
        if !eof1 && pfds[0].revents != 0 {
            loop {
                let n = unsafe { libc::read(fd1, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len()) };
                if n > 0 {
                    let take = (n as usize).min(max_out.saturating_sub(out_buf.len()));
                    out_buf.extend_from_slice(&tmp[..take]);
                } else if n == 0 {
                    eof1 = true;
                    break;
                } else {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::WouldBlock {
                        break;
                    }
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    eof1 = true;
                    break;
                }
            }
        }
        if !eof2 && pfds[1].revents != 0 {
            loop {
                let n = unsafe { libc::read(fd2, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len()) };
                if n > 0 {
                    let take = (n as usize).min(max_err.saturating_sub(err_buf.len()));
                    err_buf.extend_from_slice(&tmp[..take]);
                } else if n == 0 {
                    eof2 = true;
                    break;
                } else {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::WouldBlock {
                        break;
                    }
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    eof2 = true;
                    break;
                }
            }
        }
    }
    (out_buf, err_buf, false)
}

/// Drain container stdout+stderr pipe into an already-open host-namespace log file (`<= max_bytes`),
/// keeping the most recent bytes on rotation without ever re-opening by path (safe across `MS_MOVE`).
fn drain_capped_container_log(log_rd: libc::c_int, mut out: Option<File>, max_bytes: usize) {
    use std::io::{Seek, SeekFrom};
    let mut rd = unsafe { File::from_raw_fd(log_rd) };
    let mut written = 0usize;
    let tail_keep = (max_bytes / 4).max(4096);
    let mut ring: Vec<u8> = Vec::with_capacity(tail_keep * 2);
    let mut buf = [0u8; 8192];
    loop {
        match rd.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &buf[..n];
                ring.extend_from_slice(slice);
                if ring.len() > tail_keep {
                    let drop_n = ring.len() - tail_keep;
                    ring.drain(..drop_n);
                }
                if let Some(f) = out.as_mut() {
                    if written.saturating_add(n) > max_bytes {
                        let _ = f.seek(SeekFrom::Start(0));
                        let _ = f.set_len(0);
                        let _ = f.write_all(&ring);
                        written = ring.len();
                    } else {
                        let _ = f.write_all(slice);
                        written = written.saturating_add(n);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn validate_container_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || name == "."
        || name == ".."
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid container name {name:?}"));
    }
    Ok(())
}

fn validate_container_rel_path(path: &str) -> Result<(), String> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(format!("invalid container volume path: {path:?}"));
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(format!("invalid container volume path (contains '..'): {path:?}"));
        }
    }
    Ok(())
}

fn validate_safe_subdir(sub: &str) -> Result<(), String> {
    if sub.is_empty()
        || sub.contains('/')
        || sub.contains("..")
        || sub.contains('\0')
        || sub == "."
    {
        return Err(format!("invalid volume host_subdir {sub:?}"));
    }
    Ok(())
}

fn write_stdout_err(msg: &str) {
    write_all_fd(1, format!("ERR:{msg}\n").as_bytes());
}

fn write_all_fd(fd: libc::c_int, mut data: &[u8]) {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n <= 0 {
            break;
        }
        data = &data[n as usize..];
    }
}
