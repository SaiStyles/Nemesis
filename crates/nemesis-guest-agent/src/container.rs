//! Protocol v8 Guest OCI Container Pod Runtime.
//!
//! Runs 1..4 OCI containers inside a single Nemesis microVM ("Pod") from attached read-only
//! EROFS block devices (`nemesis-c0..c3`):
//! - Private `CLONE_NEWNS | CLONE_NEWPID` namespaces per container (atomic mount & grandchild teardown)
//! - Read-only EROFS lowerdir + capped `tmpfs` upperdir -> `overlayfs` merged rootfs
//! - Isolated minimal `/dev` + `/dev/fd` + `/dev/shm` + `/dev/pts` + fresh PID-ns `/proc` + `/sys`
//! - Auto-bound `/mnt/data/<host_subdir>` stateful NBD ext4 volumes with preserved `(uid, gid, mode)`
//! - Clean OCI `Config.Env` (never inheriting Alpine `LD_LIBRARY_PATH`), IPv4-only `/etc/hosts`,
//!   fail-fast `/etc/resolv.conf`, `/etc/passwd` UID/GID drop, and `setns`-based `ContainerExec` (`ready_cmd`).

use crate::client_ops::{probe_tcp, read_log_tail, single_http_request, SingleHttpResult};
use crate::set_nonblocking;
use nemesis_protocol::ContainerSpec;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static MINI_INIT_APP_PID: AtomicI32 = AtomicI32::new(0);

extern "C" fn mini_init_forward_signal(sig: libc::c_int) {
    let pid = MINI_INIT_APP_PID.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

pub struct ManagedContainer {
    pub name: String,
    sup_pid: libc::pid_t,
    init_pid: libc::pid_t,
    merged_dir: PathBuf,
    working_dir: String,
    uid: u32,
    gid: u32,
    supp_gids: Vec<u32>,
    env: BTreeMap<String, String>,
    stderr_log: PathBuf,
    stopped: bool,
}

impl ManagedContainer {
    pub fn start(
        spec: &ContainerSpec,
        container_disks: &BTreeMap<String, String>,
        data_dir: &Path,
    ) -> Result<(Self, u32, String), String> {
        validate_container_name(&spec.name)?;
        if spec.argv.is_empty() || spec.argv[0].is_empty() {
            return Err(format!("container {:?} has empty argv", spec.name));
        }
        let block_dev = container_disks.get(&spec.disk_slot).ok_or_else(|| {
            format!(
                "container {:?} requested unknown disk_slot {:?} (available: {:?})",
                spec.name,
                spec.disk_slot,
                container_disks.keys().collect::<Vec<_>>()
            )
        })?;
        if !Path::new(block_dev).exists() {
            return Err(format!("container block device not found: {block_dev}"));
        }

        static CTR_SEQ: AtomicUsize = AtomicUsize::new(1);
        let seq = CTR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base_dir = PathBuf::from(format!("/run/nemesis-ctr/{}-{seq}", spec.name));
        let lower_dir = base_dir.join("lower");
        let upper_tmp = base_dir.join("upper_tmp");
        let merged_dir = base_dir.join("merged");
        let stderr_log = PathBuf::from(format!("/tmp/nemesis-ctr-{}-{seq}.log", spec.name));

        let log_file = File::create(&stderr_log)
            .map_err(|e| format!("failed creating container log {}: {e}", stderr_log.display()))?;
        let log_fd = log_file.as_raw_fd();

        // Pipe for supervisor -> agent startup handshake (`OK:<init_pid>:<uid>:<gid>\n` or `ERR:<msg>\n`).
        let mut pipe_fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            let _ = fs::remove_file(&stderr_log);
            return Err(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        let (rd_fd, wr_fd) = (pipe_fds[0], pipe_fds[1]);
        unsafe {
            libc::fcntl(rd_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(wr_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }

        // Pre-prepare clean container env map.
        let clean_env = build_clean_container_env(&spec.env);
        let workdir = if spec.working_dir.trim().is_empty() {
            "/".to_string()
        } else {
            spec.working_dir.clone()
        };

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(rd_fd);
                libc::close(wr_fd);
            }
            let _ = fs::remove_file(&stderr_log);
            return Err(format!("fork failed: {}", io::Error::last_os_error()));
        }

        if pid == 0 {
            // Child: Container Supervisor process.
            unsafe {
                libc::close(rd_fd);
            }
            let rc = run_container_supervisor(
                spec,
                block_dev,
                data_dir,
                &lower_dir,
                &upper_tmp,
                &merged_dir,
                &workdir,
                &clean_env,
                log_fd,
                wr_fd,
            );
            unsafe {
                libc::_exit(rc);
            }
        }

        // Parent (nemesis-guest-agent): close write end & log_file copy, read startup status.
        unsafe {
            libc::close(wr_fd);
        }
        drop(log_file);

        let mut rd_file = unsafe { File::from_raw_fd(rd_fd) };
        let mut handshake = String::new();
        let _ = rd_file.read_to_string(&mut handshake);
        drop(rd_file);

        let trimmed = handshake.trim();
        let (init_pid, uid, gid) = if let Some(rest) = trimmed.strip_prefix("OK:") {
            let mut parts = rest.split(':');
            let ipid = parts
                .next()
                .and_then(|s| s.parse::<libc::pid_t>().ok())
                .unwrap_or(0);
            let u = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let g = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            if ipid <= 0 {
                reap_supervisor(pid, 0);
                let _ = fs::remove_file(&stderr_log);
                return Err(format!("invalid container init pid in handshake: {trimmed:?}"));
            }
            (ipid, u, g)
        } else {
            reap_supervisor(pid, 0);
            let tail = read_log_tail(&stderr_log);
            let _ = fs::remove_file(&stderr_log);
            let detail = trimmed.strip_prefix("ERR:").unwrap_or(trimmed);
            return Err(format!(
                "container {:?} startup failed: {detail}{}",
                spec.name,
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(" [log: {tail}]")
                }
            ));
        };

        let mut ctr = Self {
            name: spec.name.clone(),
            sup_pid: pid,
            init_pid,
            merged_dir,
            working_dir: workdir,
            uid,
            gid,
            supp_gids: vec![gid],
            env: clean_env,
            stderr_log,
            stopped: false,
        };

        // Poll readiness: ready_cmd (if set) AND ready_tcp/ready_http_path (if set).
        let ready_timeout = Duration::from_millis(spec.ready_timeout_ms.clamp(500, 180_000));
        let deadline = Instant::now() + ready_timeout;
        let has_ready_cmd = spec.ready_cmd.as_ref().is_some_and(|c| !c.is_empty());
        let has_ready_tcp = spec.ready_tcp.as_deref().is_some_and(|s| !s.is_empty());

        let info = if has_ready_cmd || has_ready_tcp {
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
                            matches!(ctr.exec(argv, rem), Ok((0, _, _)))
                        }
                        _ => true,
                    }
                } else {
                    false
                };

                if tcp_ok && cmd_ok {
                    break format!(
                        "container ready name={} init_pid={init_pid} uid={uid}:{gid}",
                        spec.name
                    );
                }

                if Instant::now() >= deadline {
                    let tail = read_log_tail(&ctr.stderr_log);
                    ctr.stop_graceful();
                    return Err(format!(
                        "container {:?} did not become ready within {}ms (tcp={:?}, http={:?}, cmd={:?}): {tail}",
                        spec.name,
                        ready_timeout.as_millis(),
                        spec.ready_tcp,
                        spec.ready_http_path,
                        spec.ready_cmd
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

    fn try_wait_exited(&mut self) -> Option<i32> {
        if self.stopped {
            return Some(0);
        }
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(self.sup_pid, &mut status, libc::WNOHANG) };
        if r == self.sup_pid {
            self.stopped = true;
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                1
            };
            return Some(code);
        }
        None
    }

    /// Execute `argv` inside this container's mount & PID namespaces (`setns` + `chroot` + UID/GID drop).
    pub fn exec(&self, argv: &[String], timeout: Duration) -> Result<(i32, String, String), String> {
        if self.stopped {
            return Err(format!("container {:?} is not running", self.name));
        }
        if argv.is_empty() || argv[0].is_empty() {
            return Err("ContainerExec argv must not be empty".to_string());
        }

        let mnt_ns = File::open(format!("/proc/{}/ns/mnt", self.init_pid))
            .map_err(|e| format!("failed opening container mnt ns: {e}"))?;
        let pid_ns = File::open(format!("/proc/{}/ns/pid", self.init_pid))
            .map_err(|e| format!("failed opening container pid ns: {e}"))?;

        let mut out_pipe = [0 as libc::c_int; 2];
        let mut err_pipe = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(out_pipe.as_mut_ptr()) } != 0 {
            return Err(format!("pipe stdout failed: {}", io::Error::last_os_error()));
        }
        if unsafe { libc::pipe(err_pipe.as_mut_ptr()) } != 0 {
            unsafe {
                libc::close(out_pipe[0]);
                libc::close(out_pipe[1]);
            }
            return Err(format!("pipe stderr failed: {}", io::Error::last_os_error()));
        }

        let helper = unsafe { libc::fork() };
        if helper < 0 {
            unsafe {
                libc::close(out_pipe[0]);
                libc::close(out_pipe[1]);
                libc::close(err_pipe[0]);
                libc::close(err_pipe[1]);
            }
            return Err(format!("fork ContainerExec helper failed: {}", io::Error::last_os_error()));
        }

        if helper == 0 {
            unsafe {
                libc::close(out_pipe[0]);
                libc::close(err_pipe[0]);
                if libc::setns(mnt_ns.as_raw_fd(), libc::CLONE_NEWNS) != 0 {
                    libc::_exit(125);
                }
                if libc::setns(pid_ns.as_raw_fd(), libc::CLONE_NEWPID) != 0 {
                    libc::_exit(125);
                }
            }
            drop(mnt_ns);
            drop(pid_ns);

            // Second fork so exec'd process enters the target PID namespace.
            let inner = unsafe { libc::fork() };
            if inner < 0 {
                unsafe {
                    libc::_exit(125);
                }
            }
            if inner == 0 {
                unsafe {
                    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                    if devnull >= 0 {
                        libc::dup2(devnull, 0);
                        if devnull > 2 {
                            libc::close(devnull);
                        }
                    }
                    libc::dup2(out_pipe[1], 1);
                    libc::dup2(err_pipe[1], 2);
                    libc::close(out_pipe[1]);
                    libc::close(err_pipe[1]);
                }
                let rc = chroot_drop_and_exec(
                    &self.merged_dir,
                    &self.working_dir,
                    self.uid,
                    self.gid,
                    &self.supp_gids,
                    &self.env,
                    argv,
                );
                unsafe {
                    libc::_exit(rc);
                }
            }
            unsafe {
                libc::close(out_pipe[1]);
                libc::close(err_pipe[1]);
                let mut st: libc::c_int = 0;
                while libc::waitpid(inner, &mut st, 0) < 0 {
                    if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                        libc::_exit(1);
                    }
                }
                let code = if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else if libc::WIFSIGNALED(st) {
                    128 + libc::WTERMSIG(st)
                } else {
                    1
                };
                libc::_exit(code);
            }
        }

        // Parent: close write ends, drain stdout/stderr with deadline.
        unsafe {
            libc::close(out_pipe[1]);
            libc::close(err_pipe[1]);
        }
        drop(mnt_ns);
        drop(pid_ns);

        let _ = set_nonblocking(out_pipe[0]);
        let _ = set_nonblocking(err_pipe[0]);
        let mut out_f = unsafe { File::from_raw_fd(out_pipe[0]) };
        let mut err_f = unsafe { File::from_raw_fd(err_pipe[0]) };
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out_eof = false;
        let mut err_eof = false;
        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let mut tmp = [0u8; 4096];

        while !(out_eof && err_eof) {
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            if !out_eof {
                match out_f.read(&mut tmp) {
                    Ok(0) => out_eof = true,
                    Ok(n) => {
                        if out_buf.len() < 256 * 1024 {
                            out_buf.extend_from_slice(&tmp[..n]);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => out_eof = true,
                }
            }
            if !err_eof {
                match err_f.read(&mut tmp) {
                    Ok(0) => err_eof = true,
                    Ok(n) => {
                        if err_buf.len() < 64 * 1024 {
                            err_buf.extend_from_slice(&tmp[..n]);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => err_eof = true,
                }
            }
            if !(out_eof && err_eof) {
                thread::sleep(Duration::from_millis(10));
            }
        }

        if timed_out {
            unsafe {
                libc::kill(helper, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                libc::waitpid(helper, &mut st, 0);
            }
            return Err(format!(
                "ContainerExec {:?} in {:?} timed out after {}ms",
                argv,
                self.name,
                timeout.as_millis()
            ));
        }

        let mut st: libc::c_int = 0;
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        let code = loop {
            let r = unsafe { libc::waitpid(helper, &mut st, libc::WNOHANG) };
            if r == helper {
                break if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else if libc::WIFSIGNALED(st) {
                    128 + libc::WTERMSIG(st)
                } else {
                    1
                };
            }
            if Instant::now() >= wait_deadline {
                unsafe {
                    libc::kill(helper, libc::SIGKILL);
                    libc::waitpid(helper, &mut st, 0);
                }
                break 137;
            }
            thread::sleep(Duration::from_millis(10));
        };

        Ok((
            code,
            String::from_utf8_lossy(&out_buf).to_string(),
            String::from_utf8_lossy(&err_buf).to_string(),
        ))
    }

    pub fn stop_graceful(&mut self) {
        if self.stopped {
            let _ = fs::remove_file(&self.stderr_log);
            return;
        }
        // Forward SIGTERM to container mini-init (PID 1 in PID NS) so Postgres/FastAPI/Node flush cleanly.
        if self.init_pid > 0 {
            unsafe {
                libc::kill(self.init_pid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_millis(2_500);
        loop {
            let mut st: libc::c_int = 0;
            let r = unsafe { libc::waitpid(self.sup_pid, &mut st, libc::WNOHANG) };
            if r == self.sup_pid {
                break;
            }
            if Instant::now() >= deadline {
                reap_supervisor(self.sup_pid, self.init_pid);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = fs::remove_file(&self.stderr_log);
        self.stopped = true;
    }
}

impl Drop for ManagedContainer {
    fn drop(&mut self) {
        self.stop_graceful();
    }
}

fn reap_supervisor(sup_pid: libc::pid_t, init_pid: libc::pid_t) {
    if init_pid > 0 {
        // Killing PID 1 of the container PID namespace atomically SIGKILLs every descendant daemon
        // AND destroys the container's private mount namespace (zero EBUSY on umount /mnt/data!).
        unsafe {
            libc::kill(init_pid, libc::SIGKILL);
        }
    }
    if sup_pid > 0 {
        unsafe {
            libc::kill(sup_pid, libc::SIGKILL);
            let mut st: libc::c_int = 0;
            libc::waitpid(sup_pid, &mut st, 0);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_container_supervisor(
    spec: &ContainerSpec,
    block_dev: &str,
    data_dir: &Path,
    lower_dir: &Path,
    upper_tmp: &Path,
    merged_dir: &Path,
    workdir: &str,
    clean_env: &BTreeMap<String, String>,
    log_fd: libc::c_int,
    wr_fd: libc::c_int,
) -> i32 {
    let setup = (|| -> Result<(u32, u32, Vec<u32>), String> {
        unsafe {
            libc::setsid();
            if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID) != 0 {
                return Err(format!("unshare(CLONE_NEWNS|CLONE_NEWPID) failed: {}", io::Error::last_os_error()));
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
                return Err(format!("mount MS_PRIVATE / failed: {}", io::Error::last_os_error()));
            }
        }

        fs::create_dir_all(lower_dir).map_err(|e| format!("mkdir lower: {e}"))?;
        fs::create_dir_all(upper_tmp).map_err(|e| format!("mkdir upper_tmp: {e}"))?;
        fs::create_dir_all(merged_dir).map_err(|e| format!("mkdir merged: {e}"))?;

        mount_sys(block_dev, lower_dir, Some("erofs"), libc::MS_RDONLY, None)?;

        let upper_mb = spec.upper_tmpfs_mb.clamp(16, 512);
        let tmpfs_opts = format!("mode=0755,size={upper_mb}m");
        mount_sys("tmpfs", upper_tmp, Some("tmpfs"), 0, Some(&tmpfs_opts))?;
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
        mount_sys("overlay", merged_dir, Some("overlay"), 0, Some(&ovl_opts))?;

        // Mount isolated minimal `/dev`, `/dev/shm`, `/dev/pts`, `/sys` (NEVER bind-mount host `/dev`!).
        let dev_dir = merged_dir.join("dev");
        fs::create_dir_all(&dev_dir).map_err(|e| format!("mkdir dev: {e}"))?;
        mount_sys("tmpfs", &dev_dir, Some("tmpfs"), 0, Some("mode=0755,size=1m"))?;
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
        mount_sys("tmpfs", &shm_dir, Some("tmpfs"), 0, Some("mode=1777,size=64m"))?;

        let pts_dir = dev_dir.join("pts");
        fs::create_dir_all(&pts_dir).map_err(|e| format!("mkdir dev/pts: {e}"))?;
        let _ = mount_sys(
            "devpts",
            &pts_dir,
            Some("devpts"),
            0,
            Some("newinstance,ptmxmode=0666"),
        );
        let _ = std::os::unix::fs::symlink("pts/ptmx", dev_dir.join("ptmx"));

        let sys_dir = merged_dir.join("sys");
        fs::create_dir_all(&sys_dir).map_err(|e| format!("mkdir sys: {e}"))?;
        let _ = mount_sys("sysfs", &sys_dir, Some("sysfs"), 0, None);

        // Resolve container UID/GID from `<merged>/etc/passwd` & `<merged>/etc/group`.
        let (uid, gid, supp_gids) = resolve_container_user(merged_dir, &spec.user)?;

        // Bind-mount stateful NBD ext4 volumes (`/mnt/data/<host_subdir>` -> `<merged>/<container_path>`).
        for vol in &spec.volume_mounts {
            validate_safe_subdir(&vol.host_subdir)?;
            let rel_cpath = vol.container_path.trim_start_matches('/');
            if rel_cpath.is_empty() || rel_cpath.contains("..") || rel_cpath.contains('\0') {
                return Err(format!("invalid container volume path: {:?}", vol.container_path));
            }
            let host_vol = data_dir.join(&vol.host_subdir);
            let lower_vol = lower_dir.join(rel_cpath);
            let merged_vol = merged_dir.join(rel_cpath);

            let freshly_created = !host_vol.exists();
            fs::create_dir_all(&host_vol)
                .map_err(|e| format!("mkdir host volume {}: {e}", host_vol.display()))?;
            if freshly_created {
                // Preserve image dir ownership/mode (e.g. postgres 70:70 or 999:999), fallback to container user!
                let (v_uid, v_gid, v_mode) = match fs::symlink_metadata(&lower_vol) {
                    Ok(meta) if meta.is_dir() => (meta.uid(), meta.gid(), meta.mode() & 0o1777),
                    _ => (uid, gid, 0o755),
                };
                chown_chmod(&host_vol, v_uid, v_gid, v_mode);
            }
            ensure_traversable_mountpoint(merged_dir, rel_cpath)?;
            mount_sys(
                &host_vol.to_string_lossy(),
                &merged_vol,
                None,
                libc::MS_BIND,
                None,
            )?;
        }

        // Write IPv4-only `/etc/hosts` (strips `::1` so Node 17+/Prisma never fail on IPv6!)
        // and fail-fast `/etc/resolv.conf` (prevents 10s UDP-53 DNS timeouts on offline microVMs).
        let etc_dir = merged_dir.join("etc");
        let _ = fs::create_dir_all(&etc_dir);
        let mut hosts = String::from("127.0.0.1 localhost");
        for h in &spec.pod_hosts {
            if !h.is_empty()
                && h != "localhost"
                && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                hosts.push(' ');
                hosts.push_str(h);
            }
        }
        hosts.push('\n');
        let _ = fs::write(etc_dir.join("hosts"), hosts);
        let _ = fs::write(
            etc_dir.join("resolv.conf"),
            "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
        );

        Ok((uid, gid, supp_gids))
    })();

    let (uid, gid, supp_gids) = match setup {
        Ok(v) => v,
        Err(msg) => {
            write_all_fd(wr_fd, format!("ERR:{msg}\n").as_bytes());
            unsafe {
                libc::close(wr_fd);
            }
            return 1;
        }
    };

    // Fork Mini-Init (PID 1 inside the new PID namespace).
    let init_pid = unsafe { libc::fork() };
    if init_pid < 0 {
        let msg = format!("fork mini-init failed: {}", io::Error::last_os_error());
        write_all_fd(wr_fd, format!("ERR:{msg}\n").as_bytes());
        unsafe {
            libc::close(wr_fd);
        }
        return 1;
    }

    if init_pid == 0 {
        // Inside Container PID-1 Mini-Init!
        unsafe {
            libc::close(wr_fd);
        }
        let proc_dir = merged_dir.join("proc");
        let _ = fs::create_dir_all(&proc_dir);
        if let Err(e) = mount_sys("proc", &proc_dir, Some("proc"), 0, None) {
            write_all_fd(log_fd, format!("mini-init mount /proc failed: {e}\n").as_bytes());
            return 1;
        }

        let app_pid = unsafe { libc::fork() };
        if app_pid < 0 {
            write_all_fd(log_fd, b"mini-init fork app failed\n");
            return 1;
        }
        if app_pid == 0 {
            // PID 2 inside Container PID namespace: chroot + drop UID/GID + clean env + execvp!
            unsafe {
                let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                if devnull >= 0 {
                    libc::dup2(devnull, 0);
                    if devnull > 2 {
                        libc::close(devnull);
                    }
                }
                libc::dup2(log_fd, 1);
                libc::dup2(log_fd, 2);
                if log_fd > 2 {
                    libc::close(log_fd);
                }
            }
            return chroot_drop_and_exec(
                merged_dir,
                workdir,
                uid,
                gid,
                &supp_gids,
                clean_env,
                &spec.argv,
            );
        }

        // Mini-Init signal forwarding & zombie reaping loop.
        MINI_INIT_APP_PID.store(app_pid, Ordering::Relaxed);
        unsafe {
            libc::signal(libc::SIGTERM, mini_init_forward_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, mini_init_forward_signal as *const () as libc::sighandler_t);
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

    // Supervisor parent: notify nemesis-guest-agent of host-NS `init_pid` + resolved uid/gid, then wait on init_pid.
    write_all_fd(wr_fd, format!("OK:{init_pid}:{uid}:{gid}\n").as_bytes());
    unsafe {
        libc::close(wr_fd);
        let mut st: libc::c_int = 0;
        while libc::waitpid(init_pid, &mut st, 0) < 0 {
            if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                return 1;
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

fn chroot_drop_and_exec(
    merged_dir: &Path,
    workdir: &str,
    uid: u32,
    gid: u32,
    supp_gids: &[u32],
    clean_env: &BTreeMap<String, String>,
    argv: &[String],
) -> i32 {
    let Ok(c_root) = CString::new(merged_dir.as_os_str().as_bytes()) else {
        return 126;
    };
    let Ok(c_wd) = CString::new(workdir.as_bytes()) else {
        return 126;
    };
    unsafe {
        if libc::chroot(c_root.as_ptr()) != 0 {
            let _ = io::stderr().write_all(format!("chroot failed: {}\n", io::Error::last_os_error()).as_bytes());
            return 126;
        }
        if libc::chdir(c"/".as_ptr()) != 0 {
            return 126;
        }
        if workdir != "/" && libc::chdir(c_wd.as_ptr()) != 0 {
            let _ = io::stderr().write_all(
                format!("chdir({workdir}) failed: {}\n", io::Error::last_os_error()).as_bytes(),
            );
            return 126;
        }
        if uid != 0 || gid != 0 {
            let gids: Vec<libc::gid_t> = if supp_gids.is_empty() {
                vec![gid as libc::gid_t]
            } else {
                supp_gids.iter().map(|&g| g as libc::gid_t).collect()
            };
            let _ = libc::setgroups(gids.len(), gids.as_ptr());
            if libc::setgid(gid as libc::gid_t) != 0 {
                let _ = io::stderr().write_all(format!("setgid({gid}) failed: {}\n", io::Error::last_os_error()).as_bytes());
                return 126;
            }
            if libc::setuid(uid as libc::uid_t) != 0 {
                let _ = io::stderr().write_all(format!("setuid({uid}) failed: {}\n", io::Error::last_os_error()).as_bytes());
                return 126;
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

fn build_clean_container_env(user_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    );
    env.insert("HOME".to_string(), "/root".to_string());
    env.insert("LANG".to_string(), "C.UTF-8".to_string());
    env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env.insert("PYTHONUNBUFFERED".to_string(), "1".to_string());
    env.insert("CHECKPOINT_DISABLE".to_string(), "1".to_string());
    env.insert("NEXT_TELEMETRY_DISABLED".to_string(), "1".to_string());
    env.insert("DO_NOT_TRACK".to_string(), "1".to_string());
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

fn ensure_traversable_mountpoint(merged_dir: &Path, rel_path: &str) -> Result<(), String> {
    let mut cur = merged_dir.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        if !cur.exists() {
            fs::create_dir(&cur).map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
            if idx + 1 < parts.len() {
                chown_chmod(&cur, 0, 0, 0o755);
            }
        }
    }
    Ok(())
}

fn resolve_container_user(merged_dir: &Path, user_spec: &str) -> Result<(u32, u32, Vec<u32>), String> {
    let trimmed = user_spec.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed == "0:0" || trimmed == "root" || trimmed == "root:root" {
        return Ok((0, 0, vec![0]));
    }
    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (trimmed, None),
    };
    let passwd_raw = fs::read_to_string(merged_dir.join("etc/passwd")).unwrap_or_default();
    let group_raw = fs::read_to_string(merged_dir.join("etc/group")).unwrap_or_default();

    let (uid, default_gid) = if let Ok(num) = user_part.parse::<u32>() {
        // Check if /etc/passwd has a primary gid for this numeric uid.
        let mut g = 0u32;
        for line in passwd_raw.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 && cols[2].parse::<u32>().ok() == Some(num) {
                g = cols[3].parse::<u32>().unwrap_or(0);
                break;
            }
        }
        (num, g)
    } else {
        let mut found = None;
        for line in passwd_raw.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 && cols[0] == user_part {
                if let (Ok(u), Ok(g)) = (cols[2].parse::<u32>(), cols[3].parse::<u32>()) {
                    found = Some((u, g));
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

    Ok((uid, gid, vec![gid]))
}

fn validate_container_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid container name {name:?}"));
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

fn write_all_fd(fd: libc::c_int, mut data: &[u8]) {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n <= 0 {
            break;
        }
        data = &data[n as usize..];
    }
}
