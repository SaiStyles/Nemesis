//! Guest-side managed service runner, zero-dependency HTTP/1.1 client (`@http`),
//! and bounded concurrent `ClientWorkerPool` for Protocol v6.

use crate::{
    kill_pgroup_and_reap, read_nonblocking_capped, reap_with_deadline, set_nonblocking,
    spawn_in_new_pgroup, spawn_in_new_pgroup_in_cgroup, take_line, validate_adapter_rel_path,
    MAX_ONESHOT_OUTPUT_BYTES, MAX_STDERR_BYTES,
};
use nemesis_protocol::GuestResponse;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const CLIENT_WORKER_SLOTS: usize = 8;
pub const MAX_ACTIVE_CLIENT_OPS: usize = 16;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

pub fn apply_node_env(cmd: &mut Command, node_id: Option<u8>) {
    if let Some(id) = node_id {
        cmd.env("NEMESIS_NODE_ID", id.to_string());
        cmd.env("NEMESIS_NODE_IP", format!("10.77.0.{id}"));
    }
}

fn resolve_service_program(program: &str) -> Result<PathBuf, String> {
    if program.starts_with('/') {
        if program.contains("..") {
            return Err(format!("invalid service path with '..': {program:?}"));
        }
        let p = PathBuf::from(program);
        if !p.is_file() {
            return Err(format!("service binary not found at {}", p.display()));
        }
        return Ok(p);
    }
    validate_adapter_rel_path(program)
}

/// Long-lived managed service binary running in its own process group and isolated target cgroup.
pub struct ManagedService {
    child: Child,
    stderr_log: PathBuf,
    cgroup_dir: Option<PathBuf>,
    stopped: bool,
}

impl ManagedService {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        name: Option<&str>,
        program: &str,
        args: &[String],
        env_map: &BTreeMap<String, String>,
        data_dir: &Path,
        data2_mounted: bool,
        node_id: Option<u8>,
        ready_tcp: Option<&str>,
        ready_http_path: Option<&str>,
        ready_timeout: Duration,
        monotonic_offset_ms: Option<i64>,
    ) -> Result<(Self, u32, String), String> {
        let bin = resolve_service_program(program)?;
        let active_timens = monotonic_offset_ms.filter(|&m| m != 0);
        if let Some(offset_ms) = active_timens {
            crate::validate_monotonic_offset_ms(offset_ms)?;
        }
        static SVC_SEQ: AtomicUsize = AtomicUsize::new(1);
        let seq = SVC_SEQ.fetch_add(1, Ordering::Relaxed);
        let stderr_log = PathBuf::from(format!("/tmp/nemesis-svc-{seq}.log"));
        let log_file = File::create(&stderr_log)
            .map_err(|e| format!("failed to create service log {}: {e}", stderr_log.display()))?;
        let log_file_out = log_file
            .try_clone()
            .map_err(|e| format!("failed to clone service log fd: {e}"))?;

        let cg_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("svc-{seq}"));
        let cgroup_dir = crate::cgroup::ensure_target_cgroup(&cg_name).ok();

        let mut cmd = if let Some(offset_ms) = active_timens {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed resolving guest-agent current_exe for timens: {e}"))?;
            let cg_arg = cgroup_dir
                .as_ref()
                .map(|d| d.join("cgroup.procs").to_string_lossy().into_owned())
                .unwrap_or_else(|| "-".to_string());
            let mut c = Command::new(exe);
            c.arg("--timens-exec")
                .arg(offset_ms.to_string())
                .arg(cg_arg)
                .arg("--")
                .arg(&bin)
                .args(args);
            c
        } else {
            let mut c = Command::new(&bin);
            c.args(args);
            c
        };
        cmd.env("NEMESIS_DATA", data_dir)
            .env("NEMESIS_TOOLS", "/mnt/tools")
            .env("NEMESIS_ASSERTIONS_FILE", crate::props::PROPS_FILE_PATH)
            .env("NEMESIS_COV_SHM", crate::coverage::COV_SHM_PATH)
            .env("LD_LIBRARY_PATH", "/mnt/tools/lib:/usr/lib:/lib")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file_out))
            .stderr(Stdio::from(log_file));
        if data2_mounted {
            cmd.env("NEMESIS_DATA2", "/mnt/data2");
        } else {
            cmd.env_remove("NEMESIS_DATA2");
        }
        apply_node_env(&mut cmd, node_id);
        for (k, v) in env_map {
            cmd.env(k, v);
        }

        // When using `--timens-exec`, keep the tiny helper in `/sys/fs/cgroup/agent/` (-1000)
        // and let ONLY its forked target enter `cgroup_dir` (0).
        let spawn_res = if active_timens.is_some() {
            spawn_in_new_pgroup(&mut cmd)
        } else {
            spawn_in_new_pgroup_in_cgroup(&mut cmd, cgroup_dir.as_deref())
        };
        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                if let Some(cg) = &cgroup_dir {
                    crate::cgroup::remove_target_cgroup(cg);
                }
                let _ = std::fs::remove_file(&stderr_log);
                return Err(format!("failed to spawn service {}: {e}", bin.display()));
            }
        };
        let pid = child.id();

        let deadline = Instant::now() + ready_timeout;
        let info = if let Some(addr_str) = ready_tcp {
            loop {
                if let Ok(Some(status)) = child.try_wait() {
                    let _ = kill_pgroup_and_reap(&mut child);
                    if let Some(cg) = &cgroup_dir {
                        crate::cgroup::remove_target_cgroup(cg);
                    }
                    let tail = read_log_tail(&stderr_log);
                    let _ = std::fs::remove_file(&stderr_log);
                    return Err(format!(
                        "service {program} exited prematurely ({status}) before becoming ready on {addr_str}: {tail}"
                    ));
                }
                let ok = if let Some(path) = ready_http_path {
                    let norm_path = if path.starts_with('/') {
                        path.to_string()
                    } else {
                        format!("/{path}")
                    };
                    let url = format!("http://{addr_str}{norm_path}");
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
                    probe_tcp(addr_str, Duration::from_millis(250))
                };
                if ok {
                    break format!(
                        "ready pid={pid} tcp={addr_str}{}",
                        ready_http_path
                            .map(|p| format!(" http={p}"))
                            .unwrap_or_default()
                    );
                }
                if Instant::now() >= deadline {
                    let _ = kill_pgroup_and_reap(&mut child);
                    if let Some(cg) = &cgroup_dir {
                        crate::cgroup::kill_and_drain_target_cgroup(cg, Duration::from_millis(500));
                        crate::cgroup::remove_target_cgroup(cg);
                    }
                    let tail = read_log_tail(&stderr_log);
                    let _ = std::fs::remove_file(&stderr_log);
                    return Err(format!(
                        "service {program} did not become ready on {addr_str} within {}ms: {tail}",
                        ready_timeout.as_millis()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
        } else {
            // Brief liveness check so immediate exec/startup errors surface cleanly.
            thread::sleep(Duration::from_millis(50));
            if let Ok(Some(status)) = child.try_wait() {
                let _ = kill_pgroup_and_reap(&mut child);
                if let Some(cg) = &cgroup_dir {
                    crate::cgroup::kill_and_drain_target_cgroup(cg, Duration::from_millis(500));
                    crate::cgroup::remove_target_cgroup(cg);
                }
                let tail = read_log_tail(&stderr_log);
                let _ = std::fs::remove_file(&stderr_log);
                return Err(format!(
                    "service {program} exited immediately ({status}): {tail}"
                ));
            }
            format!("started pid={pid}")
        };

        Ok((
            Self {
                child,
                stderr_log,
                cgroup_dir,
                stopped: false,
            },
            pid,
            info,
        ))
    }

    pub fn stop_graceful(&mut self) {
        if self.stopped {
            return;
        }
        if let Some(cg) = &self.cgroup_dir {
            crate::cgroup::reset_cgroup(cg);
        }
        let pid = self.child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
        }
        let _ = reap_with_deadline(&mut self.child, Duration::from_millis(800));
        if let Some(cg) = self.cgroup_dir.take() {
            crate::cgroup::kill_and_drain_target_cgroup(&cg, Duration::from_millis(500));
            crate::cgroup::remove_target_cgroup(&cg);
        }
        let _ = std::fs::remove_file(&self.stderr_log);
        self.stopped = true;
    }
}

impl Drop for ManagedService {
    fn drop(&mut self) {
        self.stop_graceful();
    }
}

pub(crate) fn read_log_tail(path: &Path) -> String {
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let tail_len = len.min(2048);
    if len > tail_len {
        let _ = f.seek(SeekFrom::Start(len - tail_len));
    }
    let mut buf = Vec::with_capacity(tail_len as usize);
    let _ = f.take(tail_len).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).trim().to_string()
}

pub(crate) fn probe_tcp(addr_str: &str, timeout: Duration) -> bool {
    let Ok(mut addrs) = addr_str.to_socket_addrs() else {
        return false;
    };
    let Some(sock) = addrs.next() else {
        return false;
    };
    TcpStream::connect_timeout(&sock, timeout).is_ok()
}

// ============================================================================
// Built-in Zero-Dependency HTTP/1.1 Client (`@http`)
// ============================================================================

#[derive(Debug, Deserialize)]
struct HttpOpReq {
    #[serde(default = "default_get")]
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
    #[serde(default = "default_one")]
    concurrent: usize,
}

fn default_get() -> String {
    "GET".to_string()
}

fn default_one() -> usize {
    1
}

#[derive(Debug, Serialize)]
pub(crate) struct SingleHttpResult {
    pub(crate) status: Option<u16>,
    pub(crate) body: String,
    pub(crate) timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

fn has_ctl_or_crlf(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_http_token(label: &str, s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b':' | b'(' | b')' | b'<' | b'>'))
    {
        return Err(format!("invalid HTTP {label}: {s:?}"));
    }
    Ok(())
}

fn validate_http_header_value(key: &str, val: &str) -> Result<(), String> {
    if val
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(format!("invalid HTTP header value for {key:?}"));
    }
    Ok(())
}

fn parse_http_url(url: &str) -> Result<(String, SocketAddr, String), String> {
    if has_ctl_or_crlf(url) || url.bytes().any(|b| b == b' ') {
        return Err(format!("invalid control/whitespace character in URL: {url:?}"));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme (expected http://): {url:?}"))?;
    // Strip any URL fragment before splitting authority and path/query.
    let rest = rest.split('#').next().unwrap_or(rest);
    let split_idx = rest.find(['/', '?']);
    let (host_port, path) = match split_idx {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };
    if host_port.is_empty() {
        return Err(format!("missing host in URL: {url:?}"));
    }
    let addr_spec = if host_port.starts_with('[') {
        let Some(end_bracket) = host_port.find(']') else {
            return Err(format!("unclosed IPv6 literal in URL: {url:?}"));
        };
        let after = &host_port[end_bracket + 1..];
        if after.is_empty() {
            format!("{host_port}:80")
        } else if after.starts_with(':') && after.len() > 1 {
            host_port.to_string()
        } else {
            return Err(format!("malformed IPv6 host:port in URL: {url:?}"));
        }
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let sock = addr_spec
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {addr_spec:?}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {addr_spec:?}"))?;
    Ok((host_port.to_string(), sock, path))
}

fn is_timeout_err(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

pub(crate) fn single_http_request(
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
    timeout: Duration,
) -> SingleHttpResult {
    if let Err(e) = validate_http_token("method", method) {
        return SingleHttpResult {
            status: None,
            body: String::new(),
            timed_out: false,
            error: Some(e),
        };
    }
    for (k, v) in headers {
        if let Err(e) = validate_http_token("header name", k)
            .and_then(|()| validate_http_header_value(k, v))
        {
            return SingleHttpResult {
                status: None,
                body: String::new(),
                timed_out: false,
                error: Some(e),
            };
        }
    }
    let (host_hdr, sock, path) = match parse_http_url(url) {
        Ok(v) => v,
        Err(e) => {
            return SingleHttpResult {
                status: None,
                body: String::new(),
                timed_out: false,
                error: Some(e),
            };
        }
    };

    let deadline = Instant::now() + timeout;
    let mut stream = match TcpStream::connect_timeout(&sock, timeout) {
        Ok(s) => s,
        Err(e) => {
            return SingleHttpResult {
                status: None,
                body: String::new(),
                timed_out: is_timeout_err(&e),
                error: Some(format!("connect {sock} failed: {e}")),
            };
        }
    };
    let _ = stream.set_nodelay(true);

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return SingleHttpResult {
            status: None,
            body: String::new(),
            timed_out: true,
            error: Some("HTTP deadline exceeded after connect".to_string()),
        };
    }
    let _ = stream.set_write_timeout(Some(rem));
    let _ = stream.set_read_timeout(Some(rem));

    let mut req_buf = String::with_capacity(256 + body.len());
    req_buf.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    let mut has_host = false;
    let mut has_conn = false;
    let mut has_cl = false;
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if k.eq_ignore_ascii_case("connection") {
            has_conn = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        } else if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req_buf.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req_buf.push_str(&format!("Host: {host_hdr}\r\n"));
    }
    if !has_conn {
        req_buf.push_str("Connection: close\r\n");
    }
    if !body.is_empty() && !has_ct {
        req_buf.push_str("Content-Type: application/json\r\n");
    }
    if !has_cl && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
        req_buf.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_buf.push_str("\r\n");
    req_buf.push_str(body);

    let mut write_err: Option<(bool, String)> = None;
    if let Err(e) = stream.write_all(req_buf.as_bytes()).and_then(|()| stream.flush()) {
        // RFC 9110 §9.6 / RFC 9112 §9.6: servers checking `If-Match` / `Content-Length` on large
        // (64–256 KiB) PUT bodies may reply early with `412`/`413`/`400` and close the socket,
        // triggering `BrokenPipe`/`ConnectionReset` mid-write. Still drain any buffered response!
        if matches!(
            e.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
        ) {
            write_err = Some((false, format!("HTTP write failed: {e}")));
        } else {
            return SingleHttpResult {
                status: None,
                body: String::new(),
                timed_out: is_timeout_err(&e),
                error: Some(format!("HTTP write failed: {e}")),
            };
        }
    }

    // Read headers + body with strict deadline, overflow-checked lengths, and byte cap.
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return SingleHttpResult {
                status: None,
                body: String::new(),
                timed_out: true,
                error: Some(format!(
                    "HTTP response timed out after {}ms",
                    timeout.as_millis()
                )),
            };
        }
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let cap = header_end
                    .unwrap_or(MAX_HTTP_HEADER_BYTES)
                    .saturating_add(MAX_HTTP_BODY_BYTES);
                if raw.len().checked_add(n).is_none_or(|t| t > cap) {
                    return SingleHttpResult {
                        status: None,
                        body: String::new(),
                        timed_out: false,
                        error: Some("HTTP response exceeded 4 MiB cap".to_string()),
                    };
                }
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = find_crlf2(&raw) {
                        let hend = pos + 4;
                        header_end = Some(hend);
                        let hdr_txt = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr_txt.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse::<usize>().ok();
                                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                }
                            }
                        }
                        // RFC 9112 §6.3: Transfer-Encoding overrides Content-Length.
                        if is_chunked {
                            content_length = None;
                        }
                    } else if raw.len() > MAX_HTTP_HEADER_BYTES {
                        return SingleHttpResult {
                            status: None,
                            body: String::new(),
                            timed_out: false,
                            error: Some("HTTP response headers exceeded 64 KiB cap".to_string()),
                        };
                    }
                }
                if let Some(hend) = header_end {
                    if is_chunked {
                        match inspect_chunked_progress(&raw[hend..]) {
                            ChunkedProgress::Complete => break,
                            ChunkedProgress::Incomplete => {}
                            ChunkedProgress::Invalid(e) => {
                                return SingleHttpResult {
                                    status: None,
                                    body: String::new(),
                                    timed_out: false,
                                    error: Some(format!("invalid chunked HTTP body: {e}")),
                                };
                            }
                        }
                    } else if let Some(cl) = content_length {
                        if cl > MAX_HTTP_BODY_BYTES {
                            return SingleHttpResult {
                                status: None,
                                body: String::new(),
                                timed_out: false,
                                error: Some(format!(
                                    "HTTP Content-Length {cl} exceeds 4 MiB cap"
                                )),
                            };
                        }
                        match hend.checked_add(cl) {
                            Some(needed) if raw.len() >= needed => break,
                            None => {
                                return SingleHttpResult {
                                    status: None,
                                    body: String::new(),
                                    timed_out: false,
                                    error: Some("HTTP Content-Length overflow".to_string()),
                                };
                            }
                            _ => {}
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                // If the server already sent headers + full/closed response before RST, parse it;
                // otherwise report the original write error (if any) or this read error.
                if header_end.is_some()
                    && matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                    )
                {
                    break;
                }
                let (timed_out, msg) = write_err
                    .unwrap_or_else(|| (is_timeout_err(&e), format!("HTTP read failed: {e}")));
                return SingleHttpResult {
                    status: None,
                    body: String::new(),
                    timed_out,
                    error: Some(msg),
                };
            }
        }
    }

    let Some(hend) = header_end else {
        let (timed_out, msg) = write_err.unwrap_or_else(|| {
            (
                false,
                "HTTP connection closed before headers completed".to_string(),
            )
        });
        return SingleHttpResult {
            status: None,
            body: String::new(),
            timed_out,
            error: Some(msg),
        };
    };

    let hdr_txt = String::from_utf8_lossy(&raw[..hend - 4]);
    let status_line = hdr_txt.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    let Some(code) = status else {
        return SingleHttpResult {
            status: None,
            body: String::new(),
            timed_out: false,
            error: Some(format!("malformed HTTP status line: {status_line:?}")),
        };
    };

    let body_raw = &raw[hend..];
    let body_bytes = if is_chunked {
        match decode_chunked(body_raw) {
            Ok(b) => b,
            Err(e) => {
                return SingleHttpResult {
                    status: Some(code),
                    body: String::new(),
                    timed_out: false,
                    error: Some(format!("invalid chunked HTTP body: {e}")),
                };
            }
        }
    } else if let Some(cl) = content_length {
        if body_raw.len() < cl {
            return SingleHttpResult {
                status: Some(code),
                body: String::new(),
                timed_out: false,
                error: Some(format!(
                    "truncated HTTP body: got {} of {cl} bytes",
                    body_raw.len()
                )),
            };
        }
        body_raw[..cl].to_vec()
    } else {
        body_raw.to_vec()
    };

    SingleHttpResult {
        status: Some(code),
        body: String::from_utf8_lossy(&body_bytes).to_string(),
        timed_out: false,
        error: None,
    }
}

fn find_crlf2(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

enum ChunkedProgress {
    Incomplete,
    Complete,
    Invalid(String),
}

fn inspect_chunked_progress(mut data: &[u8]) -> ChunkedProgress {
    let mut total = 0usize;
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return ChunkedProgress::Incomplete;
        };
        let Ok(raw_sz) = std::str::from_utf8(&data[..pos]) else {
            return ChunkedProgress::Invalid("non-utf8 chunk size".to_string());
        };
        let sz_str = raw_sz.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(sz_str, 16) else {
            return ChunkedProgress::Invalid(format!("bad hex chunk size {sz_str:?}"));
        };
        data = &data[pos + 2..];
        if sz == 0 {
            // Either immediate empty trailer ("\r\n") or non-empty trailers ending with "\r\n\r\n".
            if data.starts_with(b"\r\n") || find_crlf2(data).is_some() {
                return ChunkedProgress::Complete;
            }
            return ChunkedProgress::Incomplete;
        }
        let Some(new_total) = total.checked_add(sz) else {
            return ChunkedProgress::Invalid("chunk size overflow".to_string());
        };
        if new_total > MAX_HTTP_BODY_BYTES {
            return ChunkedProgress::Invalid("chunked body exceeded 4 MiB cap".to_string());
        }
        total = new_total;
        let Some(need) = sz.checked_add(2) else {
            return ChunkedProgress::Invalid("chunk framing overflow".to_string());
        };
        if data.len() < need {
            return ChunkedProgress::Incomplete;
        }
        if &data[sz..need] != b"\r\n" {
            return ChunkedProgress::Invalid("missing trailing CRLF after chunk payload".to_string());
        }
        data = &data[need..];
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("missing chunk size CRLF".to_string());
        };
        let sz_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| "non-utf8 chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(sz_str, 16)
            .map_err(|_| format!("bad hex chunk size {sz_str:?}"))?;
        data = &data[pos + 2..];
        if sz == 0 {
            if !data.starts_with(b"\r\n") && find_crlf2(data).is_none() {
                return Err("missing chunked trailer CRLF terminator".to_string());
            }
            break;
        }
        let need = sz
            .checked_add(2)
            .ok_or_else(|| "chunk framing size overflow".to_string())?;
        if out.len().checked_add(sz).is_none_or(|t| t > MAX_HTTP_BODY_BYTES) {
            return Err("chunked HTTP body exceeded 4 MiB cap".to_string());
        }
        if data.len() < need {
            return Err("truncated chunk payload".to_string());
        }
        if &data[sz..need] != b"\r\n" {
            return Err("missing trailing CRLF after chunk payload".to_string());
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[need..];
    }
    Ok(out)
}

pub fn execute_http_op(op_json: &str, timeout: Duration) -> GuestResponse {
    let req: HttpOpReq = match serde_json::from_str(op_json) {
        Ok(r) => r,
        Err(e) => {
            return GuestResponse::ClientOpResult {
                ok: false,
                timed_out: false,
                result_json: String::new(),
                error: Some(format!("invalid @http op JSON: {e}")),
            };
        }
    };
    let conc = req.concurrent.clamp(1, 4);
    let mut results: Vec<SingleHttpResult> = if conc == 1 {
        vec![single_http_request(
            &req.method,
            &req.url,
            &req.headers,
            &req.body,
            timeout,
        )]
    } else {
        thread::scope(|s| {
            let mut handles = Vec::with_capacity(conc);
            for _ in 0..conc {
                let m = req.method.as_str();
                let u = req.url.as_str();
                let h = &req.headers;
                let b = req.body.as_str();
                handles.push(s.spawn(move || single_http_request(m, u, h, b, timeout)));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or(SingleHttpResult {
                        status: None,
                        body: String::new(),
                        timed_out: false,
                        error: Some("http worker thread panicked".to_string()),
                    })
                })
                .collect()
        })
    };

    // Cap per-attempt serialized response body relative to concurrency so `primary + attempts`
    // can never exceed `MAX_RPC_LINE_BYTES` (16 MiB) even after double JSON escaping.
    let per_attempt_cap = (3 * 1024 * 1024) / (conc + 1);
    for r in &mut results {
        if r.body.len() > per_attempt_cap {
            let mut end = per_attempt_cap;
            while end > 0 && !r.body.is_char_boundary(end) {
                end -= 1;
            }
            r.body.truncate(end);
        }
    }

    let any_ok = results.iter().any(|r| r.status.is_some() && r.error.is_none());
    let all_timed_out = results.iter().all(|r| r.timed_out);
    let first_err = results.iter().find_map(|r| r.error.clone());
    let primary = results
        .iter()
        .find(|r| r.status.is_some() && r.error.is_none())
        .unwrap_or(&results[0]);

    let result_json = serde_json::json!({
        "status": primary.status,
        "body": primary.body,
        "attempts": results,
    })
    .to_string();

    GuestResponse::ClientOpResult {
        ok: any_ok,
        timed_out: !any_ok && all_timed_out,
        result_json,
        error: if any_ok { None } else { first_err },
    }
}

// ============================================================================
// Persistent Custom Adapter Client Worker Pool (`worker_id: 0..8`)
// ============================================================================

struct ClientAdapterProc {
    adapter: String,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: ChildStderr,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    exited: bool,
}

impl ClientAdapterProc {
    fn spawn(
        adapter: &str,
        data_dir: &Path,
        data2_mounted: bool,
        node_id: Option<u8>,
    ) -> Result<Self, String> {
        let bin = validate_adapter_rel_path(adapter)?;
        let mut cmd = Command::new(&bin);
        cmd.args(["client", "--data"])
            .arg(data_dir)
            .env("NEMESIS_DATA", data_dir)
            .env("NEMESIS_TOOLS", "/mnt/tools")
            .env("LD_LIBRARY_PATH", "/mnt/tools/lib:/usr/lib:/lib")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if data2_mounted {
            cmd.env("NEMESIS_DATA2", "/mnt/data2");
        } else {
            cmd.env_remove("NEMESIS_DATA2");
        }
        apply_node_env(&mut cmd, node_id);

        let mut child = spawn_in_new_pgroup(&mut cmd)
            .map_err(|e| format!("failed to spawn client adapter {}: {e}", bin.display()))?;
        let stdin = child.stdin.take().ok_or("missing client adapter stdin")?;
        let stdout = child.stdout.take().ok_or("missing client adapter stdout")?;
        let stderr = child.stderr.take().ok_or("missing client adapter stderr")?;
        if let Err(e) = set_nonblocking(stdin.as_raw_fd())
            .and_then(|()| set_nonblocking(stdout.as_raw_fd()))
            .and_then(|()| set_nonblocking(stderr.as_raw_fd()))
        {
            let _ = kill_pgroup_and_reap(&mut child);
            return Err(e);
        }

        Ok(Self {
            adapter: adapter.to_string(),
            child,
            stdin: Some(stdin),
            stdout,
            stderr,
            stdout_buf: Vec::new(),
            stderr_buf: Vec::new(),
            exited: false,
        })
    }

    fn call(&mut self, op_json: &str, timeout: Duration) -> Result<String, (bool, String)> {
        self.stderr_buf.clear();
        let trimmed = op_json.trim();
        if trimmed.contains('\n') || trimmed.contains('\r') {
            return Err((
                false,
                "client adapter op_json must be single-line NDJSON without embedded CR/LF"
                    .to_string(),
            ));
        }
        let mut wire = trimmed.to_string();
        wire.push('\n');
        let wire_bytes = wire.as_bytes();
        let mut write_pos = 0usize;

        let in_fd = self
            .stdin
            .as_ref()
            .ok_or_else(|| (false, "client adapter stdin closed".to_string()))?
            .as_raw_fd();
        let out_fd = self.stdout.as_raw_fd();
        let err_fd = self.stderr.as_raw_fd();
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        let deadline = Instant::now() + timeout;

        loop {
            if write_pos >= wire_bytes.len() {
                while let Some(line) = take_line(&mut self.stdout_buf) {
                    if !line.trim().is_empty() {
                        return Ok(line);
                    }
                }
            }
            if stdout_eof {
                let _ = self.stdin.take();
                let _ = read_nonblocking_capped(
                    &mut self.stderr,
                    &mut self.stderr_buf,
                    MAX_STDERR_BYTES,
                    None,
                );
                let st = reap_with_deadline(&mut self.child, Duration::from_millis(300));
                self.exited = true;
                let err_txt = String::from_utf8_lossy(&self.stderr_buf).trim().to_string();
                return Err((false, format!("client adapter exited ({st:?}): {err_txt}")));
            }
            let now = Instant::now();
            if now >= deadline {
                self.kill_hard();
                let err_txt = String::from_utf8_lossy(&self.stderr_buf).trim().to_string();
                return Err((
                    true,
                    format!(
                        "client adapter timed out after {}ms (stderr={err_txt:?})",
                        timeout.as_millis()
                    ),
                ));
            }
            let rem_ms = (deadline - now).as_millis().clamp(1, 2_000) as libc::c_int;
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
                    fd: if write_pos < wire_bytes.len() {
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
                self.kill_hard();
                return Err((false, format!("client adapter poll failed: {e}")));
            }
            if rc == 0 {
                continue;
            }
            if fds[2].revents != 0 && write_pos < wire_bytes.len() {
                if let Some(stdin) = self.stdin.as_mut() {
                    match stdin.write(&wire_bytes[write_pos..]) {
                        Ok(0) => {
                            self.kill_hard();
                            return Err((
                                false,
                                "client adapter stdin closed during write".to_string(),
                            ));
                        }
                        Ok(n) => {
                            write_pos += n;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                        Err(e) => {
                            self.kill_hard();
                            return Err((false, format!("client adapter stdin write failed: {e}")));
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
                            self.kill_hard();
                            return Err((
                                false,
                                format!("client adapter stdout exceeded {MAX_ONESHOT_OUTPUT_BYTES} byte cap"),
                            ));
                        }
                    }
                    Ok(false) => {
                        if trunc {
                            self.kill_hard();
                            return Err((
                                false,
                                format!("client adapter stdout exceeded {MAX_ONESHOT_OUTPUT_BYTES} byte cap"),
                            ));
                        }
                        stdout_eof = true;
                    }
                    Err(e) => {
                        self.kill_hard();
                        return Err((false, format!("client adapter stdout read failed: {e}")));
                    }
                }
            }
            if fds[1].revents != 0 {
                match read_nonblocking_capped(
                    &mut self.stderr,
                    &mut self.stderr_buf,
                    MAX_STDERR_BYTES,
                    None,
                ) {
                    Ok(true) => {}
                    Ok(false) => stderr_eof = true,
                    Err(_) => stderr_eof = true,
                }
            }
        }
    }

    fn kill_hard(&mut self) {
        if self.exited {
            return;
        }
        let _ = self.stdin.take();
        let _ = kill_pgroup_and_reap(&mut self.child);
        self.exited = true;
    }
}

impl Drop for ClientAdapterProc {
    fn drop(&mut self) {
        self.kill_hard();
    }
}

struct PoolState {
    active_ops: usize,
    shutting_down: bool,
}

pub struct ClientWorkerPool {
    slots: Vec<Mutex<Option<ClientAdapterProc>>>,
    state: Mutex<PoolState>,
    idle_cv: Condvar,
}

impl ClientWorkerPool {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(CLIENT_WORKER_SLOTS);
        for _ in 0..CLIENT_WORKER_SLOTS {
            slots.push(Mutex::new(None));
        }
        Self {
            slots,
            state: Mutex::new(PoolState {
                active_ops: 0,
                shutting_down: false,
            }),
            idle_cv: Condvar::new(),
        }
    }

    pub fn try_acquire_slot(self: &Arc<Self>) -> Option<ActiveOpGuard> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.shutting_down || st.active_ops >= MAX_ACTIVE_CLIENT_OPS {
            return None;
        }
        st.active_ops += 1;
        Some(ActiveOpGuard(Arc::clone(self)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &self,
        worker_id: u8,
        adapter: &str,
        op_json: &str,
        timeout: Duration,
        data_dir: &Path,
        data2_mounted: bool,
        node_id: Option<u8>,
    ) -> GuestResponse {
        if adapter == "@http" {
            return execute_http_op(op_json, timeout);
        }
        let slot_idx = (worker_id as usize) % CLIENT_WORKER_SLOTS;
        let mut guard = self.slots[slot_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let needs_spawn = match guard.as_ref() {
            Some(proc) => proc.exited || proc.adapter != adapter,
            None => true,
        };
        if needs_spawn {
            *guard = None;
            match ClientAdapterProc::spawn(adapter, data_dir, data2_mounted, node_id) {
                Ok(proc) => *guard = Some(proc),
                Err(e) => {
                    return GuestResponse::ClientOpResult {
                        ok: false,
                        timed_out: false,
                        result_json: String::new(),
                        error: Some(e),
                    };
                }
            }
        }
        let proc = guard.as_mut().unwrap();
        match proc.call(op_json, timeout) {
            Ok(line) => GuestResponse::ClientOpResult {
                ok: true,
                timed_out: false,
                result_json: line,
                error: None,
            },
            Err((timed_out, err)) => {
                *guard = None;
                GuestResponse::ClientOpResult {
                    ok: false,
                    timed_out,
                    result_json: String::new(),
                    error: Some(err),
                }
            }
        }
    }

    /// Block new `ClientOp` dispatch, wait (up to 3s) for in-flight ops to finish,
    /// then drop all persistent client adapter workers cleanly.
    /// If `permanent == false`, re-opens dispatch afterward (used when switching DB sessions).
    pub fn shutdown_all(&self, permanent: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.shutting_down = true;
        let deadline = Instant::now() + Duration::from_secs(3);
        while st.active_ops > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (next_st, _) = self
                .idle_cv
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next_st;
        }
        drop(st);

        for slot in &self.slots {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }

        if !permanent {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.shutting_down = false;
        }
    }
}

pub struct ActiveOpGuard(Arc<ClientWorkerPool>);

impl Drop for ActiveOpGuard {
    fn drop(&mut self) {
        let mut st = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_ops = st.active_ops.saturating_sub(1);
        if st.active_ops == 0 {
            self.0.idle_cv.notify_all();
        }
    }
}
