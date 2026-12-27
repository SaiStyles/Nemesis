//! Guest-side Antithesis-style property assertions sink & `nemesis.props` virtio-serial forwarder.
//!
//! Creates `/run/nemesis/props.jsonl` (`0o666` in RAM tmpfs, never under `/mnt/data`, bind-mounted RW
//! into every OCI container). When `--props /dev/vport*` is attached, a background thread running in
//! `/sys/fs/cgroup/agent/` watches `props.jsonl` via `inotify(IN_MODIFY)` + 25ms fallback poll and
//! forwards complete JSONL lines straight to the host over `nemesis.props`.
//!
//! Safety invariants:
//! - Hard cap of 16,384 lines / 4 MiB per VM boot (overflow increments `dropped`, fail-closed `Inconclusive`).
//! - Detects file truncation (`st_size < offset`) -> sets `truncated = true`, increments `dropped`, resets offset.

use nemesis_protocol::GuestResponse;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const RUN_NEMESIS_DIR: &str = "/run/nemesis";
pub const PROPS_FILE_PATH: &str = "/run/nemesis/props.jsonl";
pub const MAX_PROP_LINES_PER_BOOT: usize = 16_384;
pub const MAX_PROP_BYTES_PER_BOOT: usize = 4 * 1024 * 1024;
const MAX_SINGLE_PROP_LINE_BYTES: usize = 8192;

struct PropsInner {
    offset: u64,
    partial: Vec<u8>,
    buffered_lines: Vec<String>,
    total_lines_seen: usize,
    total_bytes_seen: usize,
    dropped: u64,
    truncated: bool,
}

impl PropsInner {
    fn new() -> Self {
        Self {
            offset: 0,
            partial: Vec::new(),
            buffered_lines: Vec::new(),
            total_lines_seen: 0,
            total_bytes_seen: 0,
            dropped: 0,
            truncated: false,
        }
    }
}

pub struct PropsForwarder {
    inner: Arc<Mutex<PropsInner>>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    port_ready: bool,
}

impl PropsForwarder {
    /// Ensure `/run/nemesis` (`0o1777`) and `/run/nemesis/props.jsonl` (`0o666`) exist and start
    /// the optional `nemesis.props` virtio-serial forwarder thread.
    pub fn start(props_dev: Option<PathBuf>) -> Self {
        ensure_run_nemesis_props_file();
        let inner = Arc::new(Mutex::new(PropsInner::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let Some(dev_path) = props_dev else {
            return Self {
                inner,
                stop_flag,
                worker: None,
                port_ready: false,
            };
        };

        let port_file = match OpenOptions::new().write(true).open(&dev_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "nemesis-guest-agent: failed opening props port {}: {e}",
                    dev_path.display()
                );
                return Self {
                    inner,
                    stop_flag,
                    worker: None,
                    port_ready: false,
                };
            }
        };

        let inner_bg = Arc::clone(&inner);
        let stop_bg = Arc::clone(&stop_flag);
        let handle = thread::Builder::new()
            .name("props-forwarder".to_string())
            .spawn(move || {
                run_forwarder_loop(port_file, inner_bg, stop_bg);
            })
            .ok();

        let port_ready = handle.is_some();
        Self {
            inner,
            stop_flag,
            worker: handle,
            port_ready,
        }
    }

    pub fn is_port_ready(&self) -> bool {
        self.port_ready
    }

    /// Synchronously read any newly appended lines from `/run/nemesis/props.jsonl` and return
    /// buffered lines (used both when `--props` is unattached and for final flush before snapshot/stop).
    pub fn drain(&self, reset: bool) -> GuestResponse {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let newly_read = poll_props_file_locked(&mut g);
        g.buffered_lines.extend(newly_read);

        let lines = std::mem::take(&mut g.buffered_lines);
        let dropped = g.dropped;
        let truncated = g.truncated;
        if reset {
            g.dropped = 0;
            g.truncated = false;
            g.total_lines_seen = 0;
            g.total_bytes_seen = 0;
            g.partial.clear();
            let _ = fs::write(PROPS_FILE_PATH, b"");
            chmod_raw(PROPS_FILE_PATH, 0o666);
            g.offset = 0;
        }
        GuestResponse::PropertiesBatch {
            ok: true,
            lines,
            dropped,
            truncated,
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PropsForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn ensure_run_nemesis_props_file() {
    let _ = fs::create_dir_all(RUN_NEMESIS_DIR);
    chmod_raw(RUN_NEMESIS_DIR, 0o1777);
    if !Path::new(PROPS_FILE_PATH).exists() {
        let _ = fs::write(PROPS_FILE_PATH, b"");
    }
    chmod_raw(PROPS_FILE_PATH, 0o666);
}

fn chmod_raw(path: &str, mode: u32) {
    if let Ok(c) = CString::new(path.as_bytes()) {
        unsafe {
            libc::chmod(c.as_ptr(), mode as libc::mode_t);
        }
    }
}

fn poll_props_file_locked(state: &mut PropsInner) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(mut f) = File::open(PROPS_FILE_PATH) else {
        return out;
    };
    let Ok(meta) = f.metadata() else {
        return out;
    };
    let size = meta.size();
    if size < state.offset {
        // File was truncated externally -> flag fail-closed dropped/truncated!
        state.truncated = true;
        state.dropped = state.dropped.saturating_add(1);
        state.offset = 0;
        state.partial.clear();
    }
    if size == state.offset {
        return out;
    }
    if f.seek(SeekFrom::Start(state.offset)).is_err() {
        return out;
    }
    let mut chunk = vec![0u8; 64 * 1024];
    let mut read_budget = MAX_PROP_BYTES_PER_BOOT;
    while state.offset < size && read_budget > 0 {
        let want = (size - state.offset)
            .min(chunk.len() as u64)
            .min(read_budget as u64) as usize;
        let n = match f.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        state.offset = state.offset.saturating_add(n as u64);
        read_budget = read_budget.saturating_sub(n);
        state.partial.extend_from_slice(&chunk[..n]);

        while let Some(pos) = state.partial.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = state.partial.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&raw[..raw.len().saturating_sub(1)])
                .trim()
                .to_string();
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_SINGLE_PROP_LINE_BYTES
                || state.total_lines_seen >= MAX_PROP_LINES_PER_BOOT
                || state.total_bytes_seen.saturating_add(line.len() + 1) > MAX_PROP_BYTES_PER_BOOT
            {
                state.dropped = state.dropped.saturating_add(1);
                continue;
            }
            state.total_lines_seen += 1;
            state.total_bytes_seen += line.len() + 1;
            out.push(line);
        }

        if state.partial.len() > MAX_SINGLE_PROP_LINE_BYTES {
            state.partial.clear();
            state.dropped = state.dropped.saturating_add(1);
        }
    }
    out
}

fn requeue_unsent_lines(inner: &Arc<Mutex<PropsInner>>, unsent: Vec<String>) {
    if unsent.is_empty() {
        return;
    }
    let mut g = inner.lock().unwrap_or_else(|p| p.into_inner());
    for line in unsent {
        if g.buffered_lines.len() >= MAX_PROP_LINES_PER_BOOT {
            g.dropped = g.dropped.saturating_add(1);
        } else {
            g.buffered_lines.push(line);
        }
    }
}

fn run_forwarder_loop(
    mut port_file: File,
    inner: Arc<Mutex<PropsInner>>,
    stop_flag: Arc<AtomicBool>,
) {
    let ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if ifd >= 0 {
        if let Ok(cp) = CString::new(PROPS_FILE_PATH.as_bytes()) {
            let _ = unsafe {
                libc::inotify_add_watch(
                    ifd,
                    cp.as_ptr(),
                    libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE,
                )
            };
        }
    }

    let mut drain_buf = [0u8; 512];
    while !stop_flag.load(Ordering::Acquire) {
        let lines = {
            let mut g = inner.lock().unwrap_or_else(|p| p.into_inner());
            let mut batch = std::mem::take(&mut g.buffered_lines);
            batch.extend(poll_props_file_locked(&mut g));
            batch
        };
        let mut iter = lines.into_iter();
        let mut write_failed = false;
        while let Some(line) = iter.next() {
            let mut wire = line.as_bytes().to_vec();
            wire.push(b'\n');
            if port_file.write_all(&wire).is_err() {
                let mut unsent = vec![line];
                unsent.extend(iter);
                requeue_unsent_lines(&inner, unsent);
                write_failed = true;
                break;
            }
        }
        if !write_failed {
            let _ = port_file.flush();
        }

        if ifd >= 0 {
            let mut pfd = libc::pollfd {
                fd: ifd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 25) };
            if rc > 0 {
                while unsafe {
                    libc::read(
                        ifd,
                        drain_buf.as_mut_ptr() as *mut libc::c_void,
                        drain_buf.len(),
                    )
                } > 0
                {}
            }
        } else {
            thread::sleep(Duration::from_millis(25));
        }
    }

    // Final flush on shutdown.
    let tail_lines = {
        let mut g = inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut batch = std::mem::take(&mut g.buffered_lines);
        batch.extend(poll_props_file_locked(&mut g));
        batch
    };
    let mut iter = tail_lines.into_iter();
    while let Some(line) = iter.next() {
        let mut wire = line.as_bytes().to_vec();
        wire.push(b'\n');
        if port_file.write_all(&wire).is_err() {
            let mut unsent = vec![line];
            unsent.extend(iter);
            requeue_unsent_lines(&inner, unsent);
            break;
        }
    }
    let _ = port_file.flush();
    if ifd >= 0 {
        unsafe {
            libc::close(ifd);
        }
    }
}
