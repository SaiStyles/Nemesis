//! Guest-side Linux cgroup v2 target isolation and fault injection (`nemesis-guest-agent`).
//!
//! Layout created by `/init`:
//!   /sys/fs/cgroup/agent/          -> nemesis-guest-agent + --container-supervisor (oom_score_adj=-1000)
//!   /sys/fs/cgroup/target/         -> subtree_control="+cpu +memory +pids", NEVER holds PIDs directly
//!   /sys/fs/cgroup/target/<name>/  -> ManagedService, ManagedContainer (mini_init -500, app 0), packs
//!
//! Zero host sudo, zero extra virtio-mmio slots, zero kernel modules.

use nemesis_protocol::GuestResponse;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub const CGROUP_TARGET_ROOT: &str = "/sys/fs/cgroup/target";

static FREEZE_GEN: AtomicU64 = AtomicU64::new(1);
static ACTIVE_FREEZE_GENS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

/// Returns true iff cgroup v2 is mounted and `/sys/fs/cgroup/target` has active controllers.
pub fn cgroup2_ready() -> bool {
    let target_dir = Path::new(CGROUP_TARGET_ROOT);
    if !target_dir.is_dir() {
        return false;
    }
    let sc = target_dir.join("cgroup.subtree_control");
    match fs::read_to_string(&sc) {
        Ok(s) => s.contains("cpu") && s.contains("memory"),
        Err(_) => false,
    }
}

/// Returns true iff Linux PSI (`psi=1` kernel cmdline) is active on cgroup v2.
pub fn psi_enabled() -> bool {
    Path::new("/proc/pressure/memory").is_file()
        || Path::new("/sys/fs/cgroup/target/memory.pressure").is_file()
}

pub fn sanitize_cgroup_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 48 {
            break;
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "default".to_string()
    } else {
        out
    }
}

/// Create (or reuse) `/sys/fs/cgroup/target/<name>` and return its path.
pub fn ensure_target_cgroup(name: &str) -> Result<PathBuf, String> {
    if !Path::new(CGROUP_TARGET_ROOT).is_dir() {
        return Err("cgroup v2 target root /sys/fs/cgroup/target is not mounted".to_string());
    }
    let safe = sanitize_cgroup_name(name);
    let path = Path::new(CGROUP_TARGET_ROOT).join(&safe);
    fs::create_dir_all(&path)
        .map_err(|e| format!("failed creating target cgroup {}: {e}", path.display()))?;
    Ok(path)
}

/// Atomically kill every remaining process inside `cgroup_dir` (`cgroup.kill` on Linux >= 5.14)
/// and wait up to `timeout` for `cgroup.procs` to drain empty so subsequent `rmdir` and `umount`
/// never race `EBUSY`.
pub fn kill_and_drain_target_cgroup(cgroup_dir: &Path, timeout: Duration) {
    let kill_file = cgroup_dir.join("cgroup.kill");
    let _ = fs::write(&kill_file, b"1\n");
    let procs_file = cgroup_dir.join("cgroup.procs");
    let deadline = Instant::now() + timeout;
    loop {
        match fs::read_to_string(&procs_file) {
            Ok(s) if s.trim().is_empty() => break,
            Ok(s) => {
                for line in s.lines() {
                    if let Ok(pid) = line.trim().parse::<libc::pid_t>() {
                        if pid > 0 {
                            unsafe {
                                libc::kill(pid, libc::SIGKILL);
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Move `pid` into `cgroup_dir/cgroup.procs`.
pub fn move_pid_to_cgroup(cgroup_dir: &Path, pid: u32) -> Result<(), String> {
    let procs = cgroup_dir.join("cgroup.procs");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&procs)
        .map_err(|e| format!("open {} failed: {e}", procs.display()))?;
    write!(f, "{pid}").map_err(|e| format!("write pid {pid} to {} failed: {e}", procs.display()))?;
    Ok(())
}

/// Async-signal-safe helper callable inside `pre_exec` or post-`fork` to move the calling
/// process (`"0\n"`) into `cgroup_procs_cstr` BEFORE `execve()`, guaranteeing every page
/// allocated by the target is charged to the target cgroup (never leaked to `agent/`).
pub unsafe fn enter_self_cgroup_raw(cgroup_procs_cstr: &[u8]) {
    let fd = libc::open(
        cgroup_procs_cstr.as_ptr() as *const libc::c_char,
        libc::O_WRONLY | libc::O_CLOEXEC,
    );
    if fd >= 0 {
        let _ = libc::write(fd, b"0\n".as_ptr() as *const libc::c_void, 2);
        libc::close(fd);
    }
}

/// Async-signal-safe helper callable inside `pre_exec` or post-`fork` to reset `oom_score_adj`
/// back to `0` (or `-500` for `mini_init`) so children do NOT inherit guest-agent's `-1000`.
pub unsafe fn set_self_oom_score_adj_raw(score_ascii: &[u8]) {
    let path = c"/proc/self/oom_score_adj";
    let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
    if fd >= 0 {
        let _ = libc::write(
            fd,
            score_ascii.as_ptr() as *const libc::c_void,
            score_ascii.len(),
        );
        libc::close(fd);
    }
}

/// Resolve target cgroup directories: either a single named child or all child cgroups under `/sys/fs/cgroup/target`.
fn resolve_target_cgroups(target: Option<&str>) -> Result<Vec<PathBuf>, String> {
    let root = Path::new(CGROUP_TARGET_ROOT);
    if !root.is_dir() {
        return Err("cgroup v2 is not mounted at /sys/fs/cgroup/target".to_string());
    }
    if let Some(name) = target {
        let safe = sanitize_cgroup_name(name);
        let exact = root.join(&safe);
        if exact.is_dir() {
            return Ok(vec![exact]);
        }
        // Also try common prefixes (`ctr-<name>`, `svc-<name>`).
        for prefix in ["ctr-", "svc-"] {
            let cand = root.join(format!("{prefix}{safe}"));
            if cand.is_dir() {
                return Ok(vec![cand]);
            }
        }
        return Err(format!("target cgroup {name:?} not found under {CGROUP_TARGET_ROOT}"));
    }
    let mut dirs = Vec::new();
    let entries = fs::read_dir(root)
        .map_err(|e| format!("read_dir({CGROUP_TARGET_ROOT}) failed: {e}"))?;
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            dirs.push(p);
        }
    }
    dirs.sort();
    if dirs.is_empty() {
        return Err("no active target cgroups found under /sys/fs/cgroup/target".to_string());
    }
    Ok(dirs)
}

fn read_cgroup_events_field(dir: &Path, file: &str, key: &str) -> u64 {
    let Ok(text) = fs::read_to_string(dir.join(file)) else {
        return 0;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key) {
            if let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) {
                return v;
            }
        }
    }
    0
}

fn read_psi_some_total_us(dir: &Path) -> u64 {
    let Ok(text) = fs::read_to_string(dir.join("memory.pressure")) else {
        return 0;
    };
    for line in text.lines() {
        if line.starts_with("some ") {
            for tok in line.split_whitespace() {
                if let Some(val) = tok.strip_prefix("total=") {
                    if let Ok(us) = val.parse::<u64>() {
                        return us;
                    }
                }
            }
        }
    }
    0
}

fn write_cgroup_file(dir: &Path, name: &str, val: &str) -> Result<(), String> {
    let p = dir.join(name);
    fs::write(&p, val).map_err(|e| format!("write {}={:?} failed: {e}", p.display(), val.trim()))
}

/// Atomically freeze or thaw target cgroup(s) via `cgroup.freeze` (zero signals, zero EINTR).
pub fn handle_process_freeze(
    target: Option<&str>,
    frozen: bool,
    max_duration_ms: u64,
) -> GuestResponse {
    let dirs = match resolve_target_cgroups(target) {
        Ok(d) => d,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };

    let val = if frozen { "1" } else { "0" };
    let mut all_verified = true;
    let joined_paths: Vec<String> = dirs.iter().map(|d| d.to_string_lossy().into_owned()).collect();

    for dir in &dirs {
        let dir_key = dir.to_string_lossy().into_owned();
        if let Err(error) = write_cgroup_file(dir, "cgroup.freeze", val) {
            return GuestResponse::Error { ok: false, error };
        }
        let gen = FREEZE_GEN.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = ACTIVE_FREEZE_GENS.lock().unwrap_or_else(|p| p.into_inner());
            if frozen {
                map.insert(dir_key.clone(), gen);
            } else {
                map.remove(&dir_key);
            }
        }

        // Poll `cgroup.events` until `frozen == 1` (or `0`) up to 500ms.
        let want = u64::from(frozen);
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut verified = false;
        while Instant::now() < deadline {
            if read_cgroup_events_field(dir, "cgroup.events", "frozen") == want {
                verified = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        all_verified &= verified;

        // Safety watchdog: auto-thaw after `max_duration_ms` unless explicitly thawed or superseded.
        if frozen && max_duration_ms > 0 {
            let cap_ms = max_duration_ms.clamp(50, 120_000);
            let wd_dir = dir.clone();
            let wd_key = dir_key;
            let _ = thread::Builder::new()
                .name("cgroup-thaw-wd".to_string())
                .spawn(move || {
                    thread::sleep(Duration::from_millis(cap_ms));
                    let should_thaw = {
                        let mut map = ACTIVE_FREEZE_GENS.lock().unwrap_or_else(|p| p.into_inner());
                        if map.get(&wd_key) == Some(&gen) {
                            map.remove(&wd_key);
                            true
                        } else {
                            false
                        }
                    };
                    if should_thaw {
                        let _ = write_cgroup_file(&wd_dir, "cgroup.freeze", "0");
                    }
                });
        }
    }

    GuestResponse::CgroupControlResult {
        ok: true,
        frozen_verified: all_verified,
        cgroup_path: joined_paths.join(","),
    }
}

/// Throttle or restore CPU quota (`cpu.max`) on target cgroup(s).
pub fn handle_cpu_throttle(
    target: Option<&str>,
    quota_pct: Option<u8>,
    period_us: u32,
) -> GuestResponse {
    let dirs = match resolve_target_cgroups(target) {
        Ok(d) => d,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };
    let period = period_us.clamp(10_000, 1_000_000) as u64;
    let spec = match quota_pct {
        Some(pct) => {
            let pct_clamped = pct.clamp(1, 100) as u64;
            let quota = ((period * pct_clamped) / 100).max(1_000);
            format!("{quota} {period}")
        }
        None => format!("max {period}"),
    };
    let mut paths = Vec::with_capacity(dirs.len());
    for dir in &dirs {
        if let Err(error) = write_cgroup_file(dir, "cpu.max", &spec) {
            return GuestResponse::Error { ok: false, error };
        }
        paths.push(dir.to_string_lossy().into_owned());
    }
    GuestResponse::CgroupControlResult {
        ok: true,
        frozen_verified: false,
        cgroup_path: paths.join(","),
    }
}

/// Read aggregated memory stats for target cgroup(s), computing unreclaimable memory strictly from
/// `memory.stat` (`anon + shmem + slab_unreclaimable + pagetables`) rather than raw `memory.current`.
pub fn collect_memory_stats(
    dirs: &[PathBuf],
    applied_high: Option<u64>,
    applied_max: Option<u64>,
) -> GuestResponse {
    let mut current_bytes = 0u64;
    let mut unreclaimable_bytes = 0u64;
    let mut file_cache_bytes = 0u64;
    let mut peak_bytes = 0u64;
    let mut oom_events = 0u64;
    let mut oom_kill_events = 0u64;
    let mut high_events = 0u64;
    let mut psi_some_total_us = 0u64;
    let mut paths = Vec::with_capacity(dirs.len());

    for dir in dirs {
        paths.push(dir.to_string_lossy().into_owned());
        current_bytes = current_bytes.saturating_add(
            fs::read_to_string(dir.join("memory.current"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0),
        );
        peak_bytes = peak_bytes.saturating_add(
            fs::read_to_string(dir.join("memory.peak"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0),
        );
        let anon = read_cgroup_events_field(dir, "memory.stat", "anon");
        let shmem = read_cgroup_events_field(dir, "memory.stat", "shmem");
        let slab_unrec = read_cgroup_events_field(dir, "memory.stat", "slab_unreclaimable");
        let pagetables = read_cgroup_events_field(dir, "memory.stat", "pagetables");
        let file = read_cgroup_events_field(dir, "memory.stat", "file");
        unreclaimable_bytes = unreclaimable_bytes
            .saturating_add(anon)
            .saturating_add(shmem)
            .saturating_add(slab_unrec)
            .saturating_add(pagetables);
        file_cache_bytes = file_cache_bytes.saturating_add(file);

        oom_events = oom_events.saturating_add(read_cgroup_events_field(dir, "memory.events", "oom"));
        oom_kill_events =
            oom_kill_events.saturating_add(read_cgroup_events_field(dir, "memory.events", "oom_kill"));
        high_events =
            high_events.saturating_add(read_cgroup_events_field(dir, "memory.events", "high"));
        psi_some_total_us = psi_some_total_us.saturating_add(read_psi_some_total_us(dir));
    }

    GuestResponse::MemoryState {
        ok: true,
        cgroup_path: paths.join(","),
        current_bytes,
        unreclaimable_bytes,
        file_cache_bytes,
        peak_bytes,
        oom_events,
        oom_kill_events,
        high_events,
        psi_some_total_us,
        applied_high_bytes: applied_high,
        applied_max_bytes: applied_max,
    }
}

pub fn handle_memory_stats(target: Option<&str>) -> GuestResponse {
    match resolve_target_cgroups(target) {
        Ok(dirs) => collect_memory_stats(&dirs, None, None),
        Err(error) => GuestResponse::Error { ok: false, error },
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_memory_limit(
    target: Option<&str>,
    high_bytes: Option<u64>,
    max_bytes: Option<u64>,
    relative_unreclaimable_pct: Option<u8>,
    headroom_bytes: Option<u64>,
    oom_group: bool,
    clear: bool,
) -> GuestResponse {
    let dirs = match resolve_target_cgroups(target) {
        Ok(d) => d,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };

    if clear {
        for dir in &dirs {
            let _ = write_cgroup_file(dir, "memory.high", "max");
            let _ = write_cgroup_file(dir, "memory.max", "max");
            let _ = write_cgroup_file(dir, "memory.oom.group", "0");
        }
        return collect_memory_stats(&dirs, None, None);
    }

    let mut last_high = None;
    let mut last_max = None;
    for dir in &dirs {
        let anon = read_cgroup_events_field(dir, "memory.stat", "anon");
        let shmem = read_cgroup_events_field(dir, "memory.stat", "shmem");
        let slab_unrec = read_cgroup_events_field(dir, "memory.stat", "slab_unreclaimable");
        let pagetables = read_cgroup_events_field(dir, "memory.stat", "pagetables");
        let unrec = anon
            .saturating_add(shmem)
            .saturating_add(slab_unrec)
            .saturating_add(pagetables)
            .max(4 * 1024 * 1024);

        let computed_high = high_bytes.or_else(|| {
            relative_unreclaimable_pct.map(|pct| {
                let p = pct.clamp(10, 200) as u64;
                ((unrec.saturating_mul(p)) / 100).max(2 * 1024 * 1024)
            })
        });
        let computed_max = max_bytes.or_else(|| {
            headroom_bytes.map(|h| unrec.saturating_add(h).max(2 * 1024 * 1024))
        });

        let _ = write_cgroup_file(dir, "memory.oom.group", if oom_group { "1" } else { "0" });
        if let Some(h) = computed_high {
            let aligned = (h / 4096).max(1) * 4096;
            if let Err(error) = write_cgroup_file(dir, "memory.high", &aligned.to_string()) {
                return GuestResponse::Error { ok: false, error };
            }
            last_high = Some(aligned);
        }
        if let Some(m) = computed_max {
            let aligned = (m / 4096).max(1) * 4096;
            if let Err(error) = write_cgroup_file(dir, "memory.max", &aligned.to_string()) {
                return GuestResponse::Error { ok: false, error };
            }
            last_max = Some(aligned);
        }
    }

    collect_memory_stats(&dirs, last_high, last_max)
}

/// Unfreeze and clear CPU/memory limits and any active `SCHED_IDLE` jitter on a single cgroup
/// (called before `SIGTERM` in `stop_graceful`).
pub fn reset_cgroup(dir: &Path) {
    let key = dir.to_string_lossy().into_owned();
    {
        let mut map = ACTIVE_FREEZE_GENS.lock().unwrap_or_else(|p| p.into_inner());
        map.remove(&key);
    }
    restore_jitter_for_cgroup(&key);
    let _ = write_cgroup_file(dir, "cgroup.freeze", "0");
    let _ = write_cgroup_file(dir, "cpu.max", "max 100000");
    let _ = write_cgroup_file(dir, "memory.high", "max");
    let _ = write_cgroup_file(dir, "memory.max", "max");
    let _ = write_cgroup_file(dir, "memory.oom.group", "0");
}

/// Unfreeze and reset all target cgroups under `/sys/fs/cgroup/target`.
pub fn reset_all_targets() {
    restore_all_jitter();
    if let Ok(dirs) = resolve_target_cgroups(None) {
        for dir in &dirs {
            reset_cgroup(dir);
        }
    }
}

/// Remove an empty target cgroup directory after its service/container exits.
pub fn remove_target_cgroup(dir: &Path) {
    reset_cgroup(dir);
    let _ = fs::remove_dir(dir);
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KernelSchedParam {
    sched_priority: libc::c_int,
}

#[derive(Clone)]
struct JitterEntry {
    cgroup_key: String,
    starttime: u64,
    orig_policy: libc::c_int,
    orig_prio: libc::c_int,
    deadline: Instant,
}

struct JitterState {
    entries: BTreeMap<libc::pid_t, JitterEntry>,
    worker_started: bool,
}

struct JitterController {
    mu: Mutex<JitterState>,
    cv: Condvar,
}

static JITTER_CTRL: OnceLock<JitterController> = OnceLock::new();

fn jitter_ctrl() -> &'static JitterController {
    JITTER_CTRL.get_or_init(|| JitterController {
        mu: Mutex::new(JitterState {
            entries: BTreeMap::new(),
            worker_started: false,
        }),
        cv: Condvar::new(),
    })
}

/// Read Linux `/proc/{tid}/stat` field 22 (`starttime`) for PID/TID recycling protection.
fn read_tid_starttime(tid: libc::pid_t) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{tid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    // Field 3 (`state`) is index 0 after `) `, so field 22 (`starttime`) is index 19.
    raw[rparen + 1..]
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
}

/// Verify `tid` still lives inside `/sys/fs/cgroup/target/...` (never `/sys/fs/cgroup/agent`).
fn tid_in_target_cgroup(tid: libc::pid_t, expected_cgroup_suffix: Option<&str>) -> bool {
    let Ok(raw) = fs::read_to_string(format!("/proc/{tid}/cgroup")) else {
        return false;
    };
    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let p = path.trim();
            if p.starts_with("/target/") {
                if let Some(want) = expected_cgroup_suffix {
                    return p == want;
                }
                return true;
            }
        }
    }
    false
}

fn cgroup_dir_to_proc_suffix(cgroup_key: &str) -> Option<&str> {
    cgroup_key.strip_prefix("/sys/fs/cgroup")
}

fn restore_single_tid(tid: libc::pid_t, entry: &JitterEntry) {
    // Re-verify TID identity (starttime + target cgroup) so a recycled PID/agent thread
    // is NEVER touched!
    if read_tid_starttime(tid) != Some(entry.starttime) {
        return;
    }
    if !tid_in_target_cgroup(tid, cgroup_dir_to_proc_suffix(&entry.cgroup_key)) {
        return;
    }
    let param = KernelSchedParam {
        sched_priority: entry.orig_prio,
    };
    unsafe {
        let _ = libc::syscall(
            libc::SYS_sched_setscheduler,
            tid as libc::c_long,
            entry.orig_policy as libc::c_long,
            &param as *const KernelSchedParam,
        );
    }
}

fn restore_jitter_for_cgroup(cgroup_key: &str) {
    let Some(ctrl) = JITTER_CTRL.get() else {
        return;
    };
    let to_restore: Vec<(libc::pid_t, JitterEntry)> = {
        let mut st = ctrl.mu.lock().unwrap_or_else(|p| p.into_inner());
        let tids: Vec<libc::pid_t> = st
            .entries
            .iter()
            .filter(|(_, e)| e.cgroup_key == cgroup_key)
            .map(|(&tid, _)| tid)
            .collect();
        tids.into_iter()
            .filter_map(|t| st.entries.remove(&t).map(|e| (t, e)))
            .collect()
    };
    for (tid, entry) in to_restore {
        restore_single_tid(tid, &entry);
    }
}

fn restore_all_jitter() {
    let Some(ctrl) = JITTER_CTRL.get() else {
        return;
    };
    let to_restore: Vec<(libc::pid_t, JitterEntry)> = {
        let mut st = ctrl.mu.lock().unwrap_or_else(|p| p.into_inner());
        let drained: Vec<_> = st.entries.iter().map(|(&k, v)| (k, v.clone())).collect();
        st.entries.clear();
        drained
    };
    for (tid, entry) in to_restore {
        restore_single_tid(tid, &entry);
    }
}

fn ensure_jitter_watchdog_started(ctrl: &'static JitterController) -> Result<(), String> {
    let mut st = ctrl.mu.lock().unwrap_or_else(|p| p.into_inner());
    if st.worker_started {
        return Ok(());
    }
    thread::Builder::new()
        .name("sched-jitter-wd".to_string())
        .spawn(move || loop {
            let mut expired: Vec<(libc::pid_t, JitterEntry)> = Vec::new();
            {
                let mut st = ctrl.mu.lock().unwrap_or_else(|p| p.into_inner());
                loop {
                    let now = Instant::now();
                    let next_deadline = st.entries.values().map(|e| e.deadline).min();
                    match next_deadline {
                        None => {
                            st = ctrl.cv.wait(st).unwrap_or_else(|p| p.into_inner());
                        }
                        Some(dl) if dl <= now => {
                            let due: Vec<libc::pid_t> = st
                                .entries
                                .iter()
                                .filter(|(_, e)| e.deadline <= now)
                                .map(|(&t, _)| t)
                                .collect();
                            for t in due {
                                if let Some(e) = st.entries.remove(&t) {
                                    expired.push((t, e));
                                }
                            }
                            break;
                        }
                        Some(dl) => {
                            let wait_dur = dl.saturating_duration_since(now);
                            let (new_st, _) = ctrl
                                .cv
                                .wait_timeout(st, wait_dur)
                                .unwrap_or_else(|p| p.into_inner());
                            st = new_st;
                        }
                    }
                }
            }
            for (tid, entry) in expired {
                restore_single_tid(tid, &entry);
            }
        })
        .map_err(|e| format!("failed spawning sched-jitter watchdog thread: {e}"))?;
    st.worker_started = true;
    Ok(())
}

/// Temporarily demote a deterministic subset of target cgroup thread IDs to `SCHED_IDLE`
/// for `duration_ms` (clamped to `50..=5000ms`), tracked by a single Condvar-backed watchdog
/// with `/proc/{tid}/stat` `starttime` + cgroup recycling protection and original policy restore.
pub fn handle_process_jitter(target: Option<&str>, duration_ms: u64, seed: u64) -> GuestResponse {
    let dirs = match resolve_target_cgroups(target) {
        Ok(d) => d,
        Err(error) => return GuestResponse::Error { ok: false, error },
    };
    let my_pid = unsafe { libc::getpid() };
    let mut app_tids: Vec<(libc::pid_t, String)> = Vec::new();
    let mut fallback_tids: Vec<(libc::pid_t, String)> = Vec::new();
    for dir in &dirs {
        let dir_key = dir.to_string_lossy().into_owned();
        let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) else {
            continue;
        };
        for line in procs.lines() {
            let Ok(pid) = line.trim().parse::<libc::pid_t>() else {
                continue;
            };
            if pid <= 1 || pid == my_pid {
                continue;
            }
            let is_mini_init = fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                == Some(-500);
            let task_dir = format!("/proc/{pid}/task");
            let Ok(entries) = fs::read_dir(&task_dir) else {
                // Process already exited; never push dead/recyclable PIDs.
                continue;
            };
            for entry in entries.flatten() {
                if let Some(tid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<libc::pid_t>().ok())
                {
                    if tid > 1 && tid != my_pid {
                        if is_mini_init {
                            fallback_tids.push((tid, dir_key.clone()));
                        } else {
                            app_tids.push((tid, dir_key.clone()));
                        }
                    }
                }
            }
        }
    }
    let mut all_tids = if !app_tids.is_empty() {
        app_tids
    } else {
        fallback_tids
    };
    all_tids.sort_by_key(|(tid, _)| *tid);
    all_tids.dedup_by_key(|(tid, _)| *tid);
    if all_tids.is_empty() {
        return GuestResponse::ProcessJitterResult {
            ok: true,
            tids_perturbed: 0,
        };
    }

    let ctrl = jitter_ctrl();
    if let Err(error) = ensure_jitter_watchdog_started(ctrl) {
        return GuestResponse::Error { ok: false, error };
    }

    // Deterministic xorshift64 selection: perturb ~half of TIDs (at least 1, capped at 16).
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    if state == 0 {
        state = 1;
    }
    let want = (all_tids.len().div_ceil(2)).clamp(1, 16);
    let mut selected: Vec<(libc::pid_t, String)> = Vec::with_capacity(want);
    for _ in 0..want {
        if all_tids.is_empty() {
            break;
        }
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let idx = (state as usize) % all_tids.len();
        selected.push(all_tids.swap_remove(idx));
    }

    let cap_ms = duration_ms.clamp(50, 5_000);
    let deadline = Instant::now() + Duration::from_millis(cap_ms);
    let idle_param = KernelSchedParam { sched_priority: 0 };
    let mut newly_tracked: Vec<(libc::pid_t, JitterEntry)> = Vec::with_capacity(selected.len());

    // Capture existing original policies if a TID is already under an overlapping jitter window.
    let existing_orig: BTreeMap<libc::pid_t, (u64, libc::c_int, libc::c_int)> = {
        let st = ctrl.mu.lock().unwrap_or_else(|p| p.into_inner());
        st.entries
            .iter()
            .map(|(&t, e)| (t, (e.starttime, e.orig_policy, e.orig_prio)))
            .collect()
    };

    for (tid, cgroup_key) in selected {
        let Some(starttime) = read_tid_starttime(tid) else {
            continue;
        };
        if !tid_in_target_cgroup(tid, cgroup_dir_to_proc_suffix(&cgroup_key)) {
            continue;
        }
        let (orig_policy, orig_prio) = match existing_orig.get(&tid) {
            Some(&(st_prev, pol, prio)) if st_prev == starttime => (pol, prio),
            _ => {
                let pol = unsafe {
                    libc::syscall(libc::SYS_sched_getscheduler, tid as libc::c_long) as libc::c_int
                };
                if pol < 0 {
                    continue;
                }
                let mut cur_param = KernelSchedParam { sched_priority: 0 };
                let gp = unsafe {
                    libc::syscall(
                        libc::SYS_sched_getparam,
                        tid as libc::c_long,
                        &mut cur_param as *mut KernelSchedParam,
                    )
                };
                if gp != 0 {
                    continue;
                }
                (pol, cur_param.sched_priority)
            }
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_sched_setscheduler,
                tid as libc::c_long,
                libc::SCHED_IDLE as libc::c_long,
                &idle_param as *const KernelSchedParam,
            )
        };
        if rc == 0 {
            newly_tracked.push((
                tid,
                JitterEntry {
                    cgroup_key,
                    starttime,
                    orig_policy,
                    orig_prio,
                    deadline,
                },
            ));
        }
    }

    let count = newly_tracked.len();
    if count > 0 {
        let mut st = ctrl.mu.lock().unwrap_or_else(|p| p.into_inner());
        for (tid, entry) in newly_tracked {
            st.entries.insert(tid, entry);
        }
        ctrl.cv.notify_all();
    }

    GuestResponse::ProcessJitterResult {
        ok: true,
        tids_perturbed: count,
    }
}
