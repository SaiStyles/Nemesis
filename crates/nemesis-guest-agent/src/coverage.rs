//! Guest-side live coverage collection:
//! 1. SanCov shared-memory coverage reader (`/run/nemesis/cov.shm`, 64 KiB RAM tmpfs bitmap).
//! 2. Zero-recompile read-only eBPF `tracepoint/raw_syscalls/sys_exit` error-transition probe:
//!    records `(syscall_nr, positive_errno)` pairs from non-agent guest processes into a bounded
//!    1024-entry `BPF_MAP_TYPE_HASH` strictly for UCB1 coverage guidance (NEVER as an oracle -> 0 FP).

use nemesis_protocol::GuestResponse;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

pub const COV_SHM_PATH: &str = "/run/nemesis/cov.shm";
pub const COV_MAP_SIZE: usize = 65_536;

// Linux BPF & perf_event UAPI constants (arch-independent via `libc::SYS_*`).
const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_DELETE_ELEM: u32 = 3;
const BPF_MAP_GET_NEXT_KEY: u32 = 4;
const BPF_PROG_LOAD: u32 = 5;

const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;

const PERF_TYPE_TRACEPOINT: u32 = 2;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

const EBPF_MAX_ENTRIES: u32 = 1024;
const EBPF_MAX_DRAIN: usize = EBPF_MAX_ENTRIES as usize;

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u8,
    dst_src: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        #[cfg(target_endian = "little")]
        let dst_src = ((src & 0x0f) << 4) | (dst & 0x0f);
        #[cfg(target_endian = "big")]
        let dst_src = ((dst & 0x0f) << 4) | (src & 0x0f);
        Self {
            code,
            dst_src,
            off,
            imm,
        }
    }
}

#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    bp_addr: u64,
    bp_len: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    reserved_2: u16,
    aux_sample_size: u32,
    reserved_3: u32,
    sig_data: u64,
    config3: u64,
}

struct EbpfState {
    map_fd: libc::c_int,
    prog_fd: libc::c_int,
    /// Single global tracepoint perf_event fd (`PERF_EVENT_IOC_SET_BPF` attaches to the
    /// tracepoint-global `tp_event->prog_array` across ALL CPUs!).
    perf_fd: libc::c_int,
}

impl Drop for EbpfState {
    fn drop(&mut self) {
        if self.perf_fd >= 0 {
            unsafe { libc::close(self.perf_fd) };
            self.perf_fd = -1;
        }
        if self.prog_fd >= 0 {
            unsafe { libc::close(self.prog_fd) };
            self.prog_fd = -1;
        }
        if self.map_fd >= 0 {
            unsafe { libc::close(self.map_fd) };
            self.map_fd = -1;
        }
    }
}

static EBPF_STATE: Mutex<Option<EbpfState>> = Mutex::new(None);

fn bpf_syscall(cmd: u32, attr: &mut [u8; 160]) -> libc::c_int {
    unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            attr.as_mut_ptr() as libc::c_long,
            attr.len() as libc::c_long,
        ) as libc::c_int
    }
}

fn write_u32_ne(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_ne_bytes());
}

fn write_u64_ne(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_ne_bytes());
}

/// Parse `/sys/kernel/tracing/events/raw_syscalls/sys_exit/format` to verify exact offsets of
/// `long id` and `long ret` on the running guest kernel before loading any BPF bytecode.
fn parse_sys_exit_offsets(format_text: &str) -> Option<(i16, i16)> {
    let mut id_off: Option<i16> = None;
    let mut ret_off: Option<i16> = None;
    for line in format_text.lines() {
        let trimmed = line.trim();
        let is_id = trimmed.contains("field:long id;");
        let is_ret = trimmed.contains("field:long ret;");
        if !is_id && !is_ret {
            continue;
        }
        let mut parsed_off: Option<i16> = None;
        let mut parsed_size: Option<u32> = None;
        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some(rest) = p.strip_prefix("offset:") {
                parsed_off = rest.trim().parse::<i16>().ok();
            } else if let Some(rest) = p.strip_prefix("size:") {
                parsed_size = rest.trim().parse::<u32>().ok();
            }
        }
        if parsed_size == Some(8) {
            if is_id {
                id_off = parsed_off;
            } else if is_ret {
                ret_off = parsed_off;
            }
        }
    }
    Some((id_off?, ret_off?))
}

fn build_sys_exit_bpf_program(
    map_fd: libc::c_int,
    agent_pid: i32,
    id_off: i16,
    ret_off: i16,
) -> Vec<BpfInsn> {
    // Classic eBPF ISA opcodes:
    const LDX_MEM_DW: u8 = 0x79;
    const STX_MEM_W: u8 = 0x63;
    const STX_MEM_DW: u8 = 0x7b;
    const LD_IMM64: u8 = 0x18;
    const ALU64_ADD_K: u8 = 0x07;
    const ALU64_OR_X: u8 = 0x4f;
    const ALU64_LSH_K: u8 = 0x67;
    const ALU64_RSH_K: u8 = 0x77;
    const ALU64_NEG: u8 = 0x87;
    const ALU64_MOV_K: u8 = 0xb7;
    const ALU64_MOV_X: u8 = 0xbf;
    const JMP_JEQ_K: u8 = 0x15;
    const JMP_JNE_K: u8 = 0x55;
    const JMP_JGT_K: u8 = 0x25;
    const JMP_JSGE_K: u8 = 0x75;
    const JMP_CALL: u8 = 0x85;
    const JMP_EXIT: u8 = 0x95;
    const JMP_JSLT_K: u8 = 0xc5;

    let mut insns: Vec<BpfInsn> = Vec::with_capacity(36);
    let mut exit_jumps: Vec<usize> = Vec::new();

    // 0: r7 = *(s64 *)(r1 + ret_off)
    insns.push(BpfInsn::new(LDX_MEM_DW, 7, 1, ret_off, 0));
    // if r7 s>= 0 goto exit_0 (fast path: successful syscalls return in 2 insns)
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JSGE_K, 7, 0, 0, 0));
    // if r7 s< -4095 goto exit_0
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JSLT_K, 7, 0, 0, -4095));
    // r6 = *(s64 *)(r1 + id_off)
    insns.push(BpfInsn::new(LDX_MEM_DW, 6, 1, id_off, 0));
    // if r6 s< 0 goto exit_0
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JSLT_K, 6, 0, 0, 0));
    // if r6 s>= 1024 goto exit_0
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JSGE_K, 6, 0, 0, 1024));
    // r7 = -r7 (positive errno in 1..=4095)
    insns.push(BpfInsn::new(ALU64_NEG, 7, 0, 0, 0));
    // if r7 > 255 goto exit_0
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JGT_K, 7, 0, 0, 255));
    // call bpf_get_current_pid_tgid() -> r0 = (tgid << 32) | pid
    insns.push(BpfInsn::new(JMP_CALL, 0, 0, 0, 14));
    // r0 >>= 32 (tgid)
    insns.push(BpfInsn::new(ALU64_RSH_K, 0, 0, 0, 32));
    // ignore guest-agent and PID 1
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JEQ_K, 0, 0, 0, agent_pid));
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JEQ_K, 0, 0, 0, 1));

    // key = ((r6 as u32) << 16) | (r7 as u32) stored at *(u32 *)(r10 - 4)
    insns.push(BpfInsn::new(ALU64_LSH_K, 6, 0, 0, 16));
    insns.push(BpfInsn::new(ALU64_OR_X, 6, 7, 0, 0));
    insns.push(BpfInsn::new(STX_MEM_W, 10, 6, -4, 0));

    // Lookup first: if key is already present (`r0 != 0`), jump straight to `exit_0`
    // (zero redundant writes, zero SMP RMW races!).
    insns.push(BpfInsn::new(LD_IMM64, 1, 1, 0, map_fd));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(ALU64_MOV_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(ALU64_ADD_K, 2, 0, 0, -4));
    insns.push(BpfInsn::new(JMP_CALL, 0, 0, 0, 1)); // bpf_map_lookup_elem
    exit_jumps.push(insns.len());
    insns.push(BpfInsn::new(JMP_JNE_K, 0, 0, 0, 0));

    // Not yet seen: insert `1` via `bpf_map_update_elem(map, &key, &val, BPF_NOEXIST)`.
    insns.push(BpfInsn::new(ALU64_MOV_K, 1, 0, 0, 1));
    insns.push(BpfInsn::new(STX_MEM_DW, 10, 1, -16, 0));
    insns.push(BpfInsn::new(LD_IMM64, 1, 1, 0, map_fd));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(ALU64_MOV_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(ALU64_ADD_K, 2, 0, 0, -4));
    insns.push(BpfInsn::new(ALU64_MOV_X, 3, 10, 0, 0));
    insns.push(BpfInsn::new(ALU64_ADD_K, 3, 0, 0, -16));
    insns.push(BpfInsn::new(ALU64_MOV_K, 4, 0, 0, 1)); // BPF_NOEXIST
    insns.push(BpfInsn::new(JMP_CALL, 0, 0, 0, 2));

    // exit_0:
    let exit_idx = insns.len();
    for j in exit_jumps {
        insns[j].off = (exit_idx as isize - j as isize - 1) as i16;
    }
    insns.push(BpfInsn::new(ALU64_MOV_K, 0, 0, 0, 0));
    insns.push(BpfInsn::new(JMP_EXIT, 0, 0, 0, 0));
    insns
}

/// Best-effort initialization of the read-only eBPF `raw_syscalls/sys_exit` coverage probe.
/// Attaches ONE global tracepoint perf_event (`pid=-1, cpu=0, disabled=1`) so the kernel executes
/// the probe exactly ONCE per syscall exit across all vCPUs (matching libbpf).
pub fn init_ebpf_syscall_coverage() -> bool {
    let mut guard = EBPF_STATE.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_some() {
        return true;
    }

    let tp_dir = Path::new("/sys/kernel/tracing/events/raw_syscalls/sys_exit");
    let Ok(id_raw) = fs::read_to_string(tp_dir.join("id")) else {
        return false;
    };
    let Ok(tp_id) = id_raw.trim().parse::<u64>() else {
        return false;
    };
    let Ok(fmt_raw) = fs::read_to_string(tp_dir.join("format")) else {
        return false;
    };
    let Some((id_off, ret_off)) = parse_sys_exit_offsets(&fmt_raw) else {
        return false;
    };

    // 1. Create bounded 1024-entry BPF_MAP_TYPE_HASH (key=u32, val=u64).
    let mut map_attr = [0u8; 160];
    write_u32_ne(&mut map_attr, 0, BPF_MAP_TYPE_HASH);
    write_u32_ne(&mut map_attr, 4, 4);
    write_u32_ne(&mut map_attr, 8, 8);
    write_u32_ne(&mut map_attr, 12, EBPF_MAX_ENTRIES);
    let map_fd = bpf_syscall(BPF_MAP_CREATE, &mut map_attr);
    if map_fd < 0 {
        return false;
    }

    // 2. Load tiny verifier-checked tracepoint program.
    let agent_pid = unsafe { libc::getpid() };
    let insns = build_sys_exit_bpf_program(map_fd, agent_pid, id_off, ret_off);
    let license = b"Dual BSD/GPL\0";
    let mut prog_attr = [0u8; 160];
    write_u32_ne(&mut prog_attr, 0, BPF_PROG_TYPE_TRACEPOINT);
    write_u32_ne(&mut prog_attr, 4, insns.len() as u32);
    write_u64_ne(&mut prog_attr, 8, insns.as_ptr() as u64);
    write_u64_ne(&mut prog_attr, 16, license.as_ptr() as u64);
    let prog_fd = bpf_syscall(BPF_PROG_LOAD, &mut prog_attr);
    if prog_fd < 0 {
        unsafe { libc::close(map_fd) };
        return false;
    }

    // 3. Attach ONCE via perf_event_open(PERF_TYPE_TRACEPOINT, pid=-1, cpu=0, disabled=1).
    let mut pe: PerfEventAttr = unsafe { std::mem::zeroed() };
    pe.type_ = PERF_TYPE_TRACEPOINT;
    pe.size = std::mem::size_of::<PerfEventAttr>() as u32;
    pe.config = tp_id;
    pe.sample_period = 1;
    pe.flags = 1; // disabled = 1 until PERF_EVENT_IOC_SET_BPF completes
    pe.wakeup_events = 1;
    let perf_fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &pe as *const PerfEventAttr,
            -1i32 as libc::c_long,
            0i32 as libc::c_long,
            -1i32 as libc::c_long,
            PERF_FLAG_FD_CLOEXEC as libc::c_long,
        ) as libc::c_int
    };
    if perf_fd < 0 {
        unsafe {
            libc::close(prog_fd);
            libc::close(map_fd);
        }
        return false;
    }
    let rc_set = unsafe {
        libc::ioctl(
            perf_fd,
            PERF_EVENT_IOC_SET_BPF as libc::Ioctl,
            prog_fd as libc::c_ulong,
        )
    };
    if rc_set != 0 {
        unsafe {
            libc::close(perf_fd);
            libc::close(prog_fd);
            libc::close(map_fd);
        }
        return false;
    }
    let rc_en = unsafe {
        libc::ioctl(
            perf_fd,
            PERF_EVENT_IOC_ENABLE as libc::Ioctl,
            0 as libc::c_ulong,
        )
    };
    if rc_en != 0 {
        unsafe {
            libc::close(perf_fd);
            libc::close(prog_fd);
            libc::close(map_fd);
        }
        return false;
    }

    *guard = Some(EbpfState {
        map_fd,
        prog_fd,
        perf_fd,
    });
    true
}

pub fn shutdown_ebpf_syscall_coverage() {
    let mut guard = EBPF_STATE.lock().unwrap_or_else(|p| p.into_inner());
    *guard = None;
}

fn read_ebpf_syscall_errnos(reset: bool) -> Vec<(u32, i32)> {
    let guard = EBPF_STATE.lock().unwrap_or_else(|p| p.into_inner());
    let Some(st) = guard.as_ref() else {
        return Vec::new();
    };

    let mut keys: Vec<u32> = Vec::new();
    let mut cur_key: u32 = 0;
    let mut has_cur = false;
    while keys.len() < EBPF_MAX_DRAIN {
        let mut next_key: u32 = 0;
        let mut attr = [0u8; 160];
        write_u32_ne(&mut attr, 0, st.map_fd as u32);
        write_u64_ne(
            &mut attr,
            8,
            if has_cur {
                &cur_key as *const u32 as u64
            } else {
                0
            },
        );
        write_u64_ne(&mut attr, 16, &mut next_key as *mut u32 as u64);
        if bpf_syscall(BPF_MAP_GET_NEXT_KEY, &mut attr) != 0 {
            break;
        }
        keys.push(next_key);
        cur_key = next_key;
        has_cur = true;
    }

    if reset {
        for &k in &keys {
            let mut attr = [0u8; 160];
            write_u32_ne(&mut attr, 0, st.map_fd as u32);
            write_u64_ne(&mut attr, 8, &k as *const u32 as u64);
            let _ = bpf_syscall(BPF_MAP_DELETE_ELEM, &mut attr);
        }
        // Drain any remaining keys inserted concurrently during the first pass (bounded to avoid livelock).
        let mut extra_deleted = 0usize;
        while extra_deleted < EBPF_MAX_DRAIN {
            let mut next_key: u32 = 0;
            let mut attr = [0u8; 160];
            write_u32_ne(&mut attr, 0, st.map_fd as u32);
            write_u64_ne(&mut attr, 8, 0);
            write_u64_ne(&mut attr, 16, &mut next_key as *mut u32 as u64);
            if bpf_syscall(BPF_MAP_GET_NEXT_KEY, &mut attr) != 0 {
                break;
            }
            let mut del_attr = [0u8; 160];
            write_u32_ne(&mut del_attr, 0, st.map_fd as u32);
            write_u64_ne(&mut del_attr, 8, &next_key as *const u32 as u64);
            if bpf_syscall(BPF_MAP_DELETE_ELEM, &mut del_attr) != 0 {
                break;
            }
            extra_deleted += 1;
        }
    }

    keys.sort_unstable();
    keys.dedup();
    keys.into_iter()
        .map(|k| (k >> 16, (k & 0xffff) as i32))
        .collect()
}

/// Ensure `/run/nemesis/cov.shm` exists atomically as a 64 KiB `0o666` file in RAM tmpfs
/// so no instrumented target can ever observe a 0-byte/truncated SHM file and SIGBUS on mmap.
pub fn ensure_cov_shm_file() {
    let _ = fs::create_dir_all(crate::props::RUN_NEMESIS_DIR);
    let path = Path::new(COV_SHM_PATH);
    let already_valid = fs::metadata(path)
        .map(|m| m.is_file() && m.len() >= COV_MAP_SIZE as u64)
        .unwrap_or(false);
    if !already_valid {
        let tmp_path = format!("{COV_SHM_PATH}.tmp");
        let zeros = vec![0u8; COV_MAP_SIZE];
        if fs::write(&tmp_path, &zeros).is_ok() {
            if let Ok(c_tmp) = CString::new(tmp_path.as_bytes()) {
                unsafe {
                    libc::chmod(c_tmp.as_ptr(), 0o666);
                }
            }
            let _ = fs::rename(&tmp_path, path);
        }
    }
    if let Ok(c) = CString::new(COV_SHM_PATH.as_bytes()) {
        unsafe {
            libc::chmod(c.as_ptr(), 0o666);
        }
    }
}

/// Read all non-zero `(edge_idx, hit_count)` entries from `/run/nemesis/cov.shm` plus any
/// `(syscall_nr, errno)` transitions observed via our read-only eBPF tracepoint probe.
/// Reads `/run/nemesis/cov.shm` BEFORE resetting eBPF so errors never discard drained eBPF data.
pub fn handle_read_coverage(reset: bool) -> GuestResponse {
    let path = Path::new(COV_SHM_PATH);
    let (shm_present, non_zero_edges) = if !path.is_file() {
        (false, Vec::new())
    } else {
        let mut f = match OpenOptions::new().read(true).write(reset).open(path) {
            Ok(f) => f,
            Err(e) => {
                return GuestResponse::Error {
                    ok: false,
                    error: format!("failed opening {COV_SHM_PATH}: {e}"),
                };
            }
        };

        let mut buf = vec![0u8; COV_MAP_SIZE];
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                return GuestResponse::Error {
                    ok: false,
                    error: format!("failed reading {COV_SHM_PATH}: {e}"),
                };
            }
        };

        let mut edges = Vec::new();
        for (idx, &val) in buf[..n].iter().enumerate() {
            if val != 0 {
                edges.push((idx as u16, val));
            }
        }

        if reset && f.seek(SeekFrom::Start(0)).is_ok() {
            let zeros = vec![0u8; COV_MAP_SIZE];
            let _ = f.write_all(&zeros);
        }
        (true, edges)
    };

    let syscall_errnos = read_ebpf_syscall_errnos(reset);
    GuestResponse::CoverageSnapshot {
        ok: true,
        shm_present,
        non_zero_edges,
        syscall_errnos,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sys_exit_tracepoint_format_and_patches_all_jumps() {
        let sample = "\
name: sys_exit
ID: 21
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:long id;\toffset:8;\tsize:8;\tsigned:1;
\tfield:long ret;\toffset:16;\tsize:8;\tsigned:1;
";
        assert_eq!(parse_sys_exit_offsets(sample), Some((8, 16)));
        let insns = build_sys_exit_bpf_program(7, 42, 8, 16);
        assert!(insns.len() <= 40);
        assert_eq!(insns.last().unwrap().code, 0x95); // JMP_EXIT
        for (i, insn) in insns.iter().enumerate() {
            if matches!(insn.code, 0x05 | 0x15 | 0x25 | 0x55 | 0x75 | 0xc5) {
                let target = (i as isize) + 1 + (insn.off as isize);
                assert!(
                    target > i as isize && (target as usize) < insns.len(),
                    "bad jump at {i} -> {target}"
                );
            }
        }
    }
}
