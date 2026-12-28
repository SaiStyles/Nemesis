//! Live SanitizerCoverage runtime for Rust targets under Nemesis KVM (depends on `libc`).
//!
//! IMPORTANT: NEVER compile this runtime itself with `-C passes=sancov-module`! In unoptimized
//! (`opt-level=0`) builds LLVM instruments internal Rust helper calls (`AtomicPtr::load`,
//! `LocalKey::with`, etc.) inside `__sanitizer_cov_trace_pc_guard`, causing infinite recursion.
//!
//! Recommended integration for Rust targets:
//!   - Either compile `sdk/cov/nemesis_cov_rt.c` into an uninstrumented static archive (via
//!     `build.rs` + `cc::Build` with `no_sanitize("coverage")`), OR
//!   - Compile this file as a separate uninstrumented `staticlib` WITHOUT `-C passes=sancov-module`
//!     and link it into your instrumented target built with:
//!     `RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc-guard"`
//!
//! Writes AFL-style directed edge hit counts live into `$NEMESIS_COV_SHM` (`/run/nemesis/cov.shm`),
//! surviving sudden `SIGKILL` power cuts and OOM kills at native KVM speed (~1-3% overhead).

use std::cell::Cell;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};

const NEMESIS_COV_MAP_SIZE: usize = 65_536;

static COV_MAP_PTR: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static GUARD_NEXT: AtomicU32 = AtomicU32::new(1);

thread_local! {
    static PREV_LOC: Cell<usize> = const { Cell::new(0) };
}

fn ensure_mapped() -> *mut u8 {
    let cur = COV_MAP_PTR.load(Ordering::Acquire);
    if !cur.is_null() {
        return cur;
    }
    unsafe {
        // Use raw `libc::getenv` (zero heap allocation, zero `std::sys::env` lock) so running
        // inside LLVM's priority-2 `.init_array` constructor is safe with custom allocators and
        // non-UTF-8 POSIX paths.
        let cpath = libc::getenv(b"NEMESIS_COV_SHM\0".as_ptr().cast());
        if cpath.is_null() || *cpath == 0 {
            return std::ptr::null_mut();
        }
        let fd = libc::open(cpath, libc::O_RDWR | libc::O_CLOEXEC);
        if fd < 0 {
            return std::ptr::null_mut();
        }
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_size < NEMESIS_COV_MAP_SIZE as libc::off_t
        {
            libc::close(fd);
            return std::ptr::null_mut();
        }
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            NEMESIS_COV_MAP_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        );
        libc::close(fd);
        if ptr == libc::MAP_FAILED {
            return std::ptr::null_mut();
        }
        let byte_ptr = ptr as *mut u8;
        match COV_MAP_PTR.compare_exchange(
            std::ptr::null_mut(),
            byte_ptr,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => byte_ptr,
            Err(existing) => {
                libc::munmap(ptr, NEMESIS_COV_MAP_SIZE);
                existing
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(start: *mut u32, stop: *mut u32) {
    unsafe {
        if start == stop || *start != 0 {
            return;
        }
        let _ = ensure_mapped();
        let mut cur = start;
        while cur < stop {
            let mut id = GUARD_NEXT.fetch_add(1, Ordering::Relaxed);
            if id == 0 {
                id = GUARD_NEXT.fetch_add(1, Ordering::Relaxed);
            }
            *cur = id;
            cur = cur.add(1);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    let id = unsafe { *guard };
    if id == 0 {
        return;
    }
    let ptr = COV_MAP_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return;
    }
    // AFL-style directed edge hash: `(prev >> 1) ^ cur` with multiplicative dispersion so
    // sequential guard IDs spread cleanly across the 64 KiB edge bitmap.
    let cur = ((id.wrapping_mul(0x9e37_79b1)) >> 16) as usize & (NEMESIS_COV_MAP_SIZE - 1);
    let idx = PREV_LOC.with(|cell| {
        let prev = cell.get();
        cell.set(cur >> 1);
        (prev ^ cur) & (NEMESIS_COV_MAP_SIZE - 1)
    });
    let slot = unsafe { AtomicU8::from_ptr(ptr.add(idx)) };
    let prev_hit = slot.load(Ordering::Relaxed);
    if prev_hit != 255 {
        slot.store(prev_hit.wrapping_add(1), Ordering::Relaxed);
    }
}
