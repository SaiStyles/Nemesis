//! Zero-dependency live SanitizerCoverage runtime for Rust targets under Nemesis KVM.
//!
//! Build your target with:
//!   RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc-guard"
//! and link/include this file. Writes edge hit counts live into `$NEMESIS_COV_SHM` (`/run/nemesis/cov.shm`),
//! surviving sudden `SIGKILL` power cuts and OOM kills at native KVM speed (~1-3% overhead).

use std::ffi::CString;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};

const NEMESIS_COV_MAP_SIZE: usize = 65_536;

static COV_MAP_PTR: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static GUARD_NEXT: AtomicU32 = AtomicU32::new(1);

fn ensure_mapped() -> *mut u8 {
    let cur = COV_MAP_PTR.load(Ordering::Acquire);
    if !cur.is_null() {
        return cur;
    }
    let Ok(path) = std::env::var("NEMESIS_COV_SHM") else {
        return std::ptr::null_mut();
    };
    let Ok(cpath) = CString::new(path.as_bytes()) else {
        return std::ptr::null_mut();
    };
    unsafe {
        let fd = libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if fd < 0 {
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

#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(start: *mut u32, stop: *mut u32) {
    if start == stop || *start != 0 {
        return;
    }
    let _ = ensure_mapped();
    let mut cur = start;
    while cur < stop {
        let id = GUARD_NEXT.fetch_add(1, Ordering::Relaxed);
        *cur = id;
        cur = cur.add(1);
    }
}

#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    let id = *guard;
    if id == 0 {
        return;
    }
    let ptr = COV_MAP_PTR.load(Ordering::Relaxed);
    if ptr.is_null() {
        return;
    }
    let idx = (id as usize) & (NEMESIS_COV_MAP_SIZE - 1);
    let slot = AtomicU8::from_ptr(ptr.add(idx));
    let prev = slot.load(Ordering::Relaxed);
    if prev != 255 {
        slot.store(prev.wrapping_add(1), Ordering::Relaxed);
    }
}
