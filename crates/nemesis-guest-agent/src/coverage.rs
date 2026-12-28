//! Guest-side live SanCov shared-memory coverage reader (`/run/nemesis/cov.shm`).
//!
//! Creates a 64 KiB (`0o666`) RAM-tmpfs shared-memory bitmap in `/run/nemesis/cov.shm`
//! (bind-mounted RW into OCI containers alongside `props.jsonl`, zero NBD pollution).
//! Lightly instrumented Rust/C/C++ targets (`-C passes=sancov-module` / `-fsanitize-coverage=trace-pc-guard`)
//! mmap `NEMESIS_COV_SHM` and increment edge bytes live in RAM, so coverage survives sudden
//! power cuts and OOM kills cleanly.

use nemesis_protocol::GuestResponse;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const COV_SHM_PATH: &str = "/run/nemesis/cov.shm";
pub const COV_MAP_SIZE: usize = 65_536;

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

/// Read all non-zero `(edge_idx, hit_count)` entries from `/run/nemesis/cov.shm`.
/// When `reset` is true, zeros the 64 KiB file after snapshotting.
pub fn handle_read_coverage(reset: bool) -> GuestResponse {
    let path = Path::new(COV_SHM_PATH);
    if !path.is_file() {
        return GuestResponse::CoverageSnapshot {
            ok: true,
            shm_present: false,
            non_zero_edges: Vec::new(),
            syscall_errnos: Vec::new(),
        };
    }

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

    let mut non_zero_edges = Vec::new();
    for (idx, &val) in buf[..n].iter().enumerate() {
        if val != 0 {
            non_zero_edges.push((idx as u16, val));
        }
    }

    if reset && f.seek(SeekFrom::Start(0)).is_ok() {
        let zeros = vec![0u8; COV_MAP_SIZE];
        let _ = f.write_all(&zeros);
    }

    GuestResponse::CoverageSnapshot {
        ok: true,
        shm_present: true,
        non_zero_edges,
        syscall_errnos: Vec::new(),
    }
}
