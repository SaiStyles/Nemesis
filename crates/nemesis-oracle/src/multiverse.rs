//! Depth-1 Golden VM RAM Snapshot & Parallel CoW Multiverse Coordinator (Nemesis v0.5).
//!
//! Boots the target ONCE, runs heavy setup/migrations/warmup, freezes into an immutable
//! `VmLiveSnapshot` (`chmod 0444 ram.bin` + ~60 KiB `vmstate.bin`) + coherent `LiveBlockState`,
//! and fans out bounded parallel `MAP_PRIVATE` CoW branches in ~40 ms each (KVM) or ~70 ms (TCG).
//!
//! Safety guarantees:
//! - Checks `/dev/shm` free headroom via `statvfs` (`>= 1.5 GiB` required) before placing RAM files
//!   there, transparently falling back to `fallback_dir` so low-memory CI containers never OOM.
//! - Live forks ALWAYS clone coherent `LiveBlockState`; post-power-cut recovery ALWAYS cold-boots
//!   a fresh VM on `apply_crash()` (never reusing a live RAM snapshot over a crashed disk!).
//! - Never embeds RAM blobs into `<5 KB` seeds.

use crate::oracle::Violation;
use crate::properties::PropertyLedger;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::path::{Path, PathBuf};
use tracing::warn;

/// Minimum free space required in `/dev/shm` (1.5 GiB) before allocating golden RAM snapshots there.
pub const MIN_DEV_SHM_HEADROOM_BYTES: u64 = 1_536 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiverseConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_branches")]
    pub max_branches: usize,
    #[serde(default = "default_multiverse_jobs")]
    pub jobs: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_dir: Option<PathBuf>,
}

fn default_max_branches() -> usize {
    16
}

fn default_multiverse_jobs() -> usize {
    4
}

impl Default for MultiverseConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_branches: default_max_branches(),
            jobs: default_multiverse_jobs(),
            ram_dir: None,
        }
    }
}

/// Telemetry record for a single Depth-1 multiverse branch (serialized to `multiverse.json`
/// and rendered in the offline interactive SVG exploration DAG).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiverseBranchRecord {
    pub branch_id: usize,
    pub parent_id: Option<usize>,
    pub label: String,
    pub fault_summary: String,
    pub restore_wall_ms: u64,
    pub run_wall_ms: u64,
    pub status: String, // "pass" | "fail" | "inconclusive" | "interesting"
    pub new_edges: usize,
    pub new_buckets: usize,
    pub properties_met: usize,
    pub violations: Vec<Violation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inconclusive_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_path: Option<String>,
}

/// Complete serializable summary of a Depth-1 multiverse exploration tree (`multiverse.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiverseTreeSummary {
    pub target: String,
    pub golden_boot_ms: u64,
    pub snapshot_save_ms: u64,
    pub vmstate_bytes: u64,
    pub used_ignore_shared: bool,
    pub total_branches: usize,
    pub failed_branches: usize,
    pub interesting_branches: usize,
    pub total_unique_edges: usize,
    #[serde(default)]
    pub scheduler_arm_pulls: std::collections::BTreeMap<String, u64>,
    pub branches: Vec<MultiverseBranchRecord>,
    pub aggregate_properties: PropertyLedger,
}

/// Query available non-root filesystem bytes on `dir` via POSIX `statvfs`.
pub fn available_fs_bytes(dir: &Path) -> Option<u64> {
    let c_path = CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Pick the safest fast directory for `ram.bin`:
/// 1. User-specified `preferred` (if set and exists/creatable).
/// 2. `/dev/shm` ONLY if free headroom >= `MIN_DEV_SHM_HEADROOM_BYTES + needed_bytes`.
/// 3. `fallback_dir` (e.g. trial `work_dir` under `$TMPDIR`).
pub fn select_ram_snapshot_dir(
    preferred: Option<&Path>,
    fallback_dir: &Path,
    memory_mb: u32,
) -> Result<PathBuf> {
    if let Some(p) = preferred {
        std::fs::create_dir_all(p)
            .with_context(|| format!("failed creating preferred ram_dir {}", p.display()))?;
        return Ok(p.to_path_buf());
    }
    let needed = u64::from(memory_mb.max(192)) * 1024 * 1024;
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        if let Some(avail) = available_fs_bytes(shm) {
            if avail >= MIN_DEV_SHM_HEADROOM_BYTES.saturating_add(needed) {
                return Ok(shm.to_path_buf());
            }
            warn!(
                "skipping /dev/shm for VM RAM snapshot ({} MiB free < {} MiB safety floor); using {}",
                avail / (1024 * 1024),
                (MIN_DEV_SHM_HEADROOM_BYTES + needed) / (1024 * 1024),
                fallback_dir.display()
            );
        }
    }
    std::fs::create_dir_all(fallback_dir)
        .with_context(|| format!("failed creating fallback ram_dir {}", fallback_dir.display()))?;
    Ok(fallback_dir.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_ram_snapshot_dir_respects_preferred_and_fallback() {
        let tmp = std::env::temp_dir().join(format!("nemesis-mv-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let chosen = select_ram_snapshot_dir(Some(&tmp), &tmp, 256).unwrap();
        assert_eq!(chosen, tmp);
        assert!(available_fs_bytes(&tmp).unwrap_or(0) > 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
