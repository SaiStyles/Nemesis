//! Clean-vs-Crashed Forensic Disk & Extent Diff Engine (`nemesis diff`, Nemesis v0.6).
//!
//! Compares `/mnt/data` files, sizes, logical SHA-256 digests, 4 KiB page hashes, and
//! `FS_IOC_FIEMAP` physical extents between a clean reference run and the crashed disk snapshot
//! (from `bug.seed` + `.cow.json`, `http_service_seed` + `.cow.json`, or multi-node
//! `cluster.seed` + `.disks.json`), attributing dirty NBD sectors directly to affected files.
//!
//! Safety & confidentiality guarantees:
//! - Strictly read-only forensic inspection (`O_RDONLY | O_NOATIME | O_NOFOLLOW`, `fm_flags = 0`,
//!   cloned in-memory CoW snapshot) — zero mutation of saved `.cow.json` or base disk files.
//! - All sidecar paths confined via [`resolve_confined_rel_path`] (zero path traversal).
//! - All file paths, error messages, and diagnostic strings scrubbed through [`Redactor`].

use crate::artifacts::ArtifactResolver;
use crate::cluster::{ClusterDisksSidecar, ClusterSeed};
use crate::cluster_byo::ClusterByoSeed;
use crate::engine::{
    delete_target_for_op, generate_workload_ops, read_file_capped, resolve_confined_rel_path,
    run_trial, select_base_disk_for_fs, validate_workload_spec, write_bytes_atomic, TempDirGuard,
};
use crate::http_gate::{
    build_byo_env, build_service_redactor_full, has_redacted_request_fields, parse_method_path,
    plan_transfers, plan_webhook_events, render_template, resolve_and_verify_service_disks,
    resolve_byo_exec_target, send_http_via_vm, start_service_stack_with_mocks, HttpServiceSeed,
};
use crate::http_stateful::{generate_http_stateful_plan, insert_header_ci, set_default_header_ci};
use crate::redact::Redactor;
use crate::schema::{
    BugSeed, FsType, TargetSpec, MIN_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION,
};
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    BaseDisk, BlockStore, CowDiskPatch, DurableSnapshot, NbdServerHandle, NbdServerOptions,
};
use nemesis_protocol::{FileExtentMap, FIEMAP_EXTENT_UNWRITTEN};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

const MAX_DIFF_FILES: usize = 512;
const MAX_REPORTED_PAGES: usize = 32;
const MAX_SEED_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SIDECAR_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HTTP_BASELINE_OPS: usize = 100_000;
const MAX_CLUSTER_DIFF_NODES: usize = 5;

/// Build a comprehensive [`Redactor`] covering all secret-bearing fields of any Nemesis seed
/// (`BugSeed`, `HttpServiceSeed`, `ClusterSeed`, `ClusterByoSeed`), merged with `caller`.
pub fn build_seed_redactor_from_value(val: &serde_json::Value, caller: &Redactor) -> Redactor {
    let mut r = caller.clone();
    match val.get("kind").and_then(|k| k.as_str()) {
        Some("http_service_seed") => {
            if let Ok(seed) = serde_json::from_value::<HttpServiceSeed>(val.clone()) {
                let svc_r = build_service_redactor_full(
                    &seed.service,
                    seed.fuzz.as_ref(),
                    seed.byo.as_ref(),
                );
                r.merge_from(&svc_r);
            }
        }
        Some("cluster_byo_seed") => {
            if let Ok(seed) = serde_json::from_value::<ClusterByoSeed>(val.clone()) {
                for n in &seed.nodes {
                    r.ingest_kv_map(&n.env);
                    r.ingest_args(&n.args);
                    if let Some(rc) = &n.ready_cmd {
                        r.ingest_args(rc);
                    }
                    for m in &n.mocks {
                        for rule in &m.rules {
                            r.ingest_kv_map(&rule.headers);
                            r.ingest_kv_map(&rule.response_headers);
                            r.ingest_kv_map(&rule.json_match);
                        }
                    }
                }
                if let Some(byo) = &seed.byo {
                    r.ingest_kv_map(&byo.env);
                    r.ingest_args(&byo.workload_cmd);
                    r.ingest_args(&byo.verify_cmd);
                }
                if let Some(fuzz) = &seed.fuzz {
                    r.ingest_kv_map(&fuzz.headers);
                }
            }
        }
        Some("cluster_seed") => {
            if let Ok(seed) = serde_json::from_value::<ClusterSeed>(val.clone()) {
                ingest_json_config_secrets(&mut r, &seed.target.server_config_json);
            }
        }
        None => {
            if let Ok(seed) = serde_json::from_value::<BugSeed>(val.clone()) {
                if let TargetSpec::GenericPack { config_json, .. } = &seed.target {
                    ingest_json_config_secrets(&mut r, config_json);
                }
            }
        }
        _ => {}
    }
    r
}

fn ingest_json_config_secrets(r: &mut Redactor, raw_json: &str) {
    if raw_json.trim().is_empty() {
        return;
    }
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw_json)
    {
        let mut kv = BTreeMap::new();
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                kv.insert(k, s.to_string());
            }
        }
        r.ingest_kv_map(&kv);
    }
}

/// Convenience helper: read a seed file (capped at 16 MiB) and build its full [`Redactor`].
pub fn build_seed_redactor_for_file(seed_path: &Path, caller: &Redactor) -> Redactor {
    let Ok(raw) = read_file_capped(seed_path, MAX_SEED_FILE_BYTES) else {
        return caller.clone();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return caller.clone();
    };
    build_seed_redactor_from_value(&val, caller)
}

/// Options controlling [`run_seed_diff`].
#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    /// Override QEMU acceleration (defaults to seed's recorded accelerator).
    pub accel_override: Option<VmAccel>,
    /// Skip clean baseline Boot-1 and inspect only the crashed disk against empty `BaseDisk`
    /// (useful when target pack/container binaries aren't installed locally).
    pub crashed_only: bool,
}

/// Single file entry in a clean-vs-crashed disk diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crashed_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_sha256_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crashed_sha256_prefix: Option<String>,
    #[serde(default)]
    pub all_zero_crashed: bool,
    #[serde(default)]
    pub unwritten_extents_crashed: usize,
    #[serde(default)]
    pub dirty_sectors_in_extents: usize,
    /// Logical 4 KiB page indices whose SHA-256 differs between clean and crashed disk (capped at 32).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differing_4k_pages: Vec<u64>,
    pub diagnosis: String,
}

/// Per-node crashed disk summary for multi-node `cluster_seed` / `cluster_byo_seed` diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterNodeDiskSummary {
    pub node_id: u8,
    pub mount_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_err: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_degraded: Option<String>,
    pub dirty_sectors_total: usize,
    pub dirty_sectors_attributed: usize,
    pub file_count: usize,
    pub all_zero_file_count: usize,
}

/// Complete machine-readable forensic clean-vs-crashed disk diff report (`diff.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDiffReport {
    pub schema_version: u32,
    pub seed_kind: String,
    pub target: String,
    pub fs_type: FsType,
    /// `"clean_workload"` | `"base_disk_only"` | `"cluster_nodes"`
    pub baseline_kind: String,
    pub crashed_mount_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crashed_mount_err: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crashed_fs_degraded: Option<String>,
    pub dirty_sectors_total: usize,
    pub dirty_sectors_attributed_to_files: usize,
    pub dirty_sectors_unattributed_metadata: usize,
    pub clean_file_count: usize,
    pub crashed_file_count: usize,
    pub identical_file_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_files: Vec<FileDiffEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_zero_files: Vec<FileDiffEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_or_shrunk_files: Vec<FileDiffEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modified_or_corrupted_files: Vec<FileDiffEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_uncleaned_files: Vec<FileDiffEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_diffs: Vec<ClusterNodeDiskSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub wall_ms: u64,
}

impl DiskDiffReport {
    /// Count crash/divergence anomalies. Under `base_disk_only` (no clean baseline run),
    /// `extra_uncleaned_files` represents the crashed-disk inventory rather than anomalies.
    pub fn total_anomalies(&self) -> usize {
        let extra = if self.baseline_kind == "base_disk_only" {
            0
        } else {
            self.extra_uncleaned_files.len()
        };
        self.missing_files.len()
            + self.all_zero_files.len()
            + self.truncated_or_shrunk_files.len()
            + self.modified_or_corrupted_files.len()
            + extra
    }
}

struct SnapshotScanResult {
    mount_ok: bool,
    mount_err: Option<String>,
    fs_degraded: Option<String>,
    files: Vec<FileExtentMap>,
    truncated: bool,
}

fn sha_prefix(sha: Option<&str>) -> Option<String> {
    sha.map(|s| s.chars().take(16).collect())
}

fn count_unwritten_extents(f: &FileExtentMap) -> usize {
    f.extents
        .iter()
        .filter(|e| (e.flags & FIEMAP_EXTENT_UNWRITTEN) != 0)
        .count()
}

fn collect_file_dirty_sectors(
    f: &FileExtentMap,
    dirty_sectors: &BTreeSet<u64>,
    global_attributed: &mut BTreeSet<u64>,
) -> usize {
    if dirty_sectors.is_empty() {
        return 0;
    }
    let mut file_secs: BTreeSet<u64> = BTreeSet::new();
    for ext in &f.extents {
        let Some(phys_byte) = ext.physical_offset_mapped() else {
            continue;
        };
        if ext.length == 0 {
            continue;
        }
        let start_sec = phys_byte / 512;
        let end_sec = phys_byte.saturating_add(ext.length).div_ceil(512);
        for &s in dirty_sectors.range(start_sec..end_sec) {
            file_secs.insert(s);
            global_attributed.insert(s);
        }
    }
    file_secs.len()
}

/// Returns `(capped_differing_page_indices, total_differing_pages_within_1mib_window)`.
fn compute_differing_pages(clean: &FileExtentMap, crashed: &FileExtentMap) -> (Vec<u64>, usize) {
    if clean.hash_skipped
        || crashed.hash_skipped
        || clean.content_sha256.is_none()
        || crashed.content_sha256.is_none()
        || clean.read_error.is_some()
        || crashed.read_error.is_some()
    {
        return (Vec::new(), 0);
    }
    let max_pages = clean.page_hashes.len().max(crashed.page_hashes.len());
    let mut diff = Vec::new();
    let mut total = 0usize;
    for idx in 0..max_pages {
        if clean.page_hashes.get(idx) != crashed.page_hashes.get(idx) {
            total += 1;
            if diff.len() < MAX_REPORTED_PAGES {
                diff.push(idx as u64);
            }
        }
    }
    (diff, total)
}

fn looks_like_temp_or_journal(rel_path: &str) -> bool {
    let low = rel_path.to_ascii_lowercase();
    low.ends_with(".tmp")
        || low.contains(".tmp.")
        || low.ends_with(".temp")
        || low.ends_with("-wal")
        || low.ends_with("-shm")
        || low.ends_with("-journal")
        || low.ends_with(".lock")
        || low.contains("/tmp/")
}

#[derive(Default)]
pub(crate) struct ManifestDiffParts {
    pub dirty_sectors_total: usize,
    pub dirty_sectors_attributed_to_files: usize,
    pub dirty_sectors_unattributed_metadata: usize,
    pub clean_file_count: usize,
    pub crashed_file_count: usize,
    pub identical_file_count: usize,
    pub missing_files: Vec<FileDiffEntry>,
    pub all_zero_files: Vec<FileDiffEntry>,
    pub truncated_or_shrunk_files: Vec<FileDiffEntry>,
    pub modified_or_corrupted_files: Vec<FileDiffEntry>,
    pub extra_uncleaned_files: Vec<FileDiffEntry>,
    pub notes: Vec<String>,
}

/// Pure, deterministic clean-vs-crashed file/extent diff computation (unit-tested).
pub(crate) fn compute_manifest_diff(
    clean_files: &[FileExtentMap],
    crashed_files: &[FileExtentMap],
    dirty_sectors: &BTreeSet<u64>,
    baseline_kind: &str,
    redactor: &Redactor,
) -> ManifestDiffParts {
    let mut parts = ManifestDiffParts {
        dirty_sectors_total: dirty_sectors.len(),
        clean_file_count: clean_files.len(),
        crashed_file_count: crashed_files.len(),
        ..Default::default()
    };

    let clean_map: BTreeMap<&str, &FileExtentMap> = clean_files
        .iter()
        .map(|f| (f.rel_path.as_str(), f))
        .collect();
    let crashed_map: BTreeMap<&str, &FileExtentMap> = crashed_files
        .iter()
        .map(|f| (f.rel_path.as_str(), f))
        .collect();

    let mut global_attributed: BTreeSet<u64> = BTreeSet::new();
    let mut per_file_dirty: BTreeMap<&str, usize> = BTreeMap::new();
    for f in crashed_files {
        let cnt = collect_file_dirty_sectors(f, dirty_sectors, &mut global_attributed);
        per_file_dirty.insert(f.rel_path.as_str(), cnt);
    }
    parts.dirty_sectors_attributed_to_files = global_attributed.len();
    parts.dirty_sectors_unattributed_metadata = dirty_sectors
        .len()
        .saturating_sub(global_attributed.len());

    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    all_paths.extend(clean_map.keys().copied());
    all_paths.extend(crashed_map.keys().copied());

    for raw_path in all_paths {
        let safe_path = redactor.scrub_untrusted_output(raw_path);
        let is_cluster = baseline_kind == "cluster_nodes";
        let is_base_only = baseline_kind == "base_disk_only";
        if let Some(f) = crashed_map.get(raw_path) {
            if f.extents_truncated {
                parts.notes.push(format!(
                    "file {safe_path}: extent map truncated at 256 extents (dirty-sector attribution may be incomplete)"
                ));
            }
        }
        match (clean_map.get(raw_path).copied(), crashed_map.get(raw_path).copied()) {
            (Some(cl), None) => {
                let diag = if is_cluster {
                    "absent on this node (present on reference node)".to_string()
                } else if looks_like_temp_or_journal(raw_path) {
                    "missing on crashed disk (unflushed temp/WAL file or missing parent-dir fsync)"
                        .to_string()
                } else {
                    "missing on crashed disk (unflushed file creation or missing parent-dir fsync)"
                        .to_string()
                };
                parts.missing_files.push(FileDiffEntry {
                    rel_path: safe_path,
                    clean_size: Some(cl.size_bytes),
                    crashed_size: None,
                    clean_sha256_prefix: sha_prefix(cl.content_sha256.as_deref()),
                    crashed_sha256_prefix: None,
                    all_zero_crashed: false,
                    unwritten_extents_crashed: 0,
                    dirty_sectors_in_extents: 0,
                    differing_4k_pages: Vec::new(),
                    diagnosis: diag,
                });
            }
            (None, Some(cr)) => {
                let dirty_cnt = per_file_dirty.get(raw_path).copied().unwrap_or(0);
                let unwr = count_unwritten_extents(cr);
                if let Some(ref rerr) = cr.read_error {
                    parts.modified_or_corrupted_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: None,
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: None,
                        crashed_sha256_prefix: None,
                        all_zero_crashed: false,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: Vec::new(),
                        diagnosis: format!(
                            "unreadable corrupted file on disk ({})",
                            redactor.scrub_untrusted_output(rerr)
                        ),
                    });
                } else if cr.all_zero && !is_cluster {
                    let diag = if is_base_only {
                        format!(
                            "all-zero file ({} B, {unwr} unwritten extent(s); unverified against clean baseline — may be preallocated/sparse or missing fsync)",
                            cr.size_bytes
                        )
                    } else if unwr > 0 {
                        format!(
                            "all-zero file ({} B, {unwr} unwritten extent(s)): missing file fsync before rename/alloc",
                            cr.size_bytes
                        )
                    } else {
                        format!(
                            "all-zero file ({} B) on crashed disk: unflushed data write",
                            cr.size_bytes
                        )
                    };
                    parts.all_zero_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: None,
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: None,
                        crashed_sha256_prefix: sha_prefix(cr.content_sha256.as_deref()),
                        all_zero_crashed: true,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: Vec::new(),
                        diagnosis: diag,
                    });
                } else {
                    let diag = if is_base_only {
                        format!(
                            "present on crashed disk ({} B, {dirty_cnt} dirty sector(s); inventory only — no clean baseline run)",
                            cr.size_bytes
                        )
                    } else if is_cluster {
                        format!(
                            "present only on this node ({} B; absent on reference node)",
                            cr.size_bytes
                        )
                    } else if looks_like_temp_or_journal(raw_path) {
                        "orphan temporary/WAL file left behind on crash".to_string()
                    } else {
                        "extra file on crashed disk (e.g. resurrected unlink without parent-dir fsync, or per-run filename)".to_string()
                    };
                    parts.extra_uncleaned_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: None,
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: None,
                        crashed_sha256_prefix: sha_prefix(cr.content_sha256.as_deref()),
                        all_zero_crashed: cr.all_zero,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: Vec::new(),
                        diagnosis: diag,
                    });
                }
            }
            (Some(cl), Some(cr)) => {
                let dirty_cnt = per_file_dirty.get(raw_path).copied().unwrap_or(0);
                let unwr = count_unwritten_extents(cr);
                let (diff_pages, total_diff_pages) = compute_differing_pages(cl, cr);
                if let Some(ref rerr) = cr.read_error {
                    parts.modified_or_corrupted_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: Some(cl.size_bytes),
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: sha_prefix(cl.content_sha256.as_deref()),
                        crashed_sha256_prefix: None,
                        all_zero_crashed: false,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: Vec::new(),
                        diagnosis: format!(
                            "unreadable corrupted file on crashed disk ({})",
                            redactor.scrub_untrusted_output(rerr)
                        ),
                    });
                } else if !is_cluster
                    && cr.all_zero
                    && !cl.all_zero
                    && !cl.hash_skipped
                    && cl.content_sha256.is_some()
                {
                    let diag = if unwr > 0 {
                        format!(
                            "all-zero file on crash ({} B, {unwr} unwritten extent(s)): missing file fsync before rename",
                            cr.size_bytes
                        )
                    } else {
                        format!(
                            "all-zero file on crash ({} B, expected non-zero {} B): data blocks lost on power cut",
                            cr.size_bytes, cl.size_bytes
                        )
                    };
                    parts.all_zero_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: Some(cl.size_bytes),
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: sha_prefix(cl.content_sha256.as_deref()),
                        crashed_sha256_prefix: sha_prefix(cr.content_sha256.as_deref()),
                        all_zero_crashed: true,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: diff_pages,
                        diagnosis: diag,
                    });
                } else if cr.size_bytes < cl.size_bytes {
                    let lost = cl.size_bytes - cr.size_bytes;
                    let diag = if is_cluster {
                        format!(
                            "smaller than reference node by {lost} B (ref {} B -> node {} B)",
                            cl.size_bytes, cr.size_bytes
                        )
                    } else if cr.size_bytes == 0 {
                        format!(
                            "0-byte truncation (expected {} B): O_TRUNC or create without atomic temp+fsync+rename",
                            cl.size_bytes
                        )
                    } else {
                        format!(
                            "shrunk by {lost} B ({} -> {} B): unflushed append or torn tail write",
                            cl.size_bytes, cr.size_bytes
                        )
                    };
                    parts.truncated_or_shrunk_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: Some(cl.size_bytes),
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: sha_prefix(cl.content_sha256.as_deref()),
                        crashed_sha256_prefix: sha_prefix(cr.content_sha256.as_deref()),
                        all_zero_crashed: cr.all_zero,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: diff_pages,
                        diagnosis: diag,
                    });
                } else if cl.hash_skipped
                    || cr.hash_skipped
                    || cl.content_sha256.is_none()
                    || cr.content_sha256.is_none()
                {
                    if cr.size_bytes != cl.size_bytes {
                        parts.modified_or_corrupted_files.push(FileDiffEntry {
                            rel_path: safe_path,
                            clean_size: Some(cl.size_bytes),
                            crashed_size: Some(cr.size_bytes),
                            clean_sha256_prefix: sha_prefix(cl.content_sha256.as_deref()),
                            crashed_sha256_prefix: sha_prefix(cr.content_sha256.as_deref()),
                            all_zero_crashed: cr.all_zero,
                            unwritten_extents_crashed: unwr,
                            dirty_sectors_in_extents: dirty_cnt,
                            differing_4k_pages: Vec::new(),
                            diagnosis: format!(
                                "size changed ({} -> {} B); content hash skipped (exceeded 16 MiB/64 MiB cap or concurrent resize)",
                                cl.size_bytes, cr.size_bytes
                            ),
                        });
                    } else {
                        parts.notes.push(format!(
                            "file {safe_path} ({} B) skipped content hashing (exceeded 16 MiB/64 MiB cap or concurrent resize)",
                            cr.size_bytes
                        ));
                    }
                } else if cl.size_bytes == cr.size_bytes
                    && cl.content_sha256.is_some()
                    && cl.content_sha256 == cr.content_sha256
                {
                    parts.identical_file_count += 1;
                } else {
                    let diag = if !diff_pages.is_empty() {
                        let page_list: String = diff_pages
                            .iter()
                            .take(6)
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        let suffix = if total_diff_pages > 6 { ", ..." } else { "" };
                        if is_cluster {
                            format!(
                                "content differs from reference node across {total_diff_pages} 4 KiB page(s) [{page_list}{suffix}]"
                            )
                        } else {
                            format!(
                                "content mismatch across {total_diff_pages} 4 KiB page(s) [{page_list}{suffix}] (stale/torn in-place write or partial WAL flush)"
                            )
                        }
                    } else if cl.size_bytes.max(cr.size_bytes) > 1024 * 1024 {
                        format!(
                            "content digest mismatch ({} -> {} B; differing bytes lie past the 1 MiB per-page hash window)",
                            cl.size_bytes, cr.size_bytes
                        )
                    } else if is_cluster {
                        format!(
                            "content differs from reference node ({} -> {} B)",
                            cl.size_bytes, cr.size_bytes
                        )
                    } else {
                        format!(
                            "content digest mismatch ({} -> {} B)",
                            cl.size_bytes, cr.size_bytes
                        )
                    };
                    parts.modified_or_corrupted_files.push(FileDiffEntry {
                        rel_path: safe_path,
                        clean_size: Some(cl.size_bytes),
                        crashed_size: Some(cr.size_bytes),
                        clean_sha256_prefix: sha_prefix(cl.content_sha256.as_deref()),
                        crashed_sha256_prefix: sha_prefix(cr.content_sha256.as_deref()),
                        all_zero_crashed: cr.all_zero,
                        unwritten_extents_crashed: unwr,
                        dirty_sectors_in_extents: dirty_cnt,
                        differing_4k_pages: diff_pages,
                        diagnosis: diag,
                    });
                }
            }
            (None, None) => {}
        }
    }

    parts
}

async fn scan_snapshot_readonly(
    assets: &GuestAssets,
    accel: VmAccel,
    fs_type: FsType,
    snapshot: &DurableSnapshot,
) -> Result<SnapshotScanResult> {
    let tmp = TempDirGuard::new("diff-scan")?;
    let nbd_sock = tmp.path().join("nbd.sock");
    let store = BlockStore::from_durable_snapshot(snapshot.clone().normalize_for_reboot());
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;
    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), accel);
    cfg.fs_type = fs_type.as_str().to_string();
    cfg.require_mount_ok = false;

    let mut vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).context("failed booting read-only forensic diff microVM");
        }
    };
    let ready = vm.ready_info().clone();
    let mount_ok = ready.mount_ok;
    let mount_err = ready.mount_err.clone();
    let fs_degraded = if mount_ok {
        ready.fs_health.degraded_reason(0)
    } else {
        None
    };

    let scan_res = if mount_ok {
        // `include_hashes = true` already inspects every logical byte under the 16/64 MiB budget,
        // so leave `probe_unwritten_zeros = false` to avoid duplicate pread passes.
        vm.fiemap_scan_with_hashes(None, MAX_DIFF_FILES, false, true)
            .await
    } else {
        Ok((Vec::new(), false))
    };

    let _ = vm.kill_hard().await;
    let _ = nbd.shutdown().await;

    let (files, truncated) =
        scan_res.context("forensic FIEMAP+hash scan RPC failed inside diff microVM")?;

    Ok(SnapshotScanResult {
        mount_ok,
        mount_err,
        fs_degraded,
        files,
        truncated,
    })
}

async fn capture_bug_seed_clean_manifest(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed: &BugSeed,
    seed_dir: &Path,
    accel: VmAccel,
) -> Result<(Vec<FileExtentMap>, bool)> {
    validate_workload_spec(&seed.workload)?;
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let mut target = seed.target.clone();
    if let TargetSpec::GenericPack {
        ref mut tools_img,
        ref tools_sha256,
        ..
    } = target
    {
        let resolver = ArtifactResolver::new_confined(
            cache_dir.map(Path::to_path_buf),
            Some(seed_dir.to_path_buf()),
        );
        let (resolved, _) = resolver.resolve_and_verify(
            "GenericPack tools_img",
            tools_img,
            tools_sha256.as_deref(),
            None,
            true,
        )?;
        *tools_img = resolved.display().to_string();
    }

    let tmp = TempDirGuard::new("diff-bug")?;
    let nbd_sock = tmp.path().join("nbd.sock");
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::new(base_disk.clone()),
        NbdServerOptions::default(),
    )
    .await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), accel);
    vm_cfg.fs_type = seed.crash.fs_type.as_str().to_string();
    match &target {
        TargetSpec::DuckdbWal { .. } => {
            vm_cfg.tools_disk = Some(assets.tools_duckdb.clone());
            vm_cfg.memory_mb = 384;
        }
        TargetSpec::GenericPack {
            tools_img,
            memory_mb,
            ..
        } => {
            vm_cfg.tools_disk = Some(Path::new(tools_img).to_path_buf());
            vm_cfg.memory_mb = (*memory_mb).clamp(192, 8192);
        }
        _ => {}
    }

    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).context("failed booting clean baseline VM for BugSeed diff");
        }
    };

    let run_res: Result<(Vec<FileExtentMap>, bool)> = async {
        match &target {
            TargetSpec::Kv { .. } => {}
            TargetSpec::SqliteWal {
                db,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
                ..
            } => {
                vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable)
                    .await?;
            }
            TargetSpec::DuckdbWal {
                db,
                fsync_mode,
                wal_autocheckpoint_entries,
                bootstrap_durable,
                ..
            } => {
                vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable)
                    .await?;
            }
            TargetSpec::GenericPack {
                adapter,
                config_json,
                ..
            } => {
                vm.pack_open(adapter, config_json).await?;
            }
        }

        let ops = generate_workload_ops(&seed.workload);
        let cut_at = seed.workload.crash_after_op.min(ops.len() as u64);
        for (idx_zero, (k, v)) in ops.iter().enumerate() {
            let op_idx = (idx_zero as u64) + 1;
            if op_idx > cut_at {
                break;
            }
            let del = delete_target_for_op(op_idx, &target);
            match &target {
                TargetSpec::Kv { mode } => vm.kv_put(*mode, k, v).await?,
                TargetSpec::SqliteWal {
                    checkpoint_every, ..
                } => {
                    let ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.sqlite_put(op_idx, k, v, ckpt).await?;
                }
                TargetSpec::DuckdbWal {
                    checkpoint_every, ..
                } => {
                    let ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.duckdb_put(op_idx, k, v, del, ckpt).await?;
                }
                TargetSpec::GenericPack { .. } => {
                    vm.pack_step(op_idx, k, v, del).await?;
                }
            }
        }
        let _ = vm.trigger_writeback().await;
        vm.fiemap_scan_with_hashes(None, MAX_DIFF_FILES, false, true)
            .await
    }
    .await;

    let _ = vm.kill_hard().await;
    let _ = nbd.shutdown().await;
    run_res
}

async fn capture_http_seed_clean_manifest(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed: &HttpServiceSeed,
    seed_dir: &Path,
    accel: VmAccel,
) -> Result<(Vec<FileExtentMap>, bool)> {
    if !seed.needs_env.is_empty()
        || has_redacted_request_fields(
            &seed.service,
            &seed.workload,
            seed.webhook.as_ref(),
            seed.byo.as_ref(),
            seed.fuzz.as_ref(),
        )
    {
        bail!("seed contains redacted secrets or needs_env");
    }
    anyhow::ensure!(
        seed.workload.ops <= MAX_HTTP_BASELINE_OPS,
        "seed workload.ops {} exceeds baseline cap ({MAX_HTTP_BASELINE_OPS})",
        seed.workload.ops
    );
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new_confined(
        cache_dir.map(Path::to_path_buf),
        Some(seed_dir.to_path_buf()),
    );
    let rd = resolve_and_verify_service_disks(&seed.service, &resolver, true)?;

    let tmp = TempDirGuard::new("diff-http")?;
    let nbd_sock = tmp.path().join("nbd.sock");
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::new(base_disk.clone()),
        NbdServerOptions::default(),
    )
    .await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), accel);
    vm_cfg.fs_type = seed.fs_type.as_str().to_string();
    vm_cfg.memory_mb = seed.service.memory_mb.clamp(192, 8192);
    vm_cfg.vcpus = seed.service.vcpus.clamp(1, 4);
    vm_cfg.rtc_base = seed.faults.rtc_base.clone();
    vm_cfg.tools_disk = rd.tools_disk.clone();
    vm_cfg.container_disks = rd.container_disks.clone();

    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).context("failed booting clean baseline VM for HttpServiceSeed diff");
        }
    };

    let run_res: Result<(Vec<FileExtentMap>, bool)> = async {
        let mock_endpoints = start_service_stack_with_mocks(
            &mut vm,
            &seed.service,
            &rd,
            accel,
            false,
            true,
            &[],
        )
        .await?;
        let base_url = format!("http://127.0.0.1:{}", seed.service.effective_port());

        if let Some(byo) = &seed.byo {
            let target = resolve_byo_exec_target(&byo.exec_in, &seed.service, &rd)?;
            let env = build_byo_env(
                &seed.service,
                byo,
                &rd,
                seed.faults.base_seed,
                &mock_endpoints,
            );
            let timeout_ms = if accel.is_tcg() {
                byo.workload_timeout_ms.saturating_mul(3).max(90_000)
            } else {
                byo.workload_timeout_ms
            };
            let out = vm
                .run_command_streaming(
                    target,
                    byo.workload_cmd.clone(),
                    env,
                    None,
                    None,
                    false,
                    true,
                    false,
                    false,
                    Vec::new(),
                    timeout_ms,
                    |_, _| {},
                )
                .await?;
            if !out.ok || out.timed_out || out.protocol_error.is_some() || out.exit_code != 0 {
                bail!(
                    "clean baseline BYO workload failed (exit={}, timed_out={}, proto_err={:?})",
                    out.exit_code,
                    out.timed_out,
                    out.protocol_error
                );
            }
        } else if let Some(fuzz) = &seed.fuzz {
            fuzz.validate()?;
            let plan = generate_http_stateful_plan(fuzz);
            for op in &plan {
                let url = format!("{base_url}{}", op.path);
                let mut headers = seed.service.headers.clone();
                for (k, v) in &fuzz.headers {
                    insert_header_ci(&mut headers, k, v.clone());
                }
                if let Some(etag) = &op.if_match {
                    insert_header_ci(&mut headers, "If-Match", etag.clone());
                }
                if let Some(ct) = &op.content_type {
                    insert_header_ci(&mut headers, "Content-Type", ct.clone());
                } else if op.body.as_ref().is_some_and(|b| !b.is_empty()) {
                    set_default_header_ci(
                        &mut headers,
                        "Content-Type",
                        "application/octet-stream".to_string(),
                    );
                }
                let body = op.body.as_deref().unwrap_or("");
                let (out, resp) =
                    send_http_via_vm(&mut vm, &op.method, &url, &headers, body, 1, 4_000).await?;
                if !out.ok || out.timed_out {
                    bail!("clean baseline fuzz request transport error/timeout");
                }
                if let Some(st) = resp.and_then(|r| r.status) {
                    if st >= 500 {
                        bail!("clean baseline fuzz request returned HTTP {st}");
                    }
                }
            }
        } else if let Some(wh) = &seed.webhook {
            let events = plan_webhook_events(seed.workload.ops.max(1), wh);
            let (mut_method, mut_path_tpl) = parse_method_path(&wh.mutate)?;
            for ev in &events {
                let path = render_template(
                    &mut_path_tpl,
                    &[
                        ("event_id", ev.event_id.clone()),
                        ("key", ev.event_id.clone()),
                        ("idempotency_key", ev.event_id.clone()),
                        ("seq", ev.seq.to_string()),
                    ],
                );
                let url = format!("{base_url}{path}");
                let mut headers = seed.service.headers.clone();
                insert_header_ci(&mut headers, "Content-Type", "application/json".to_string());
                if !wh.idempotency_header.trim().is_empty() {
                    insert_header_ci(&mut headers, &wh.idempotency_header, ev.event_id.clone());
                }
                let (out, resp) =
                    send_http_via_vm(&mut vm, &mut_method, &url, &headers, &ev.body, 1, 5_000)
                        .await?;
                if !out.ok || out.timed_out {
                    bail!("clean baseline webhook request transport error/timeout");
                }
                match resp.and_then(|r| r.status) {
                    Some(st) if (200..300).contains(&st) => {}
                    Some(st) => bail!("clean baseline webhook request returned HTTP {st}"),
                    None => bail!("clean baseline webhook request returned no HTTP status"),
                }
            }
        } else {
            let (seed_m, seed_p) = parse_method_path(&seed.workload.http.seed)?;
            let seed_url = format!("{base_url}{seed_p}");
            for acct in &seed.workload.accounts {
                let body = render_template(
                    &seed.workload.http.seed_body,
                    &[
                        ("account", acct.clone()),
                        ("initial_balance", seed.workload.initial_balance.to_string()),
                    ],
                );
                let (out, resp) = send_http_via_vm(
                    &mut vm,
                    &seed_m,
                    &seed_url,
                    &seed.service.headers,
                    &body,
                    1,
                    5_000,
                )
                .await?;
                if !out.ok || out.timed_out {
                    bail!("clean baseline ledger seed request transport error/timeout");
                }
                match resp.and_then(|r| r.status) {
                    Some(st) if (200..300).contains(&st) => {}
                    Some(st) => bail!("clean baseline ledger seed returned HTTP {st}"),
                    None => bail!("clean baseline ledger seed produced no HTTP response"),
                }
            }
            let transfers = plan_transfers(&seed.workload)?;
            let (tx_m, tx_p) = parse_method_path(&seed.workload.http.transfer)?;
            let tx_url = format!("{base_url}{tx_p}");
            for pt in &transfers {
                let body = render_template(
                    &seed.workload.http.transfer_body,
                    &[
                        ("from", pt.from.clone()),
                        ("to", pt.to.clone()),
                        ("amount", pt.amount.to_string()),
                        ("idempotency_key", pt.key.clone()),
                    ],
                );
                let mut headers = seed.service.headers.clone();
                insert_header_ci(
                    &mut headers,
                    &seed.workload.http.idempotency_header,
                    pt.key.clone(),
                );
                let (out, resp) =
                    send_http_via_vm(&mut vm, &tx_m, &tx_url, &headers, &body, 1, 5_000).await?;
                if !out.ok || out.timed_out {
                    bail!("clean baseline ledger transfer transport error/timeout");
                }
                if let Some(st) = resp.and_then(|r| r.status) {
                    if st >= 500 {
                        bail!("clean baseline ledger transfer returned HTTP {st}");
                    }
                }
            }
        }

        // Freeze running service processes briefly so `/mnt/data` files are snapshot-consistent
        // during writeback & hashing (no concurrent truncation or mid-write hash skew).
        if !seed.service.oneshot {
            let _ = vm.process_freeze(None, true, 15_000).await;
        }
        let _ = vm.trigger_writeback().await;
        vm.fiemap_scan_with_hashes(None, MAX_DIFF_FILES, false, true)
            .await
    }
    .await;

    let _ = vm.kill_hard().await;
    let _ = nbd.shutdown().await;
    run_res
}

fn resolve_cluster_base_disk(
    assets: &GuestAssets,
    caller_base_disk: &BaseDisk,
    seed_dir: &Path,
    fs_type: FsType,
    data_disk_img: Option<&str>,
    base_disk_sha256: &str,
) -> Result<BaseDisk> {
    if !base_disk_sha256.is_empty() && caller_base_disk.sha256() == base_disk_sha256 {
        return Ok(caller_base_disk.clone());
    }
    if let Some(raw_img) = data_disk_img.filter(|s| !s.trim().is_empty()) {
        let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
        let resolver = ArtifactResolver::new_confined(
            cache_dir.map(Path::to_path_buf),
            Some(seed_dir.to_path_buf()),
        );
        let expected_sha = (!base_disk_sha256.is_empty()).then_some(base_disk_sha256);
        if let Ok((resolved, _)) = resolver.resolve_and_verify(
            "cluster data_disk_img",
            raw_img,
            expected_sha,
            None,
            expected_sha.is_some(),
        ) {
            return BaseDisk::from_file(&resolved);
        }
        // Fallback to standard pinned guest base disks (e.g. base-ext4-256m.img / base-xfs.img)
        // if SHA matches; otherwise re-run confined resolver so caller gets the exact error.
        if let Ok(disk) = select_base_disk_for_fs(assets, caller_base_disk, fs_type, expected_sha) {
            return Ok(disk);
        }
        let (resolved, _) = resolver.resolve_and_verify(
            "cluster data_disk_img",
            raw_img,
            expected_sha,
            None,
            expected_sha.is_some(),
        )?;
        return BaseDisk::from_file(&resolved);
    }
    select_base_disk_for_fs(
        assets,
        caller_base_disk,
        fs_type,
        (!base_disk_sha256.is_empty()).then_some(base_disk_sha256),
    )
}

#[allow(clippy::too_many_arguments)]
async fn diff_cluster_disks(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed_dir: &Path,
    seed_kind: &str,
    target_name: &str,
    fs_type: FsType,
    accel: VmAccel,
    declared_nodes: &[u8],
    expected_sha_prefixes: &BTreeMap<u8, String>,
    exact_disks_rel: Option<&str>,
    redactor: &Redactor,
    start: Instant,
) -> Result<DiskDiffReport> {
    let rel = exact_disks_rel.ok_or_else(|| {
        anyhow::anyhow!(
            "{seed_kind} has no exact_disks_patch_file (.disks.json sidecar); re-run cluster gate to capture crashed node disks"
        )
    })?;
    let path = resolve_confined_rel_path(seed_dir, rel)?;
    let sidecar: ClusterDisksSidecar =
        serde_json::from_str(&read_file_capped(&path, MAX_SIDECAR_FILE_BYTES)?)
            .with_context(|| format!("invalid ClusterDisksSidecar JSON in {}", path.display()))?;
    if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&sidecar.schema_version) {
        bail!(
            "unsupported ClusterDisksSidecar schema_version {} (supported {}..={})",
            sidecar.schema_version,
            MIN_SUPPORTED_SCHEMA_VERSION,
            SCHEMA_VERSION
        );
    }
    if sidecar.node_patches.is_empty() {
        bail!("cluster disks sidecar {} contains 0 node disks", path.display());
    }

    // Restrict cluster diff strictly to declared seed node IDs (bounded by MAX_CLUSTER_DIFF_NODES)
    // so a crafted `.disks.json` with 255 keys cannot spawn 255 VMs.
    let total_matching_nodes = if declared_nodes.is_empty() {
        sidecar.node_patches.len()
    } else {
        declared_nodes
            .iter()
            .filter(|id| sidecar.node_patches.contains_key(id))
            .count()
    };
    let mut node_ids: Vec<u8> = if declared_nodes.is_empty() {
        sidecar
            .node_patches
            .keys()
            .copied()
            .take(MAX_CLUSTER_DIFF_NODES)
            .collect()
    } else {
        declared_nodes
            .iter()
            .copied()
            .filter(|id| sidecar.node_patches.contains_key(id))
            .take(MAX_CLUSTER_DIFF_NODES)
            .collect()
    };
    node_ids.sort_unstable();
    node_ids.dedup();
    if node_ids.is_empty() {
        bail!(
            "cluster disks sidecar {} contains none of the seed's declared node IDs ({declared_nodes:?})",
            path.display()
        );
    }

    let mut per_node_files: Vec<(u8, SnapshotScanResult, BTreeSet<u64>)> = Vec::new();
    let mut node_diffs = Vec::new();
    let mut notes = Vec::new();
    if total_matching_nodes > node_ids.len() {
        notes.push(format!(
            "cluster disk diff capped at {MAX_CLUSTER_DIFF_NODES} of {total_matching_nodes} recorded node disks"
        ));
    }
    let mut any_mount_err = None;
    let mut any_degraded = None;
    let mut all_mount_ok = true;
    let mut total_dirty = 0usize;
    let mut total_attr = 0usize;

    for node_id in node_ids {
        let patch = &sidecar.node_patches[&node_id];
        if let Some(exp_prefix) = expected_sha_prefixes.get(&node_id) {
            if !exp_prefix.is_empty() && !patch.post_crash_sha256.starts_with(exp_prefix) {
                bail!(
                    "cluster disks sidecar node-{node_id} post_crash_sha256 ({}) does not match seed prefix ({exp_prefix})",
                    &patch.post_crash_sha256[..patch.post_crash_sha256.len().min(16)]
                );
            }
        }
        let snap = patch.apply_to_base(base_disk.clone())?;
        let dirty_set: BTreeSet<u64> = snap.iter_sectors().map(|(s, _)| s).collect();
        let scan = scan_snapshot_readonly(assets, accel, fs_type, &snap).await?;
        let mut attr_set = BTreeSet::new();
        let mut zero_cnt = 0usize;
        for f in &scan.files {
            collect_file_dirty_sectors(f, &dirty_set, &mut attr_set);
            if f.all_zero {
                zero_cnt += 1;
            }
        }
        if !scan.mount_ok {
            all_mount_ok = false;
            if any_mount_err.is_none() {
                any_mount_err = scan
                    .mount_err
                    .as_deref()
                    .map(|m| format!("node {node_id}: {}", redactor.scrub_untrusted_output(m)));
            }
        }
        if let Some(deg) = &scan.fs_degraded {
            if any_degraded.is_none() {
                any_degraded = Some(format!(
                    "node {node_id}: {}",
                    redactor.scrub_untrusted_output(deg)
                ));
            }
        }
        if scan.truncated {
            notes.push(format!(
                "node {node_id}: file manifest truncated at {MAX_DIFF_FILES} files"
            ));
        }
        total_dirty += dirty_set.len();
        total_attr += attr_set.len();
        node_diffs.push(ClusterNodeDiskSummary {
            node_id,
            mount_ok: scan.mount_ok,
            mount_err: scan
                .mount_err
                .as_deref()
                .map(|m| redactor.scrub_untrusted_output(m)),
            fs_degraded: scan
                .fs_degraded
                .as_deref()
                .map(|m| redactor.scrub_untrusted_output(m)),
            dirty_sectors_total: dirty_set.len(),
            dirty_sectors_attributed: attr_set.len(),
            file_count: scan.files.len(),
            all_zero_file_count: zero_cnt,
        });
        per_node_files.push((node_id, scan, dirty_set));
    }

    // Choose the healthiest reference node: mounted > non-degraded > fewest all-zero files > most files > lowest node_id.
    let ref_idx = per_node_files
        .iter()
        .enumerate()
        .max_by_key(|(_, (nid, scan, _))| {
            let zero_cnt = scan.files.iter().filter(|f| f.all_zero).count();
            (
                scan.mount_ok,
                scan.fs_degraded.is_none(),
                Reverse(zero_cnt),
                scan.files.len(),
                Reverse(*nid),
            )
        })
        .map(|(i, _)| i)
        .unwrap_or(0);
    let ref_node_id = per_node_files[ref_idx].0;
    let ref_files = &per_node_files[ref_idx].1.files;
    if per_node_files.len() == 1 {
        notes.push(format!(
            "single-node cluster diff inspected node {ref_node_id} crashed disk inventory ({} files)",
            ref_files.len()
        ));
    } else {
        notes.push(format!(
            "cluster cross-node diff compares peer node disks against healthiest reference node {ref_node_id}"
        ));
    }

    let mut missing_files = Vec::new();
    let mut all_zero_files = Vec::new();
    let mut truncated_or_shrunk_files = Vec::new();
    let mut modified_or_corrupted_files = Vec::new();
    let mut extra_uncleaned_files = Vec::new();
    let mut identical_file_count = 0usize;
    let mut compared_peer_file_count = 0usize;

    // Report all-zero files independently for EVERY mounted node (so simultaneous crashes on ref
    // and peer never mask each other!).
    for (nid, scan, dirty_set) in &per_node_files {
        if !scan.mount_ok {
            continue;
        }
        for f in &scan.files {
            if f.all_zero {
                let mut dummy = BTreeSet::new();
                let dcnt = collect_file_dirty_sectors(f, dirty_set, &mut dummy);
                let unwr = count_unwritten_extents(f);
                all_zero_files.push(FileDiffEntry {
                    rel_path: format!("node-{nid}:{}", redactor.scrub_untrusted_output(&f.rel_path)),
                    clean_size: None,
                    crashed_size: Some(f.size_bytes),
                    clean_sha256_prefix: None,
                    crashed_sha256_prefix: sha_prefix(f.content_sha256.as_deref()),
                    all_zero_crashed: true,
                    unwritten_extents_crashed: unwr,
                    dirty_sectors_in_extents: dcnt,
                    differing_4k_pages: Vec::new(),
                    diagnosis: format!(
                        "all-zero file on node {nid} ({} B, {unwr} unwritten extent(s))",
                        f.size_bytes
                    ),
                });
            }
        }
    }

    for (idx, (nid, scan, dirty_set)) in per_node_files.iter().enumerate() {
        if idx == ref_idx || !scan.mount_ok {
            continue;
        }
        compared_peer_file_count += scan.files.len();
        let parts =
            compute_manifest_diff(ref_files, &scan.files, dirty_set, "cluster_nodes", redactor);
        identical_file_count += parts.identical_file_count;
        let prefix = |mut e: FileDiffEntry| -> FileDiffEntry {
            e.rel_path = format!("node-{nid}:{}", e.rel_path);
            e
        };
        missing_files.extend(parts.missing_files.into_iter().map(prefix));
        truncated_or_shrunk_files.extend(parts.truncated_or_shrunk_files.into_iter().map(prefix));
        modified_or_corrupted_files
            .extend(parts.modified_or_corrupted_files.into_iter().map(prefix));
        extra_uncleaned_files.extend(parts.extra_uncleaned_files.into_iter().map(prefix));
        notes.extend(parts.notes.into_iter().map(|n| format!("node-{nid}: {n}")));
    }

    Ok(DiskDiffReport {
        schema_version: SCHEMA_VERSION,
        seed_kind: seed_kind.to_string(),
        target: redactor.scrub_untrusted_output(target_name),
        fs_type,
        baseline_kind: "cluster_nodes".to_string(),
        crashed_mount_ok: all_mount_ok,
        crashed_mount_err: any_mount_err,
        crashed_fs_degraded: any_degraded,
        dirty_sectors_total: total_dirty,
        dirty_sectors_attributed_to_files: total_attr,
        dirty_sectors_unattributed_metadata: total_dirty.saturating_sub(total_attr),
        clean_file_count: ref_files.len(),
        crashed_file_count: if per_node_files.len() == 1 {
            ref_files.len()
        } else {
            compared_peer_file_count
        },
        identical_file_count,
        missing_files,
        all_zero_files,
        truncated_or_shrunk_files,
        modified_or_corrupted_files,
        extra_uncleaned_files,
        node_diffs,
        notes,
        wall_ms: start.elapsed().as_millis() as u64,
    })
}

/// Run a clean-vs-crashed forensic disk & FIEMAP extent diff on ANY Nemesis seed
/// (`bug.seed`, `http_service_seed`, `cluster_seed`, or `cluster_byo_seed`).
pub async fn run_seed_diff(
    assets: &GuestAssets,
    caller_base_disk: &BaseDisk,
    seed_path: &Path,
    opts: &DiffOptions,
    redactor: &Redactor,
) -> Result<DiskDiffReport> {
    let start = Instant::now();
    let raw = read_file_capped(seed_path, MAX_SEED_FILE_BYTES)
        .with_context(|| format!("failed reading seed {}", seed_path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in seed {}", seed_path.display()))?;
    let seed_redactor = build_seed_redactor_from_value(&val, redactor);
    let seed_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    match val.get("kind").and_then(|k| k.as_str()) {
        Some("http_service_seed") => {
            let seed: HttpServiceSeed = serde_json::from_value(val)?;
            if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version) {
                bail!(
                    "unsupported http_service_seed schema_version {} (supported {}..={})",
                    seed.schema_version,
                    MIN_SUPPORTED_SCHEMA_VERSION,
                    SCHEMA_VERSION
                );
            }
            seed.validate_workload_hash()?;
            let patch_rel = seed.exact_disk_patch_file.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "http_service_seed {} has no exact_disk_patch_file (.cow.json sidecar); live-only failures have no crashed disk to diff",
                    seed_path.display()
                )
            })?;
            let patch_path = resolve_confined_rel_path(seed_dir, patch_rel)?;
            let patch: CowDiskPatch =
                serde_json::from_str(&read_file_capped(&patch_path, MAX_SIDECAR_FILE_BYTES)?)?;
            let expected_base_sha = (!seed.base_disk_sha256.is_empty())
                .then_some(seed.base_disk_sha256.as_str())
                .or_else(|| (!patch.base_sha256.is_empty()).then_some(patch.base_sha256.as_str()));
            let base_disk = select_base_disk_for_fs(
                assets,
                caller_base_disk,
                seed.fs_type,
                expected_base_sha,
            )?;
            let crashed_snap = patch.apply_to_base(base_disk.clone())?;
            let dirty_set: BTreeSet<u64> = crashed_snap.iter_sectors().map(|(s, _)| s).collect();
            let accel = opts.accel_override.unwrap_or(seed.accel);

            let crashed_scan =
                scan_snapshot_readonly(assets, accel, seed.fs_type, &crashed_snap).await?;
            let mut notes = Vec::new();
            if crashed_scan.truncated {
                notes.push(format!(
                    "crashed disk file manifest truncated at {MAX_DIFF_FILES} files"
                ));
            }
            if seed.expected_failure.phase.starts_with("barrier_flush_") {
                notes.push(format!(
                    "crashed disk was cut mid-workload at {}; files created after that barrier will appear in missing_files",
                    seed_redactor.scrub_untrusted_output(&seed.expected_failure.phase)
                ));
            }

            let (clean_files, baseline_kind) = if opts.crashed_only {
                notes.push("clean baseline skipped (--crashed-only); showing crashed disk inventory against empty base disk".to_string());
                (Vec::new(), "base_disk_only")
            } else {
                match capture_http_seed_clean_manifest(assets, &base_disk, &seed, seed_dir, accel)
                    .await
                {
                    Ok((files, trunc)) => {
                        if trunc {
                            notes.push(format!(
                                "clean baseline file manifest truncated at {MAX_DIFF_FILES} files"
                            ));
                        }
                        (files, "clean_workload")
                    }
                    Err(e) => {
                        notes.push(format!(
                            "clean baseline boot skipped ({}); showing crashed disk inventory against empty base disk",
                            seed_redactor.scrub_untrusted_output(&format!("{e:#}"))
                        ));
                        (Vec::new(), "base_disk_only")
                    }
                }
            };

            let mut parts = compute_manifest_diff(
                &clean_files,
                &crashed_scan.files,
                &dirty_set,
                baseline_kind,
                &seed_redactor,
            );
            notes.append(&mut parts.notes);

            Ok(DiskDiffReport {
                schema_version: SCHEMA_VERSION,
                seed_kind: "http_service_seed".to_string(),
                target: seed_redactor.scrub_untrusted_output(&seed.service.name),
                fs_type: seed.fs_type,
                baseline_kind: baseline_kind.to_string(),
                crashed_mount_ok: crashed_scan.mount_ok,
                crashed_mount_err: crashed_scan
                    .mount_err
                    .as_deref()
                    .map(|m| seed_redactor.scrub_untrusted_output(m)),
                crashed_fs_degraded: crashed_scan
                    .fs_degraded
                    .as_deref()
                    .map(|m| seed_redactor.scrub_untrusted_output(m)),
                dirty_sectors_total: parts.dirty_sectors_total,
                dirty_sectors_attributed_to_files: parts.dirty_sectors_attributed_to_files,
                dirty_sectors_unattributed_metadata: parts.dirty_sectors_unattributed_metadata,
                clean_file_count: parts.clean_file_count,
                crashed_file_count: parts.crashed_file_count,
                identical_file_count: parts.identical_file_count,
                missing_files: parts.missing_files,
                all_zero_files: parts.all_zero_files,
                truncated_or_shrunk_files: parts.truncated_or_shrunk_files,
                modified_or_corrupted_files: parts.modified_or_corrupted_files,
                extra_uncleaned_files: parts.extra_uncleaned_files,
                node_diffs: Vec::new(),
                notes,
                wall_ms: start.elapsed().as_millis() as u64,
            })
        }
        Some("cluster_seed") => {
            let seed: ClusterSeed = serde_json::from_value(val)?;
            if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version) {
                bail!(
                    "unsupported cluster_seed schema_version {} (supported {}..={})",
                    seed.schema_version,
                    MIN_SUPPORTED_SCHEMA_VERSION,
                    SCHEMA_VERSION
                );
            }
            seed.verify_workload_integrity()?;
            let base_disk = resolve_cluster_base_disk(
                assets,
                caller_base_disk,
                seed_dir,
                seed.fs_type,
                seed.target.data_disk_img.as_deref(),
                &seed.base_disk_sha256,
            )?;
            let accel = opts.accel_override.unwrap_or(seed.accel);
            diff_cluster_disks(
                assets,
                &base_disk,
                seed_dir,
                "cluster_seed",
                &seed.target.name,
                seed.fs_type,
                accel,
                &seed.topology.server_nodes,
                &seed.summary.node_crash_disk_sha_prefixes,
                seed.exact_disks_patch_file.as_deref(),
                &seed_redactor,
                start,
            )
            .await
        }
        Some("cluster_byo_seed") => {
            let seed: ClusterByoSeed = serde_json::from_value(val)?;
            if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version) {
                bail!(
                    "unsupported cluster_byo_seed schema_version {} (supported {}..={})",
                    seed.schema_version,
                    MIN_SUPPORTED_SCHEMA_VERSION,
                    SCHEMA_VERSION
                );
            }
            seed.verify_workload_integrity()?;
            let base_disk = resolve_cluster_base_disk(
                assets,
                caller_base_disk,
                seed_dir,
                seed.fs_type,
                seed.data_disk_img.as_deref(),
                &seed.base_disk_sha256,
            )?;
            let accel = opts.accel_override.unwrap_or(seed.accel);
            let declared_nodes: Vec<u8> = seed.nodes.iter().map(|n| n.id).collect();
            diff_cluster_disks(
                assets,
                &base_disk,
                seed_dir,
                "cluster_byo_seed",
                &seed.name,
                seed.fs_type,
                accel,
                &declared_nodes,
                &seed.summary.node_crash_disk_sha_prefixes,
                seed.exact_disks_patch_file.as_deref(),
                &seed_redactor,
                start,
            )
            .await
        }
        Some(other) => bail!("unsupported seed kind {other:?} in {}", seed_path.display()),
        None => {
            let seed: BugSeed = serde_json::from_value(val)?;
            seed.validate()?;
            validate_workload_spec(&seed.workload)?;
            let accel = opts.accel_override.unwrap_or(seed.crash.accel);
            let mut notes = Vec::new();

            let (base_disk, crashed_snap) = if let Some(patch_rel) =
                seed.exact_disk_patch_file.as_deref()
            {
                let patch_path = resolve_confined_rel_path(seed_dir, patch_rel)?;
                let patch: CowDiskPatch = serde_json::from_str(&read_file_capped(
                    &patch_path,
                    MAX_SIDECAR_FILE_BYTES,
                )?)?;
                if !seed.nbd_summary.post_crash_disk_sha256.is_empty()
                    && patch.post_crash_sha256 != seed.nbd_summary.post_crash_disk_sha256
                {
                    bail!(
                        "bug.seed exact_disk_patch_file SHA-256 mismatch: sidecar post_crash_sha256={} != seed post_crash_disk_sha256={}",
                        patch.post_crash_sha256,
                        seed.nbd_summary.post_crash_disk_sha256
                    );
                }
                let expected_base_sha = (!seed.nbd_summary.base_disk_sha256.is_empty())
                    .then_some(seed.nbd_summary.base_disk_sha256.as_str())
                    .or_else(|| {
                        (!patch.base_sha256.is_empty()).then_some(patch.base_sha256.as_str())
                    });
                let bd = select_base_disk_for_fs(
                    assets,
                    caller_base_disk,
                    seed.crash.fs_type,
                    expected_base_sha,
                )?;
                let snap = patch.apply_to_base(bd.clone())?;
                (bd, snap)
            } else {
                let bd = select_base_disk_for_fs(
                    assets,
                    caller_base_disk,
                    seed.crash.fs_type,
                    (!seed.nbd_summary.base_disk_sha256.is_empty())
                        .then_some(seed.nbd_summary.base_disk_sha256.as_str()),
                )?;
                // No `.cow.json` sidecar: re-run the seed live to obtain the crashed disk snapshot.
                let mut crash = seed.crash.clone();
                crash.accel = accel;
                let mut target = seed.target.clone();
                if let TargetSpec::GenericPack {
                    ref mut tools_img,
                    ref tools_sha256,
                    ..
                } = target
                {
                    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
                    let resolver = ArtifactResolver::new_confined(
                        cache_dir.map(Path::to_path_buf),
                        Some(seed_dir.to_path_buf()),
                    );
                    let (resolved, _) = resolver.resolve_and_verify(
                        "GenericPack tools_img",
                        tools_img,
                        tools_sha256.as_deref(),
                        None,
                        true,
                    )?;
                    *tools_img = resolved.display().to_string();
                }
                let trial =
                    run_trial(assets, &bd, target, seed.workload.clone(), crash).await?;
                notes.push(
                    "seed lacked .cow.json sidecar; re-ran crash trial live to materialize crashed disk"
                        .to_string(),
                );
                let snap = if let Some(ref patch) = trial.exact_disk_patch {
                    patch.apply_to_base(bd.clone())?
                } else {
                    trial.crash_outcome.snapshot
                };
                (bd, snap)
            };

            let dirty_set: BTreeSet<u64> = crashed_snap.iter_sectors().map(|(s, _)| s).collect();
            let crashed_scan =
                scan_snapshot_readonly(assets, accel, seed.crash.fs_type, &crashed_snap).await?;
            if crashed_scan.truncated {
                notes.push(format!(
                    "crashed disk file manifest truncated at {MAX_DIFF_FILES} files"
                ));
            }
            if seed.crash.freeze_before_flush.is_some() {
                notes.push(format!(
                    "crashed disk froze before flush #{}; files created by later ops appear in missing_files",
                    seed.crash.freeze_before_flush.unwrap_or(0)
                ));
            }

            let (clean_files, baseline_kind) = if opts.crashed_only {
                notes.push("clean baseline skipped (--crashed-only); showing crashed disk inventory against empty base disk".to_string());
                (Vec::new(), "base_disk_only")
            } else {
                match capture_bug_seed_clean_manifest(assets, &base_disk, &seed, seed_dir, accel)
                    .await
                {
                    Ok((files, trunc)) => {
                        if trunc {
                            notes.push(format!(
                                "clean baseline file manifest truncated at {MAX_DIFF_FILES} files"
                            ));
                        }
                        (files, "clean_workload")
                    }
                    Err(e) => {
                        notes.push(format!(
                            "clean baseline boot skipped ({}); showing crashed disk inventory against empty base disk",
                            seed_redactor.scrub_untrusted_output(&format!("{e:#}"))
                        ));
                        (Vec::new(), "base_disk_only")
                    }
                }
            };

            let mut parts = compute_manifest_diff(
                &clean_files,
                &crashed_scan.files,
                &dirty_set,
                baseline_kind,
                &seed_redactor,
            );
            notes.append(&mut parts.notes);

            Ok(DiskDiffReport {
                schema_version: SCHEMA_VERSION,
                seed_kind: "bug_seed".to_string(),
                target: seed_redactor.scrub_untrusted_output(&seed.target.short_name()),
                fs_type: seed.crash.fs_type,
                baseline_kind: baseline_kind.to_string(),
                crashed_mount_ok: crashed_scan.mount_ok,
                crashed_mount_err: crashed_scan
                    .mount_err
                    .as_deref()
                    .map(|m| seed_redactor.scrub_untrusted_output(m)),
                crashed_fs_degraded: crashed_scan
                    .fs_degraded
                    .as_deref()
                    .map(|m| seed_redactor.scrub_untrusted_output(m)),
                dirty_sectors_total: parts.dirty_sectors_total,
                dirty_sectors_attributed_to_files: parts.dirty_sectors_attributed_to_files,
                dirty_sectors_unattributed_metadata: parts.dirty_sectors_unattributed_metadata,
                clean_file_count: parts.clean_file_count,
                crashed_file_count: parts.crashed_file_count,
                identical_file_count: parts.identical_file_count,
                missing_files: parts.missing_files,
                all_zero_files: parts.all_zero_files,
                truncated_or_shrunk_files: parts.truncated_or_shrunk_files,
                modified_or_corrupted_files: parts.modified_or_corrupted_files,
                extra_uncleaned_files: parts.extra_uncleaned_files,
                node_diffs: Vec::new(),
                notes,
                wall_ms: start.elapsed().as_millis() as u64,
            })
        }
    }
}

/// Atomically persist a redacted `diff.json` file.
pub fn write_diff_json_atomic(
    path: &Path,
    report: &DiskDiffReport,
    redactor: &Redactor,
) -> Result<()> {
    let mut val = serde_json::to_value(report)?;
    redactor.scrub_json_value(&mut val);
    let json = serde_json::to_string_pretty(&val)?;
    write_bytes_atomic(path, json.as_bytes())
}

/// Render a crisp human-readable terminal diff summary for `nemesis diff`.
pub fn format_disk_diff_human(r: &DiskDiffReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "=== Nemesis Forensic Disk Diff ({}, target={}, fs={}, {}ms) ===",
        r.seed_kind,
        r.target,
        r.fs_type.as_str(),
        r.wall_ms
    );
    let _ = writeln!(
        out,
        "Baseline:       {} (clean_files={}, crashed_files={}, identical={})",
        r.baseline_kind, r.clean_file_count, r.crashed_file_count, r.identical_file_count
    );
    let _ = writeln!(
        out,
        "Crashed Mount:  mount_ok={}{}",
        r.crashed_mount_ok,
        r.crashed_mount_err
            .as_deref()
            .map(|e| format!(" err={e}"))
            .unwrap_or_default()
    );
    if let Some(deg) = &r.crashed_fs_degraded {
        let _ = writeln!(out, "FS Health:      DEGRADED ({deg})");
    }
    let _ = writeln!(
        out,
        "Dirty Sectors:  total={} (file_extents={}, fs_metadata/journal={})",
        r.dirty_sectors_total,
        r.dirty_sectors_attributed_to_files,
        r.dirty_sectors_unattributed_metadata
    );

    if !r.node_diffs.is_empty() {
        let _ = writeln!(out, "\nCluster Node Disks ({}):", r.node_diffs.len());
        for nd in &r.node_diffs {
            let _ = writeln!(
                out,
                "  node-{}: mount_ok={} files={} all_zero={} dirty_sectors={} (file_extents={}){}{}",
                nd.node_id,
                nd.mount_ok,
                nd.file_count,
                nd.all_zero_file_count,
                nd.dirty_sectors_total,
                nd.dirty_sectors_attributed,
                nd.mount_err
                    .as_deref()
                    .map(|e| format!(" mount_err={e}"))
                    .unwrap_or_default(),
                nd.fs_degraded
                    .as_deref()
                    .map(|d| format!(" FS_DEGRADED={d}"))
                    .unwrap_or_default()
            );
        }
    }

    let write_section = |buf: &mut String, title: &str, entries: &[FileDiffEntry]| {
        if entries.is_empty() {
            return;
        }
        let _ = writeln!(buf, "\n{title} ({}):", entries.len());
        for e in entries {
            let clean_s = e
                .clean_size
                .map(|sz| {
                    format!(
                        "{sz}B/{}",
                        e.clean_sha256_prefix.as_deref().unwrap_or("-")
                    )
                })
                .unwrap_or_else(|| "absent".to_string());
            let crash_s = e
                .crashed_size
                .map(|sz| {
                    format!(
                        "{sz}B/{}",
                        e.crashed_sha256_prefix.as_deref().unwrap_or("-")
                    )
                })
                .unwrap_or_else(|| "absent".to_string());
            let _ = writeln!(
                buf,
                "  - {}  [clean: {} -> crashed: {}] (dirty_sec={}, unwr_ext={})",
                e.rel_path,
                clean_s,
                crash_s,
                e.dirty_sectors_in_extents,
                e.unwritten_extents_crashed
            );
            let _ = writeln!(buf, "      diagnosis: {}", e.diagnosis);
        }
    };

    write_section(&mut out, "MISSING FILES (lost on crash)", &r.missing_files);
    write_section(
        &mut out,
        "ALL-ZERO FILES (unflushed / unwritten extents)",
        &r.all_zero_files,
    );
    write_section(
        &mut out,
        "TRUNCATED / SHRUNK FILES",
        &r.truncated_or_shrunk_files,
    );
    write_section(
        &mut out,
        "MODIFIED / CORRUPTED FILES",
        &r.modified_or_corrupted_files,
    );
    let extra_title = if r.baseline_kind == "base_disk_only" {
        "CRASHED DISK INVENTORY (no clean baseline run)"
    } else if r.baseline_kind == "cluster_nodes" {
        "EXTRA FILES (present on peer, absent on reference node)"
    } else {
        "EXTRA / UNCLEANED FILES"
    };
    write_section(&mut out, extra_title, &r.extra_uncleaned_files);

    if r.total_anomalies() == 0
        && r.extra_uncleaned_files.is_empty()
        && r.crashed_mount_ok
    {
        let _ = writeln!(out, "\nNo file-level divergences detected under /mnt/data.");
    }

    if !r.notes.is_empty() {
        let _ = writeln!(out, "\nNotes:");
        for n in &r.notes {
            let _ = writeln!(out, "  * {n}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nemesis_protocol::FileExtent;

    #[allow(clippy::too_many_arguments)]
    fn mk_file(
        path: &str,
        size: u64,
        sha: &str,
        pages: &[&str],
        phys_sec: u64,
        len_bytes: u64,
        flags: u32,
        all_zero: bool,
    ) -> FileExtentMap {
        FileExtentMap {
            rel_path: path.to_string(),
            size_bytes: size,
            extents: if len_bytes > 0 {
                vec![FileExtent {
                    logical_offset: 0,
                    physical_offset: phys_sec * 512,
                    length: len_bytes,
                    flags,
                    vfs_all_zero: all_zero.then_some(true),
                }]
            } else {
                Vec::new()
            },
            content_sha256: Some(sha.to_string()),
            page_hashes: pages.iter().map(|s| s.to_string()).collect(),
            all_zero,
            hash_skipped: false,
            read_error: None,
            extents_truncated: false,
        }
    }

    #[test]
    fn manifest_diff_classifies_missing_zero_truncated_modified_extra_and_attributes_sectors() {
        let mut redactor = Redactor::new();
        redactor.taint_value("sk_live_secret_token");

        let clean = vec![
            mk_file("kv/k01.val", 64, "aaaa1111aaaa1111", &["p0a"], 100, 4096, 0, false),
            mk_file("kv/k02.val", 4096, "bbbb2222bbbb2222", &["p0b"], 108, 4096, 0, false),
            mk_file("blob.bin", 8192, "cccc3333cccc3333", &["p0c", "p1c"], 120, 8192, 0, false),
            mk_file("db.wal", 8192, "dddd4444dddd4444", &["p0d", "p1d"], 140, 8192, 0, false),
            mk_file("same.dat", 128, "eeee5555eeee5555", &["p0e"], 160, 4096, 0, false),
        ];
        let crashed = vec![
            // k01.val missing!
            // k02.val truncated to 0 bytes (O_TRUNC crash)!
            mk_file("kv/k02.val", 0, "e3b0c44298fc1c14", &[], 0, 0, 0, false),
            // blob.bin all-zero unwritten extent!
            mk_file(
                "blob.bin",
                8192,
                "0000000000000000",
                &["z0", "z1"],
                120,
                8192,
                FIEMAP_EXTENT_UNWRITTEN,
                true,
            ),
            // db.wal page 1 torn!
            mk_file("db.wal", 8192, "ffff9999ffff9999", &["p0d", "TORN"], 140, 8192, 0, false),
            // same.dat identical!
            mk_file("same.dat", 128, "eeee5555eeee5555", &["p0e"], 160, 4096, 0, false),
            // orphan temp file with tainted secret in path!
            mk_file(
                "sk_live_secret_token.tmp",
                512,
                "9999000099990000",
                &["pt"],
                200,
                4096,
                0,
                false,
            ),
        ];

        // 10 dirty sectors: 4 in db.wal (140..144), 2 in orphan tmp (200..202), 4 in FS journal (2..6)
        let dirty: BTreeSet<u64> = [2, 3, 4, 5, 140, 141, 142, 143, 200, 201].into_iter().collect();

        let parts = compute_manifest_diff(&clean, &crashed, &dirty, "clean_workload", &redactor);
        assert_eq!(parts.identical_file_count, 1);
        assert_eq!(parts.missing_files.len(), 1);
        assert_eq!(parts.missing_files[0].rel_path, "kv/k01.val");
        assert!(parts.missing_files[0].diagnosis.contains("parent-dir fsync"));

        assert_eq!(parts.truncated_or_shrunk_files.len(), 1);
        assert_eq!(parts.truncated_or_shrunk_files[0].rel_path, "kv/k02.val");
        assert!(parts.truncated_or_shrunk_files[0].diagnosis.contains("0-byte truncation"));

        assert_eq!(parts.all_zero_files.len(), 1);
        assert_eq!(parts.all_zero_files[0].rel_path, "blob.bin");
        assert_eq!(parts.all_zero_files[0].unwritten_extents_crashed, 1);
        assert!(parts.all_zero_files[0].diagnosis.contains("unwritten extent"));

        assert_eq!(parts.modified_or_corrupted_files.len(), 1);
        assert_eq!(parts.modified_or_corrupted_files[0].rel_path, "db.wal");
        assert_eq!(parts.modified_or_corrupted_files[0].differing_4k_pages, vec![1]);
        assert_eq!(parts.modified_or_corrupted_files[0].dirty_sectors_in_extents, 4);

        assert_eq!(parts.extra_uncleaned_files.len(), 1);
        assert!(!parts.extra_uncleaned_files[0].rel_path.contains("sk_live_secret_token"));
        assert!(parts.extra_uncleaned_files[0].diagnosis.contains("orphan"));

        assert_eq!(parts.dirty_sectors_total, 10);
        assert_eq!(parts.dirty_sectors_attributed_to_files, 6);
        assert_eq!(parts.dirty_sectors_unattributed_metadata, 4);
    }

    #[test]
    fn manifest_diff_handles_read_eio_hash_skipped_and_base_disk_only_cleanly() {
        let redactor = Redactor::new();
        let mut eio_crashed = mk_file("corrupt.wal", 4096, "0000", &[], 10, 4096, 0, false);
        eio_crashed.content_sha256 = None;
        eio_crashed.read_error = Some("pread error at offset 0: Input/output error".into());

        let mut clean_skipped = mk_file("prealloc.wal", 4096, "0000", &[], 20, 4096, 0, false);
        clean_skipped.content_sha256 = None;
        clean_skipped.hash_skipped = true;
        let crashed_zero = mk_file("prealloc.wal", 4096, "0000", &["z"], 20, 4096, 0, true);

        let clean = vec![
            mk_file("corrupt.wal", 4096, "aaaa1111aaaa1111", &["p0"], 10, 4096, 0, false),
            clean_skipped,
        ];
        let crashed = vec![eio_crashed, crashed_zero];
        let parts =
            compute_manifest_diff(&clean, &crashed, &BTreeSet::new(), "clean_workload", &redactor);

        // EIO unreadable file MUST land in modified_or_corrupted_files, never silent!
        assert_eq!(parts.modified_or_corrupted_files.len(), 1);
        assert_eq!(parts.modified_or_corrupted_files[0].rel_path, "corrupt.wal");
        assert!(parts.modified_or_corrupted_files[0]
            .diagnosis
            .contains("unreadable corrupted"));
        // clean.hash_skipped + crashed.all_zero MUST NOT false-positive into all_zero_files!
        assert!(parts.all_zero_files.is_empty());

        // base_disk_only normal files go to inventory, NOT total_anomalies().
        let inv_only = vec![mk_file("ok.db", 128, "1234", &["p0"], 30, 4096, 0, false)];
        let bparts =
            compute_manifest_diff(&[], &inv_only, &BTreeSet::new(), "base_disk_only", &redactor);
        let rep = DiskDiffReport {
            schema_version: SCHEMA_VERSION,
            seed_kind: "bug_seed".into(),
            target: "t".into(),
            fs_type: FsType::Ext4,
            baseline_kind: "base_disk_only".into(),
            crashed_mount_ok: true,
            crashed_mount_err: None,
            crashed_fs_degraded: None,
            dirty_sectors_total: 0,
            dirty_sectors_attributed_to_files: 0,
            dirty_sectors_unattributed_metadata: 0,
            clean_file_count: 0,
            crashed_file_count: 1,
            identical_file_count: 0,
            missing_files: bparts.missing_files,
            all_zero_files: bparts.all_zero_files,
            truncated_or_shrunk_files: bparts.truncated_or_shrunk_files,
            modified_or_corrupted_files: bparts.modified_or_corrupted_files,
            extra_uncleaned_files: bparts.extra_uncleaned_files,
            node_diffs: Vec::new(),
            notes: Vec::new(),
            wall_ms: 1,
        };
        assert_eq!(rep.extra_uncleaned_files.len(), 1);
        assert_eq!(rep.total_anomalies(), 0);
    }
}
