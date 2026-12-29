use crate::schema::{FailureSignature, FsType};
use nemesis_nbd::DurableSnapshot;
use nemesis_protocol::{FileExtentMap, FIEMAP_EXTENT_UNWRITTEN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    MountFailure,
    IntegrityCorruption,
    LostAcknowledgedWrite,
    CorruptedWriteValue,
    ZombieDeletedKey,
    NonAtomicTransaction,
    LinearizabilityViolation,
    ConservationViolation,
    NegativeBalance,
    IdempotencyViolation,
    LostCommittedTransfer,
    RejectedTransferApplied,
    DivergentClusterState,
    QuorumUnavailable,
    RecoveryHealthViolation,
    /// Reserved v2 variant: Linux/FS kernel quirk detected via FIEMAP/physical-sector diff.
    KernelFsQuirk,
    /// Reserved v2 variant: external mock side-effects diverged from durable DB state.
    ExternalSideEffectDivergence,
    /// Reserved v2 variant: BYO `verify_cmd` failed after crash recovery.
    VerifyCmdFailed,
    /// v3 Antithesis-style safety property (`always` / `always_or_unreachable`) evaluated to false.
    PropertyAlwaysViolated,
    /// v3 Antithesis-style `unreachable` marker was executed.
    PropertyUnreachableHit,
    /// v3 Antithesis-style `sometimes` / `reachable` property with `severity = "fail"` was never met.
    PropertySometimesUnmet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightTx {
    pub put: (String, String),
    pub delete_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueMismatch {
    pub key: String,
    pub expected_len: usize,
    pub actual_len: usize,
    pub expected_sha256_prefix: String,
    pub actual_sha256_prefix: String,
    pub expected_preview: String,
    pub actual_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    pub kind: ViolationKind,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleVerdict {
    pub passed: bool,
    pub mount_ok: bool,
    pub mount_err: Option<String>,
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub missing_keys: Vec<String>,
    pub mismatched_values: Vec<ValueMismatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zombie_keys: Vec<String>,
    pub violations: Vec<Violation>,
    pub failure_signature: Option<FailureSignature>,
}

pub fn evaluate_oracles(
    mount_ok: bool,
    mount_err: Option<String>,
    integrity_ok: bool,
    integrity_output: String,
    acknowledged: &BTreeMap<String, String>,
    in_flight: Option<&(String, String)>,
    recovered: &BTreeMap<String, String>,
) -> OracleVerdict {
    let empty_deleted = BTreeSet::new();
    let tx = in_flight.map(|(k, v)| InFlightTx {
        put: (k.clone(), v.clone()),
        delete_key: None,
    });
    evaluate_oracles_full(
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        acknowledged,
        &empty_deleted,
        tx.as_ref(),
        recovered,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_oracles_full(
    mount_ok: bool,
    mount_err: Option<String>,
    integrity_ok: bool,
    integrity_output: String,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    recovered: &BTreeMap<String, String>,
) -> OracleVerdict {
    evaluate_oracles_with_ambiguous(
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        acknowledged,
        deleted,
        in_flight,
        &[],
        recovered,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_oracles_with_ambiguous(
    mount_ok: bool,
    mount_err: Option<String>,
    integrity_ok: bool,
    integrity_output: String,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    ambiguous_ops: &[InFlightTx],
    recovered: &BTreeMap<String, String>,
) -> OracleVerdict {
    let mut violations = Vec::new();
    let mut missing_keys = Vec::new();
    let mut mismatched_values = Vec::new();
    let mut zombie_keys = Vec::new();
    let mut phantoms = Vec::new();
    let mut non_atomic_msg: Option<String> = None;

    if !mount_ok {
        violations.push(Violation {
            kind: ViolationKind::MountFailure,
            message: format!(
                "data filesystem mount failed after power-cut: {}",
                mount_err.as_deref().unwrap_or("unknown error")
            ),
        });
    } else {
        if !integrity_ok {
            violations.push(Violation {
                kind: ViolationKind::IntegrityCorruption,
                message: format!("storage/database integrity check failed: {integrity_output}"),
            });
        }

        let in_flight_del = in_flight.and_then(|tx| tx.delete_key.as_deref());
        let is_ambiguous_del = |k: &str| {
            in_flight_del == Some(k)
                || ambiguous_ops
                    .iter()
                    .any(|tx| tx.delete_key.as_deref() == Some(k))
        };
        let matches_ambiguous_put = |k: &str, actual_v: &str| {
            in_flight.is_some_and(|tx| tx.put.0 == k && tx.put.1 == actual_v)
                || ambiguous_ops
                    .iter()
                    .any(|tx| tx.put.0 == k && tx.put.1 == actual_v)
        };

        for (k, expected_v) in acknowledged {
            // If this key is being deleted by an interrupted in-flight or EIO-ambiguous tx,
            // it may legally be absent OR retain its prior acknowledged value OR hold a candidate value.
            if is_ambiguous_del(k) {
                if let Some(actual_v) = recovered.get(k) {
                    if actual_v != expected_v && !matches_ambiguous_put(k, actual_v) {
                        mismatched_values.push(make_mismatch(k, expected_v, actual_v));
                    }
                }
                continue;
            }

            match recovered.get(k) {
                None => missing_keys.push(k.clone()),
                Some(actual_v)
                    if actual_v != expected_v && !matches_ambiguous_put(k, actual_v) =>
                {
                    mismatched_values.push(make_mismatch(k, expected_v, actual_v));
                }
                Some(_) => {}
            }
        }

        // Check brand-new keys targeted by in_flight or ambiguous_ops (may be absent OR exact candidate, never torn).
        let mut check_ambiguous_tx = |tx: &InFlightTx, check_atomicity: bool| {
            let (ik, iv) = &tx.put;
            if !acknowledged.contains_key(ik) {
                if let Some(actual_v) = recovered.get(ik) {
                    if !matches_ambiguous_put(ik, actual_v) {
                        mismatched_values.push(make_mismatch(ik, iv, actual_v));
                    }
                }
            }

            if check_atomicity && (integrity_ok || !recovered.is_empty()) {
                if let Some(dk) = &tx.delete_key {
                    if dk != ik && acknowledged.contains_key(dk) {
                        let put_distinguishable = acknowledged
                            .get(ik)
                            .is_none_or(|old_v| old_v != iv);
                        if put_distinguishable {
                            let put_applied = recovered.get(ik).is_some_and(|v| v == iv);
                            let del_applied = !recovered.contains_key(dk);
                            let half_put_only = put_applied && !del_applied;
                            let half_del_only =
                                !put_applied && del_applied && integrity_ok && missing_keys.is_empty();
                            if half_put_only || half_del_only {
                                non_atomic_msg = Some(format!(
                                    "non-atomic transaction after crash: put({ik}) applied={put_applied}, delete({dk}) applied={del_applied}"
                                ));
                            }
                        }
                    }
                }
            }
        };
        if let Some(tx) = in_flight {
            check_ambiguous_tx(tx, true);
        }
        for tx in ambiguous_ops {
            check_ambiguous_tx(tx, false);
        }

        // Durably deleted keys (that are not currently being re-inserted in-flight/ambiguous) must never resurrect!
        for dk in deleted {
            if in_flight.is_some_and(|tx| tx.put.0 == *dk)
                || ambiguous_ops.iter().any(|tx| tx.put.0 == *dk)
            {
                continue;
            }
            if recovered.contains_key(dk) {
                zombie_keys.push(dk.clone());
            }
        }

        // Always detect unexpected phantom keys when DB opened cleanly (including on op #1 when acknowledged is empty!).
        if integrity_ok {
            for rk in recovered.keys() {
                let is_expected = acknowledged.contains_key(rk)
                    || in_flight.is_some_and(|tx| tx.put.0 == *rk)
                    || ambiguous_ops.iter().any(|tx| tx.put.0 == *rk)
                    || deleted.contains(rk);
                if !is_expected {
                    phantoms.push(rk.clone());
                }
            }
            if !phantoms.is_empty() {
                violations.push(Violation {
                    kind: ViolationKind::IntegrityCorruption,
                    message: format!(
                        "unexpected phantom keys recovered after crash (first: {:?})",
                        &phantoms[..phantoms.len().min(5)]
                    ),
                });
            }
        }
    }

    if !missing_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::LostAcknowledgedWrite,
            message: format!(
                "lost {}/{} acknowledged writes (first missing: {:?})",
                missing_keys.len(),
                acknowledged.len(),
                &missing_keys[..missing_keys.len().min(5)]
            ),
        });
    }

    if !mismatched_values.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::CorruptedWriteValue,
            message: format!(
                "{} acknowledged keys returned corrupted/stale values (first: {})",
                mismatched_values.len(),
                mismatched_values[0].key
            ),
        });
    }

    if !zombie_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::ZombieDeletedKey,
            message: format!(
                "{} durably deleted keys resurrected after crash (first: {:?})",
                zombie_keys.len(),
                &zombie_keys[..zombie_keys.len().min(5)]
            ),
        });
    }

    if let Some(msg) = &non_atomic_msg {
        violations.push(Violation {
            kind: ViolationKind::NonAtomicTransaction,
            message: msg.clone(),
        });
    }

    let passed = violations.is_empty();
    let failure_signature = if passed {
        None
    } else {
        let mut kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
        kinds.sort();
        kinds.dedup();

        let digest_sha256 = compute_failure_digest(
            &kinds,
            mount_ok,
            integrity_ok,
            &missing_keys,
            &mismatched_values,
            &zombie_keys,
            &phantoms,
            non_atomic_msg.as_deref(),
        );
        Some(FailureSignature {
            violation_kinds: kinds,
            missing_key_count: missing_keys.len(),
            mismatched_key_count: mismatched_values.len(),
            integrity_ok,
            mount_ok,
            digest_sha256,
            barrier_anchor: None,
        })
    };

    OracleVerdict {
        passed,
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        missing_keys,
        mismatched_values,
        zombie_keys,
        violations,
        failure_signature,
    }
}

fn make_mismatch(key: &str, expected_v: &str, actual_v: &str) -> ValueMismatch {
    ValueMismatch {
        key: key.to_string(),
        expected_len: expected_v.len(),
        actual_len: actual_v.len(),
        expected_sha256_prefix: sha256_short(expected_v.as_bytes()),
        actual_sha256_prefix: sha256_short(actual_v.as_bytes()),
        expected_preview: preview_utf8_safe(expected_v, 32),
        actual_preview: preview_utf8_safe(actual_v, 32),
    }
}

/// Panic-free UTF-8 char-boundary preview (never slices mid-codepoint on torn/replacement chars).
fn preview_utf8_safe(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn sha256_short(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in &digest[..8] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_failure_digest(
    kinds: &[ViolationKind],
    mount_ok: bool,
    integrity_ok: bool,
    missing_keys: &[String],
    mismatched_values: &[ValueMismatch],
    zombie_keys: &[String],
    phantoms: &[String],
    non_atomic_msg: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    for k in kinds {
        hasher.update(format!("{k:?}|").as_bytes());
    }
    hasher.update(format!("mount={mount_ok}|ic={integrity_ok}|").as_bytes());
    for mk in missing_keys {
        hasher.update(format!("M:{mk}|").as_bytes());
    }
    for mv in mismatched_values {
        hasher.update(
            format!(
                "V:{}:{}({})!={}({})|",
                mv.key,
                mv.expected_len,
                mv.expected_sha256_prefix,
                mv.actual_len,
                mv.actual_sha256_prefix
            )
            .as_bytes(),
        );
    }
    for zk in zombie_keys {
        hasher.update(format!("Z:{zk}|").as_bytes());
    }
    for pk in phantoms {
        hasher.update(format!("P:{pk}|").as_bytes());
    }
    if let Some(na) = non_atomic_msg {
        hasher.update(format!("NA:{na}|").as_bytes());
    }
    let bytes = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// =============================================================================
// Wave 2: 7-Row FIEMAP + Physical-Sector Causal KernelFsQuirk Attribution
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiemapEvidence {
    pub rel_path: String,
    pub logical_offset: u64,
    pub physical_offset: u64,
    pub length: u64,
    pub nonzero_sectors: usize,
    pub max_sector_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiemapAttribution {
    /// Row 1: Proven post-EIO ext4 stuck unwritten `[u]` extent where non-zero bytes were
    /// flushed after `first_fault_op_seq` and `<= last_ok_barrier_op_seq`, yet VFS reads zeros.
    KernelFsQuirk {
        reason: String,
        evidence: Vec<FiemapEvidence>,
    },
    /// Row 5: `faults_injected == 0` ext4 unwritten `[u]` with flushed post-mount non-zero sectors
    /// (`dioread_nolock` suspect). Remains `Fail` (exit 2) unless independently verified on XFS!
    DioreadNolockSuspect {
        note: String,
        evidence: Vec<FiemapEvidence>,
    },
    /// Rows 2, 3, 4, 6, 7: Proven application durability/error-handling bug (`Fail`, exit 2).
    ProvenAppBug {
        row: u8,
        note: String,
    },
}

/// Evaluate the exact 7-row FIEMAP + host NBD provenance decision table.
/// Pure function over read-only guest FIEMAP extents and the host **pre-amnesia durable snapshot**
/// (`pre_amnesia_durable`) at the exact cut under inspection (NEVER post-amnesia `KeepAll`/`Torn`
/// snapshots or global end-of-run scalar watermarks!).
///
/// Row 1 (`KernelFsQuirk`) is emitted ONLY when non-zero sectors were genuinely in `pre_amnesia_durable`
/// after `first_fault_op_seq` AND is treated strictly as an advisory ext4 differential note (never
/// silently downgrading real application violations to `Inconclusive` or `Pass` without `--fs xfs`).
pub fn attribute_fiemap_quirk(
    fs_type: FsType,
    faults_injected: u64,
    first_fault_op_seq: Option<u64>,
    mount_end_op_seq: u64,
    pre_amnesia_durable: &DurableSnapshot,
    files: &[FileExtentMap],
) -> FiemapAttribution {
    let mut row1_evidence = Vec::new();
    let mut row5_evidence = Vec::new();
    let mut saw_unwritten_in_isize = false;
    let mut saw_unwritten_nonzero = false;

    for f in files {
        if f.size_bytes == 0 {
            continue;
        }
        let isize_aligned = f.size_bytes.div_ceil(512) * 512;
        for ext in &f.extents {
            let is_unwritten = (ext.flags & FIEMAP_EXTENT_UNWRITTEN) != 0;
            // Strictly ignore non-unwritten, unmapped (`DELALLOC|UNKNOWN|DATA_INLINE|NOT_ALIGNED|ENCODED`),
            // and tail preallocation at or past EOF (`FALLOC_FL_KEEP_SIZE`, Row 6).
            if !is_unwritten || !ext.is_physically_mapped() || ext.logical_offset >= f.size_bytes {
                continue;
            }
            saw_unwritten_in_isize = true;

            let clamped_end = ext.logical_offset.saturating_add(ext.length).min(isize_aligned);
            let covered_bytes = clamped_end.saturating_sub(ext.logical_offset);
            let p_start = ext.physical_offset / 512;
            let num_secs = covered_bytes.div_ceil(512);

            let mut nonzero_sectors = 0usize;
            let mut max_seq = 0u64;
            let mut post_fault_flushed_nonzero = 0usize;
            let mut post_mount_flushed_nonzero = 0usize;

            for delta in 0..num_secs {
                let sec = p_start.saturating_add(delta);
                if let Some(dur) = pre_amnesia_durable.get_sector(sec) {
                    if dur.data.iter().any(|&b| b != 0) {
                        nonzero_sectors += 1;
                        if dur.seq > max_seq {
                            max_seq = dur.seq;
                        }
                        if let Some(ff) = first_fault_op_seq {
                            if dur.seq > ff {
                                post_fault_flushed_nonzero += 1;
                            }
                        }
                        if dur.seq > mount_end_op_seq {
                            post_mount_flushed_nonzero += 1;
                        }
                    }
                }
            }

            if nonzero_sectors > 0 {
                saw_unwritten_nonzero = true;
            }
            let vfs_zero = ext.vfs_all_zero == Some(true);
            if faults_injected > 0 && post_fault_flushed_nonzero > 0 && vfs_zero {
                row1_evidence.push(FiemapEvidence {
                    rel_path: f.rel_path.clone(),
                    logical_offset: ext.logical_offset,
                    physical_offset: ext.physical_offset,
                    length: covered_bytes,
                    nonzero_sectors: post_fault_flushed_nonzero,
                    max_sector_seq: max_seq,
                });
            } else if faults_injected == 0 && post_mount_flushed_nonzero > 0 && vfs_zero {
                row5_evidence.push(FiemapEvidence {
                    rel_path: f.rel_path.clone(),
                    logical_offset: ext.logical_offset,
                    physical_offset: ext.physical_offset,
                    length: covered_bytes,
                    nonzero_sectors: post_mount_flushed_nonzero,
                    max_sector_seq: max_seq,
                });
            }
        }
    }

    // Row 7: XFS converts unwritten extents transactionally via log intents — never auto-downgrade.
    if fs_type == FsType::Xfs {
        let note = if !row1_evidence.is_empty() {
            format!(
                "xfs_unexpected_unwritten_nonzero: {} unwritten extent(s) with flushed non-zero physical sectors on XFS (still treated as app failure)",
                row1_evidence.len()
            )
        } else {
            "xfs filesystem: proven application bug".to_string()
        };
        return FiemapAttribution::ProvenAppBug { row: 7, note };
    }

    // Row 6: No in-range `[u]` extents within `[0, i_size)`.
    if !saw_unwritten_in_isize {
        return FiemapAttribution::ProvenAppBug {
            row: 6,
            note: "no unwritten [u] extents within [0, i_size)".to_string(),
        };
    }

    if faults_injected > 0 {
        // Row 1: Proven post-EIO ext4 stuck unwritten `[u]` extent.
        if !row1_evidence.is_empty() {
            let first = &row1_evidence[0];
            return FiemapAttribution::KernelFsQuirk {
                reason: format!(
                    "KernelFsQuirk: ext4 left unwritten [u] extent on {:?} (logical={} phys={} len={} nonzero_sectors={}) after NBD EIO despite flushed post-fault non-zero sectors; VFS reads zeros (re-test with --fs xfs)",
                    first.rel_path,
                    first.logical_offset,
                    first.physical_offset,
                    first.length,
                    first.nonzero_sectors
                ),
                evidence: row1_evidence,
            };
        }
        // Row 2 vs Row 3
        if !saw_unwritten_nonzero {
            return FiemapAttribution::ProvenAppBug {
                row: 2,
                note: "post-EIO unwritten [u] extent has all-zero physical sectors (data never persisted to disk)".to_string(),
            };
        }
        return FiemapAttribution::ProvenAppBug {
            row: 3,
            note: "post-EIO unwritten [u] extent non-zero sectors were pre-fault/stale or never flushed before crash".to_string(),
        };
    }

    // faults_injected == 0: Row 5 (dioread_nolock suspect, still Fail!) vs Row 4 (all-zero/unflushed)
    if !row5_evidence.is_empty() {
        let first = &row5_evidence[0];
        return FiemapAttribution::DioreadNolockSuspect {
            note: format!(
                "dioread_nolock_suspect: ext4 unwritten [u] extent on {:?} (logical={} nonzero_sectors={}) has flushed non-zero sectors without EIO; re-test with --fs xfs to rule out kernel extent conversion quirk",
                first.rel_path, first.logical_offset, first.nonzero_sectors
            ),
            evidence: row5_evidence,
        };
    }
    FiemapAttribution::ProvenAppBug {
        row: 4,
        note: "unwritten [u] extent with faults_injected=0 has all-zero or unflushed physical sectors (missing fsync)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_recovery_passes_all_oracles() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "v1".into());
        ack.insert("k0002".into(), "v2".into());
        let verdict = evaluate_oracles(true, None, true, "ok".into(), &ack, None, &ack);
        assert!(verdict.passed);
        assert!(verdict.failure_signature.is_none());
    }

    #[test]
    fn in_flight_overwrite_accepts_old_or_new_but_rejects_corrupted() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "old".into());
        let inflight = ("k0001".to_string(), "new".to_string());

        let mut rec_old = BTreeMap::new();
        rec_old.insert("k0001".into(), "old".into());
        assert!(evaluate_oracles(true, None, true, "ok".into(), &ack, Some(&inflight), &rec_old).passed);

        let mut rec_new = BTreeMap::new();
        rec_new.insert("k0001".into(), "new".into());
        assert!(evaluate_oracles(true, None, true, "ok".into(), &ack, Some(&inflight), &rec_new).passed);

        let mut rec_torn = BTreeMap::new();
        rec_torn.insert("k0001".into(), "nld".into());
        let bad = evaluate_oracles(true, None, true, "ok".into(), &ack, Some(&inflight), &rec_torn);
        assert!(!bad.passed);
        assert_eq!(
            bad.failure_signature.unwrap().violation_kinds,
            vec![ViolationKind::CorruptedWriteValue]
        );
    }

    #[test]
    fn zombie_deleted_key_and_non_atomic_tx_are_caught() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "v1".into());
        ack.insert("k0002".into(), "v2".into());
        let mut deleted = BTreeSet::new();
        deleted.insert("k0000".into());

        // Resurrected deleted key -> ZombieDeletedKey
        let mut rec_zombie = ack.clone();
        rec_zombie.insert("k0000".into(), "old_dead".into());
        let vz = evaluate_oracles_full(
            true,
            None,
            true,
            "ok".into(),
            &ack,
            &deleted,
            None,
            &rec_zombie,
        );
        assert!(!vz.passed);
        assert_eq!(
            vz.failure_signature.unwrap().violation_kinds,
            vec![ViolationKind::ZombieDeletedKey]
        );

        // In-flight tx inserting k0003 and deleting k0001:
        let tx = InFlightTx {
            put: ("k0003".into(), "v3".into()),
            delete_key: Some("k0001".into()),
        };

        // Case A: rolled back cleanly (k0001 present, k0003 absent) -> PASS
        assert!(evaluate_oracles_full(
            true,
            None,
            true,
            "ok".into(),
            &ack,
            &deleted,
            Some(&tx),
            &ack,
        )
        .passed);

        // Case B: committed cleanly (k0003 present, k0001 absent) -> PASS
        let mut rec_committed = ack.clone();
        rec_committed.remove("k0001");
        rec_committed.insert("k0003".into(), "v3".into());
        assert!(evaluate_oracles_full(
            true,
            None,
            true,
            "ok".into(),
            &ack,
            &deleted,
            Some(&tx),
            &rec_committed,
        )
        .passed);

        // Case C: HALF-COMMITTED (k0003 present AND k0001 STILL present) -> NonAtomicTransaction!
        let mut rec_half = ack.clone();
        rec_half.insert("k0003".into(), "v3".into());
        let vh = evaluate_oracles_full(
            true,
            None,
            true,
            "ok".into(),
            &ack,
            &deleted,
            Some(&tx),
            &rec_half,
        );
        assert!(!vh.passed);
        assert_eq!(
            vh.failure_signature.unwrap().violation_kinds,
            vec![ViolationKind::NonAtomicTransaction]
        );
    }

    #[test]
    fn preview_is_utf8_safe_on_multibyte_replacement_chars() {
        let torn = format!("{}\u{FFFD}\u{FFFD}\u{FFFD}tail", "a".repeat(31));
        let p = preview_utf8_safe(&torn, 32);
        assert!(p.ends_with("..."));
    }

    #[test]
    fn mount_failure_does_not_fabricate_integrity_corruption() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "v1".into());
        let verdict = evaluate_oracles(
            false,
            Some("bad superblock".into()),
            false,
            "mount_failed".into(),
            &ack,
            None,
            &BTreeMap::new(),
        );
        assert!(!verdict.passed);
        assert_eq!(
            verdict.failure_signature.as_ref().unwrap().violation_kinds,
            vec![ViolationKind::MountFailure]
        );
    }

    #[test]
    fn same_length_corrupted_values_produce_distinct_digests() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "aaaa".into());
        let mut r1 = BTreeMap::new();
        r1.insert("k0001".into(), "bbbb".into());
        let mut r2 = BTreeMap::new();
        r2.insert("k0001".into(), "cccc".into());

        let v1 = evaluate_oracles(true, None, true, "ok".into(), &ack, None, &r1);
        let v2 = evaluate_oracles(true, None, true, "ok".into(), &ack, None, &r2);
        assert_ne!(
            v1.failure_signature.as_ref().unwrap().digest_sha256,
            v2.failure_signature.as_ref().unwrap().digest_sha256
        );
    }

    #[test]
    fn phantom_key_caught_even_when_acknowledged_is_empty() {
        let ack = BTreeMap::new();
        let mut rec = BTreeMap::new();
        rec.insert("ghost".into(), "bad".into());
        let v = evaluate_oracles(true, None, true, "ok".into(), &ack, None, &rec);
        assert!(!v.passed);
        assert_eq!(
            v.failure_signature.unwrap().violation_kinds,
            vec![ViolationKind::IntegrityCorruption]
        );
    }

    #[test]
    fn missing_keys_do_not_fabricate_non_atomic_transaction() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "v1".into());
        ack.insert("k0002".into(), "v2".into());
        let tx = InFlightTx {
            put: ("k0003".into(), "v3".into()),
            delete_key: Some("k0001".into()),
        };
        // Complete durability loss (empty recovered DB): k0002 is missing, so missing k0001
        // is LostAcknowledgedWrite, NOT NonAtomicTransaction!
        let v = evaluate_oracles_full(
            true,
            None,
            true,
            "ok".into(),
            &ack,
            &BTreeSet::new(),
            Some(&tx),
            &BTreeMap::new(),
        );
        assert!(!v.passed);
        assert_eq!(
            v.failure_signature.unwrap().violation_kinds,
            vec![ViolationKind::LostAcknowledgedWrite]
        );
    }

    #[test]
    fn fiemap_seven_row_decision_table_all_rows_verified() {
        use nemesis_nbd::{BaseDisk, DurableSector};
        use nemesis_protocol::FileExtent;

        let base = BaseDisk::zeroed(64 * 4096).unwrap();
        let make_file = |logical: u64, physical: u64, len: u64, size: u64, flags: u32, vfs_zero: Option<bool>| {
            vec![FileExtentMap {
                rel_path: "data.mdb".into(),
                size_bytes: size,
                extents: vec![FileExtent {
                    logical_offset: logical,
                    physical_offset: physical,
                    length: len,
                    flags,
                    vfs_all_zero: vfs_zero,
                }],
                content_sha256: None,
                page_hashes: Vec::new(),
                all_zero: false,
                hash_skipped: false,
                read_error: None,
                extents_truncated: false,
            }]
        };
        let mut nonzero_sec = [0u8; 512];
        nonzero_sec[0] = 0xAB;

        // Row 1: Ext4 + faults>0 + [u] in [0, i_size) + non-zero sector in `pre_amnesia_durable` with seq > first_fault + vfs_all_zero -> KernelFsQuirk (advisory note!)
        let mut secs = BTreeMap::new();
        secs.insert(16, DurableSector { data: nonzero_sec, seq: 50 });
        let snap1 = DurableSnapshot::from_sectors(base.clone(), secs).unwrap();
        let f1 = make_file(0, 16 * 512, 4096, 4096, FIEMAP_EXTENT_UNWRITTEN, Some(true));
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Ext4, 1, Some(30), 10, &snap1, &f1),
            FiemapAttribution::KernelFsQuirk { .. }
        ));

        // Row 2: Ext4 + faults>0 + [u] in [0, i_size) + all-zero pre-amnesia durable sectors (Meilisearch #6813 OR KeepAll volatile-only!) -> ProvenAppBug row 2
        let snap_zero = DurableSnapshot::from_base(base.clone());
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Ext4, 1, Some(30), 10, &snap_zero, &f1),
            FiemapAttribution::ProvenAppBug { row: 2, .. }
        ));

        // Row 3: Ext4 + faults>0 + non-zero sector BEFORE fault (seq 20 <= 30, recycled block spoofing) -> ProvenAppBug row 3
        let mut secs3a = BTreeMap::new();
        secs3a.insert(16, DurableSector { data: nonzero_sec, seq: 20 });
        let snap3a = DurableSnapshot::from_sectors(base.clone(), secs3a).unwrap();
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Ext4, 1, Some(30), 10, &snap3a, &f1),
            FiemapAttribution::ProvenAppBug { row: 3, .. }
        ));

        // Row 4: Ext4 + faults==0 + all-zero -> ProvenAppBug row 4
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Ext4, 0, None, 10, &snap_zero, &f1),
            FiemapAttribution::ProvenAppBug { row: 4, .. }
        ));

        // Row 5: Ext4 + faults==0 + flushed post-mount non-zero + vfs_all_zero -> DioreadNolockSuspect (NOT KernelFsQuirk!)
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Ext4, 0, None, 10, &snap1, &f1),
            FiemapAttribution::DioreadNolockSuspect { .. }
        ));

        // Row 6: Ext4 + [u] strictly past EOF (logical 4096 >= size 4096, FALLOC_FL_KEEP_SIZE) -> ProvenAppBug row 6
        let f6 = make_file(4096, 16 * 512, 4096, 4096, FIEMAP_EXTENT_UNWRITTEN, Some(true));
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Ext4, 1, Some(30), 10, &snap1, &f6),
            FiemapAttribution::ProvenAppBug { row: 6, .. }
        ));

        // Row 7: Xfs -> always ProvenAppBug row 7 (never auto-downgraded)
        assert!(matches!(
            attribute_fiemap_quirk(FsType::Xfs, 1, Some(30), 10, &snap1, &f1),
            FiemapAttribution::ProvenAppBug { row: 7, .. }
        ));
    }
}
