use crate::schema::FailureSignature;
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
                "ext4 mount failed after power-cut: {}",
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

        for (k, expected_v) in acknowledged {
            // An interrupted in-flight overwrite of an existing durable key may legally recover
            // as EITHER the prior acknowledged value OR the new in-flight value (never missing or torn).
            let in_flight_alt = in_flight
                .filter(|tx| tx.put.0 == *k)
                .map(|tx| tx.put.1.as_str());

            // If this key is being deleted by an interrupted in-flight transaction, it may legally
            // be absent (tx committed) OR retain its prior acknowledged value (tx rolled back)
            // OR hold `in_flight_alt` when the same tx both put and deleted `k`.
            if in_flight_del == Some(k.as_str()) {
                if let Some(actual_v) = recovered.get(k) {
                    if actual_v != expected_v && Some(actual_v.as_str()) != in_flight_alt {
                        mismatched_values.push(make_mismatch(k, expected_v, actual_v));
                    }
                }
                continue;
            }

            match recovered.get(k) {
                None => missing_keys.push(k.clone()),
                Some(actual_v)
                    if actual_v != expected_v && Some(actual_v.as_str()) != in_flight_alt =>
                {
                    mismatched_values.push(make_mismatch(k, expected_v, actual_v));
                }
                Some(_) => {}
            }
        }

        // If an in-flight write targeted a brand-new key not in `acknowledged`, it may be absent
        // OR equal to `tx.put.1`, but if present with torn/corrupted bytes, flag it!
        if let Some(tx) = in_flight {
            let (ik, iv) = &tx.put;
            if !acknowledged.contains_key(ik) {
                if let Some(actual_v) = recovered.get(ik) {
                    if actual_v != iv {
                        mismatched_values.push(make_mismatch(ik, iv, actual_v));
                    }
                }
            }

            // Multi-statement SQL transaction atomicity check: if a transaction both inserts/updates `ik`
            // (with a distinguishable new value) AND deletes an existing acknowledged key `dk != ik`,
            // both effects must be all-or-nothing after recovery!
            // Guard:
            // - `put_applied && !del_applied` is always a real half-commit whenever DB opened/returned rows.
            // - `!put_applied && del_applied` is gated on `integrity_ok && missing_keys.is_empty()` so
            //   broader durability loss (`LostAcknowledgedWrite`) or corruption isn't misclassified as NonAtomicTransaction.
            if integrity_ok || !recovered.is_empty() {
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
        }

        // Durably deleted keys (that are not currently being re-inserted in-flight) must never resurrect!
        for dk in deleted {
            if in_flight.is_some_and(|tx| tx.put.0 == *dk) {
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
}
