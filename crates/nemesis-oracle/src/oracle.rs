use crate::schema::FailureSignature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    MountFailure,
    IntegrityCorruption,
    LostAcknowledgedWrite,
    CorruptedWriteValue,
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
    let mut violations = Vec::new();
    let mut missing_keys = Vec::new();
    let mut mismatched_values = Vec::new();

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

        for (k, expected_v) in acknowledged {
            // An interrupted in-flight overwrite of an existing durable key may legally recover
            // as EITHER the prior acknowledged value OR the new in-flight value (never missing or torn).
            let in_flight_alt = in_flight
                .filter(|(ik, _)| ik == k)
                .map(|(_, iv)| iv.as_str());
            match recovered.get(k) {
                None => missing_keys.push(k.clone()),
                Some(actual_v)
                    if actual_v != expected_v && Some(actual_v.as_str()) != in_flight_alt =>
                {
                    mismatched_values.push(ValueMismatch {
                        key: k.clone(),
                        expected_len: expected_v.len(),
                        actual_len: actual_v.len(),
                        expected_sha256_prefix: sha256_short(expected_v.as_bytes()),
                        actual_sha256_prefix: sha256_short(actual_v.as_bytes()),
                        expected_preview: preview_utf8_safe(expected_v, 32),
                        actual_preview: preview_utf8_safe(actual_v, 32),
                    });
                }
                Some(_) => {}
            }
        }

        // If an in-flight write targeted a brand-new key not in `acknowledged`, it may be absent
        // OR equal to `in_flight_val`, but if present with torn/corrupted bytes, flag it!
        if let Some((ik, iv)) = in_flight {
            if !acknowledged.contains_key(ik) {
                if let Some(actual_v) = recovered.get(ik) {
                    if actual_v != iv {
                        mismatched_values.push(ValueMismatch {
                            key: ik.clone(),
                            expected_len: iv.len(),
                            actual_len: actual_v.len(),
                            expected_sha256_prefix: sha256_short(iv.as_bytes()),
                            actual_sha256_prefix: sha256_short(actual_v.as_bytes()),
                            expected_preview: preview_utf8_safe(iv, 32),
                            actual_preview: preview_utf8_safe(actual_v, 32),
                        });
                    }
                }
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
        );
        Some(FailureSignature {
            violation_kinds: kinds,
            missing_key_count: missing_keys.len(),
            mismatched_key_count: mismatched_values.len(),
            integrity_ok,
            mount_ok,
            digest_sha256,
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
        violations,
        failure_signature,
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

fn compute_failure_digest(
    kinds: &[ViolationKind],
    mount_ok: bool,
    integrity_ok: bool,
    missing_keys: &[String],
    mismatched_values: &[ValueMismatch],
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
}
