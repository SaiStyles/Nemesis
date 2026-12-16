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
    }

    if !integrity_ok {
        violations.push(Violation {
            kind: ViolationKind::IntegrityCorruption,
            message: format!("database integrity check failed: {integrity_output}"),
        });
    }

    if mount_ok {
        for (k, expected_v) in acknowledged {
            match recovered.get(k) {
                None => missing_keys.push(k.clone()),
                Some(actual_v) if actual_v != expected_v => {
                    mismatched_values.push(ValueMismatch {
                        key: k.clone(),
                        expected_len: expected_v.len(),
                        actual_len: actual_v.len(),
                        expected_preview: preview(expected_v),
                        actual_preview: preview(actual_v),
                    });
                }
                Some(_) => {}
            }
        }
    } else {
        missing_keys.extend(acknowledged.keys().cloned());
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

fn preview(s: &str) -> String {
    if s.len() <= 32 {
        s.to_string()
    } else {
        format!("{}...", &s[..32])
    }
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
        hasher.update(format!("V:{}:{}!={}|", mv.key, mv.expected_len, mv.actual_len).as_bytes());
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
        let verdict = evaluate_oracles(true, None, true, "ok".into(), &ack, &ack);
        assert!(verdict.passed);
        assert!(verdict.failure_signature.is_none());
    }

    #[test]
    fn lost_write_and_integrity_corruption_emit_deterministic_digest() {
        let mut ack = BTreeMap::new();
        ack.insert("k0001".into(), "v1".into());
        ack.insert("k0002".into(), "v2".into());
        let mut rec = BTreeMap::new();
        rec.insert("k0001".into(), "v1".into());

        let v1 = evaluate_oracles(true, None, false, "malformed".into(), &ack, &rec);
        let v2 = evaluate_oracles(true, None, false, "malformed".into(), &ack, &rec);
        assert!(!v1.passed);
        assert_eq!(v1.missing_keys, vec!["k0002"]);
        assert_eq!(
            v1.failure_signature.as_ref().unwrap().digest_sha256,
            v2.failure_signature.as_ref().unwrap().digest_sha256
        );
    }
}
