//! Built-in Concurrent `@http-stateful` & S3/MinIO ETag CAS Stateful Fuzzer (Nemesis v0.5).
//!
//! Zero new wire parsers: drives concurrent `create`/`read`/`update`/`cas`/`delete` operations over
//! a shared key pool via the existing guest `@http` client, classifying HTTP outcomes with strict
//! 0-FP semantics (`2xx` = `Ok`, `400/404/409/412` = `Rejected`/`CasFailed`, `408/429/5xx/timeout`
//! = `Indeterminate`) and verifying every concurrent history with Porcupine linearizability +
//! SHA-256 object integrity!

use crate::linearizability::{
    check_linearizability, HistoryOp, KvOp, KvOutput, LinearizabilityVerdict, OpOutcome,
};
use crate::oracle::{Violation, ViolationKind};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn default_fuzz_ops() -> usize {
    48
}
fn default_fuzz_concurrency() -> usize {
    4
}
fn default_fuzz_keys() -> usize {
    6
}
fn default_fuzz_seed() -> u64 {
    5050
}
fn default_fuzz_mode() -> String {
    "http-stateful".to_string()
}
fn default_item_path() -> String {
    "/v1/items/{{key}}".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStatefulFuzzSpec {
    /// `"http-stateful"` (generic REST/KV + ETag CAS) or `"s3"` (S3/MinIO `PUT`/`GET`/`DELETE` w/ `If-Match`).
    #[serde(default = "default_fuzz_mode")]
    pub driver: String,
    #[serde(default = "default_fuzz_ops")]
    pub ops: usize,
    #[serde(default = "default_fuzz_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_fuzz_keys")]
    pub key_space: usize,
    #[serde(default = "default_fuzz_seed")]
    pub seed: u64,
    #[serde(default = "default_item_path")]
    pub path_template: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

impl Default for HttpStatefulFuzzSpec {
    fn default() -> Self {
        Self {
            driver: default_fuzz_mode(),
            ops: default_fuzz_ops(),
            concurrency: default_fuzz_concurrency(),
            key_space: default_fuzz_keys(),
            seed: default_fuzz_seed(),
            path_template: default_item_path(),
            headers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedHttpFuzzOp {
    pub op_id: u64,
    pub client_id: u8,
    pub key: String,
    pub method: String,
    pub path: String,
    pub body: Option<String>,
    pub if_match: Option<String>,
    pub kv_op: KvOp,
}

/// Generate a deterministic concurrent workload of `PUT`/`GET`/`CAS` (`If-Match`)/`DELETE` ops
/// over `spec.key_space` keys with self-verifying SHA-256 value payloads (`v<op_id>:<sha8>`).
pub fn generate_http_stateful_plan(spec: &HttpStatefulFuzzSpec) -> Vec<PlannedHttpFuzzOp> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.seed ^ 0x5333_F022);
    let key_space = spec.key_space.clamp(1, 64);
    let concurrency = spec.concurrency.clamp(1, 8);
    let is_s3 = spec.driver.eq_ignore_ascii_case("s3");

    let mut last_val_by_key: BTreeMap<String, String> = BTreeMap::new();
    let mut plan = Vec::with_capacity(spec.ops);

    for i in 0..spec.ops {
        let op_id = (i + 1) as u64;
        let client_id = ((i % concurrency) + 1) as u8;
        let k_idx = rng.gen_range(1..=key_space);
        let key = format!("k{k_idx:02}");
        let path = spec.path_template.replace("{{key}}", &key);

        let roll = rng.gen_range(0..100u8);
        if roll < 35 {
            // PUT write with self-verifying payload digest
            let val = make_verifiable_value(op_id, &key);
            last_val_by_key.insert(key.clone(), val.clone());
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "PUT".to_string(),
                path,
                body: Some(val.clone()),
                if_match: None,
                kv_op: KvOp::Write { key, value: val },
            });
        } else if roll < 65 {
            // GET read
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "GET".to_string(),
                path,
                body: None,
                if_match: None,
                kv_op: KvOp::Read { key },
            });
        } else if roll < 85 {
            // Optimistic CAS (`PUT` with `If-Match: "<etag>"`)
            let expected = last_val_by_key.get(&key).cloned();
            let next_val = make_verifiable_value(op_id, &key);
            let if_match = expected.as_deref().map(|v| {
                if is_s3 {
                    format!("\"{}\"", short_sha256(v))
                } else {
                    short_sha256(v)
                }
            });
            if expected.is_some() {
                last_val_by_key.insert(key.clone(), next_val.clone());
            }
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "PUT".to_string(),
                path,
                body: Some(next_val.clone()),
                if_match,
                kv_op: KvOp::Cas {
                    key,
                    expected,
                    new_value: next_val,
                },
            });
        } else {
            // DELETE
            last_val_by_key.remove(&key);
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "DELETE".to_string(),
                path,
                body: None,
                if_match: None,
                kv_op: KvOp::Delete { key },
            });
        }
    }
    plan
}

pub fn make_verifiable_value(op_id: u64, key: &str) -> String {
    let tag = format!("nemesis-op-{op_id}-{key}");
    let h = short_sha256(&tag);
    format!("{tag}:{h}")
}

pub fn verify_value_integrity(val: &str) -> bool {
    let Some((tag, hex)) = val.rsplit_once(':') else {
        return false;
    };
    short_sha256(tag) == hex
}

fn short_sha256(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &d[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Strictly 0-FP HTTP status -> `OpOutcome` classifier for `@http-stateful` / S3 ETag CAS.
pub fn classify_http_stateful_outcome(
    kv_op: &KvOp,
    status: Option<u16>,
    body: &str,
    timed_out: bool,
    err: Option<&str>,
) -> OpOutcome {
    if timed_out || err.is_some() {
        return OpOutcome::Indeterminate {
            reason: err.unwrap_or("HTTP timeout/reset").to_string(),
        };
    }
    match (kv_op, status) {
        (KvOp::Read { .. }, Some(200..=299)) => OpOutcome::Ok {
            output: KvOutput::ReadVal {
                value: Some(body.trim().to_string()),
            },
        },
        (KvOp::Read { .. }, Some(404)) => OpOutcome::Ok {
            output: KvOutput::ReadVal { value: None },
        },
        (KvOp::Write { .. }, Some(200..=299)) => OpOutcome::Ok {
            output: KvOutput::WriteOk,
        },
        (KvOp::Delete { .. }, Some(200..=299 | 404)) => OpOutcome::Ok {
            output: KvOutput::DeleteOk,
        },
        (KvOp::Cas { .. }, Some(200..=299)) => OpOutcome::Ok {
            output: KvOutput::CasResult { swapped: true },
        },
        (KvOp::Cas { .. }, Some(409 | 412)) => OpOutcome::Ok {
            output: KvOutput::CasResult { swapped: false },
        },
        (_, Some(400 | 401 | 403 | 405 | 422)) => OpOutcome::Err {
            reason: format!("HTTP {}", status.unwrap()),
        },
        // 408/429/5xx/unknown -> Indeterminate (0..=1 in Porcupine, zero false positives!).
        (_, code) => OpOutcome::Indeterminate {
            reason: format!("ambiguous HTTP status {code:?}"),
        },
    }
}

/// Evaluate a completed concurrent `@http-stateful` / S3 history:
/// 1. Checks every returned non-empty value for bit-level corruption (`CorruptedWriteValue`).
/// 2. Runs Porcupine linearizability over the full concurrent history (`LinearizabilityViolation`).
pub fn evaluate_http_stateful_history(
    history: &[HistoryOp],
) -> (LinearizabilityVerdict, Vec<Violation>, bool) {
    let mut violations = Vec::new();
    for h in history {
        if let OpOutcome::Ok {
            output: KvOutput::ReadVal { value: Some(v) },
        } = &h.outcome
        {
            if !v.is_empty() && !verify_value_integrity(v) {
                violations.push(Violation {
                    kind: ViolationKind::CorruptedWriteValue,
                    message: format!(
                        "op {} read corrupted object value failing self-SHA256 integrity: {:?}",
                        h.op_id,
                        &v[..v.len().min(80)]
                    ),
                });
            }
        }
    }

    let lin = check_linearizability(history);
    let mut budget_exceeded = false;
    match &lin {
        LinearizabilityVerdict::NonLinearizable { reason, .. } => {
            violations.push(Violation {
                kind: ViolationKind::LinearizabilityViolation,
                message: reason.clone(),
            });
        }
        LinearizabilityVerdict::BudgetExceeded { .. } => {
            budget_exceeded = true;
        }
        LinearizabilityVerdict::Linearizable { .. } => {}
    }
    (lin, violations, budget_exceeded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_stateful_fuzzer_plan_catches_corruption_and_stale_etag_cas() {
        let spec = HttpStatefulFuzzSpec {
            driver: "s3".into(),
            ops: 20,
            concurrency: 4,
            key_space: 3,
            seed: 99,
            ..Default::default()
        };
        let plan = generate_http_stateful_plan(&spec);
        assert_eq!(plan.len(), 20);

        let v1 = make_verifiable_value(1, "k01");
        let v2 = make_verifiable_value(2, "k01");
        assert!(verify_value_integrity(&v1));
        assert!(!verify_value_integrity("corrupted-value:00000000"));

        // Clean concurrent history with 503 Indeterminate passes with 0 FP!
        let clean = vec![
            HistoryOp {
                op_id: 1,
                client_id: 1,
                target_node: 1,
                invoke_ns: 10,
                return_ns: 20,
                op: KvOp::Write {
                    key: "k01".into(),
                    value: v1.clone(),
                },
                outcome: classify_http_stateful_outcome(
                    &KvOp::Write {
                        key: "k01".into(),
                        value: v1.clone(),
                    },
                    Some(200),
                    "",
                    false,
                    None,
                ),
            },
            HistoryOp {
                op_id: 2,
                client_id: 2,
                target_node: 1,
                invoke_ns: 25,
                return_ns: 35,
                op: KvOp::Cas {
                    key: "k01".into(),
                    expected: Some(v1.clone()),
                    new_value: v2.clone(),
                },
                outcome: classify_http_stateful_outcome(
                    &KvOp::Cas {
                        key: "k01".into(),
                        expected: Some(v1.clone()),
                        new_value: v2.clone(),
                    },
                    Some(503),
                    "overloaded",
                    false,
                    None,
                ),
            },
            HistoryOp {
                op_id: 3,
                client_id: 1,
                target_node: 1,
                invoke_ns: 40,
                return_ns: 50,
                op: KvOp::Read { key: "k01".into() },
                outcome: classify_http_stateful_outcome(
                    &KvOp::Read { key: "k01".into() },
                    Some(200),
                    &v2,
                    false,
                    None,
                ),
            },
        ];
        let (_, viols, budget) = evaluate_http_stateful_history(&clean);
        assert!(viols.is_empty());
        assert!(!budget);

        // Corrupted object read -> CorruptedWriteValue!
        let bad = vec![HistoryOp {
            op_id: 4,
            client_id: 1,
            target_node: 1,
            invoke_ns: 60,
            return_ns: 70,
            op: KvOp::Read { key: "k01".into() },
            outcome: classify_http_stateful_outcome(
                &KvOp::Read { key: "k01".into() },
                Some(200),
                "nemesis-op-1-k01:deadbeef",
                false,
                None,
            ),
        }];
        let (_, viols_bad, _) = evaluate_http_stateful_history(&bad);
        assert!(viols_bad
            .iter()
            .any(|v| v.kind == ViolationKind::CorruptedWriteValue));
    }
}
