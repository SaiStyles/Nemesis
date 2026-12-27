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
    let mut prev_val_by_key: BTreeMap<String, String> = BTreeMap::new();
    let mut plan = Vec::with_capacity(spec.ops);

    for i in 0..spec.ops {
        let op_id = (i + 1) as u64;
        let client_id = ((i % concurrency) + 1) as u8;
        let k_idx = rng.gen_range(1..=key_space);
        let key = format!("k{k_idx:02}");
        let path = spec.path_template.replace("{{key}}", &key);

        let roll = rng.gen_range(0..100u8);
        if roll < 35 || ((65..85).contains(&roll) && !last_val_by_key.contains_key(&key)) {
            // PUT write with self-verifying payload digest (also used when CAS hits an uninitialized
            // key so we never send a headerless PUT modeled as `Cas(expected=None)`!).
            let val = make_verifiable_value(op_id, &key);
            if let Some(prev) = last_val_by_key.insert(key.clone(), val.clone()) {
                prev_val_by_key.insert(key.clone(), prev);
            }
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
            // Optimistic CAS (`PUT` with non-empty `If-Match: "<etag>"`).
            // On ~35% of CAS ops, deliberately supply a stale value/ETag so servers that ignore
            // `If-Match` fail Porcupine linearizability (`exit 2`), while RFC-compliant servers
            // reject with `412 Precondition Failed` (`swapped = false`, 0% false positives!).
            let cur_val = last_val_by_key.get(&key).cloned().unwrap();
            let use_stale = rng.gen_range(0..100u8) < 35;
            let expected_val = if use_stale {
                prev_val_by_key
                    .get(&key)
                    .filter(|&p| p != &cur_val)
                    .cloned()
                    .unwrap_or_else(|| make_verifiable_value(0, &format!("stale-{key}")))
            } else {
                cur_val
            };
            let next_val = make_verifiable_value(op_id, &key);
            let etag = compute_etag(&expected_val, is_s3);
            if !use_stale {
                if let Some(prev) = last_val_by_key.insert(key.clone(), next_val.clone()) {
                    prev_val_by_key.insert(key.clone(), prev);
                }
            }
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "PUT".to_string(),
                path,
                body: Some(next_val.clone()),
                if_match: Some(etag),
                kv_op: KvOp::Cas {
                    key,
                    expected: Some(expected_val),
                    new_value: next_val,
                },
            });
        } else {
            // DELETE
            if let Some(prev) = last_val_by_key.remove(&key) {
                prev_val_by_key.insert(key.clone(), prev);
            }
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

/// Compute the `If-Match` ETag for `val`:
/// - `driver = "s3"`: quoted RFC 1321 MD5 hex (`"<32-hex>"`), matching real S3 / MinIO / Garage ETags.
/// - `driver = "http-stateful"`: `short_sha256(val)` (16-hex SHA-256 prefix).
pub fn compute_etag(val: &str, is_s3: bool) -> String {
    if is_s3 {
        format!("\"{}\"", md5_hex(val.as_bytes()))
    } else {
        short_sha256(val)
    }
}

/// Pure-Rust zero-dependency RFC 1321 MD5 (used solely for S3/MinIO single-part ETag headers).
fn md5_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (
        0x67452301u32,
        0xefcdab89u32,
        0x98badcfeu32,
        0x10325476u32,
    );
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for w in [a0, b0, c0, d0] {
        for byte in w.to_le_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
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

    #[test]
    fn http_stateful_plan_never_emits_headerless_cas_and_sends_stale_etags_with_rfc1321_md5() {
        // RFC 1321 MD5 test vectors (used for S3/MinIO quoted MD5 ETags).
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            compute_etag("abc", true),
            "\"900150983cd24fb0d6963f7d28e17f72\""
        );

        let mut total_cas = 0usize;
        let mut stale_cas = 0usize;
        for seed in 1..=20u64 {
            let spec = HttpStatefulFuzzSpec {
                driver: "http-kv".into(),
                ops: 32,
                concurrency: 4,
                key_space: 4,
                seed,
                ..Default::default()
            };
            let plan = generate_http_stateful_plan(&spec);
            let mut latest: BTreeMap<String, String> = BTreeMap::new();
            for op in &plan {
                match &op.kv_op {
                    KvOp::Cas {
                        key,
                        expected,
                        new_value,
                    } => {
                        total_cas += 1;
                        // CRITICAL-1 invariant: NEVER emit Cas(expected=None) with headerless PUT!
                        assert!(
                            expected.is_some(),
                            "seed={seed} op={} emitted headerless Cas(expected=None)",
                            op.op_id
                        );
                        assert!(
                            op.if_match.is_some(),
                            "seed={seed} op={} emitted Cas without If-Match header",
                            op.op_id
                        );
                        if latest.get(key) != expected.as_ref() {
                            stale_cas += 1;
                        }
                        if latest.get(key) == expected.as_ref() {
                            latest.insert(key.clone(), new_value.clone());
                        }
                    }
                    KvOp::Write { key, value } => {
                        latest.insert(key.clone(), value.clone());
                    }
                    KvOp::Delete { key } => {
                        latest.remove(key);
                    }
                    KvOp::Read { .. } => {}
                }
            }
        }
        assert!(total_cas > 0, "expected CAS ops across seeds 1..=20");
        assert!(
            stale_cas > 0,
            "expected deliberate stale If-Match CAS ops across seeds 1..=20 to catch ignore_if_match servers"
        );
    }
}
