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
use anyhow::{bail, Result};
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
    /// Optional payload size/framing profile:
    /// - `None` / `"small"`: compact ~30 B self-verifying payloads (default, backward compatible)
    /// - `"mixed"`: deterministic mix of 32 B, 4 KiB, 16 KiB, and 64 KiB multi-page payloads
    /// - `"large"`: multi-page 4 KiB, 64 KiB, and 256 KiB payloads (exercises multi-extent 4K tears)
    /// - `"multipart"`: MIME `multipart/form-data` framed multi-page (4 KiB..64 KiB) payloads
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_profile: Option<String>,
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
            payload_profile: None,
        }
    }
}

impl HttpStatefulFuzzSpec {
    /// Strictly validate `driver` and `payload_profile` so typos or wrong casing never silently
    /// fall back to incompatible ETag/CAS or payload semantics.
    pub fn validate(&self) -> Result<()> {
        let drv = self.driver.as_str();
        if !matches!(
            drv.to_ascii_lowercase().as_str(),
            "http-stateful" | "http-kv" | "kv" | "s3"
        ) || drv != drv.trim()
        {
            bail!(
                "invalid [workload.fuzz].driver={drv:?}: expected \"http-stateful\", \"http-kv\", \"kv\", or \"s3\""
            );
        }
        if let Some(raw) = self.payload_profile.as_deref() {
            match raw {
                "small" | "mixed" | "large" | "multipart" => {}
                other => bail!(
                    "invalid [workload.fuzz].payload_profile={other:?}: expected \"small\", \"mixed\", \"large\", or \"multipart\""
                ),
            }
        }
        Ok(())
    }

    pub fn is_multipage_profile(&self) -> bool {
        matches!(
            self.payload_profile.as_deref(),
            Some("mixed" | "large" | "multipart")
        )
    }
}

/// Insert an HTTP header replacing any existing entry matching `key` case-insensitively
/// so `BTreeMap` never emits duplicate `Content-Type` or `If-Match` headers on the wire.
pub fn insert_header_ci(map: &mut BTreeMap<String, String>, key: &str, val: String) {
    map.retain(|k, _| !k.eq_ignore_ascii_case(key));
    map.insert(key.to_string(), val);
}

/// Insert an HTTP header only if no case-insensitive match already exists in `map`.
pub fn set_default_header_ci(map: &mut BTreeMap<String, String>, key: &str, val: String) {
    if !map.keys().any(|k| k.eq_ignore_ascii_case(key)) {
        map.insert(key.to_string(), val);
    }
}

/// Compact a fuzz history for `<5 KB` `bug.seed` serialization by pruning per-key prefix ops
/// that completed strictly BEFORE that key's last quiescent (non-overlapping) committed
/// `Write` or `Delete`, while keeping all later & concurrent ops intact (0-FP sound!).
///
/// Crucially preserves Herlihy-Wing `u64::MAX` effective return bounds for `Indeterminate`
/// mutating ops (`Write`/`Cas`/`Delete`) so an earlier ambiguous mutation that legally linearized
/// later can NEVER be pruned and fabricated into a phantom read or lost write.
pub fn compact_fuzz_history_for_seed(history: &[HistoryOp]) -> Vec<HistoryOp> {
    let eff_ret = |op: &HistoryOp| -> u64 {
        if op.op.is_mutating() && matches!(op.outcome, OpOutcome::Indeterminate { .. }) {
            u64::MAX
        } else {
            op.return_ns
        }
    };
    let mut last_quiescent_commit_ns: BTreeMap<&str, u64> = BTreeMap::new();
    for h in history {
        let key = match &h.op {
            KvOp::Write { key, .. }
            | KvOp::Read { key }
            | KvOp::Cas { key, .. }
            | KvOp::Delete { key } => key.as_str(),
        };
        let is_state_reset = matches!(
            (&h.op, &h.outcome),
            (KvOp::Write { .. }, OpOutcome::Ok { output: KvOutput::WriteOk })
                | (
                    KvOp::Delete { .. },
                    OpOutcome::Ok {
                        output: KvOutput::DeleteOk
                    }
                )
        );
        if !is_state_reset {
            continue;
        }
        // Check no other op on the same key overlaps `[h.invoke_ns, h.return_ns]` under
        // Herlihy-Wing effective return bounds (`Indeterminate` mutations extend to `u64::MAX`).
        let overlaps = history.iter().any(|other| {
            if other.op_id == h.op_id {
                return false;
            }
            let ok = match &other.op {
                KvOp::Write { key, .. }
                | KvOp::Read { key }
                | KvOp::Cas { key, .. }
                | KvOp::Delete { key } => key.as_str(),
            };
            ok == key && other.invoke_ns <= h.return_ns && eff_ret(other) >= h.invoke_ns
        });
        if !overlaps {
            let entry = last_quiescent_commit_ns.entry(key).or_insert(0);
            if h.invoke_ns > *entry {
                *entry = h.invoke_ns;
            }
        }
    }

    history
        .iter()
        .filter(|h| {
            let key = match &h.op {
                KvOp::Write { key, .. }
                | KvOp::Read { key }
                | KvOp::Cas { key, .. }
                | KvOp::Delete { key } => key.as_str(),
            };
            match last_quiescent_commit_ns.get(key) {
                Some(&cutoff_invoke_ns) => eff_ret(h) >= cutoff_invoke_ns,
                None => true,
            }
        })
        .cloned()
        .collect()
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
    pub content_type: Option<String>,
    pub kv_op: KvOp,
}

fn select_payload_size_and_multipart(profile: Option<&str>, rng: &mut ChaCha8Rng) -> (usize, bool) {
    match profile.map(str::trim).unwrap_or("small") {
        "mixed" => {
            const SIZES: [usize; 4] = [32, 4_096, 16_384, 65_536];
            (SIZES[rng.gen_range(0..SIZES.len())], false)
        }
        "large" => {
            const SIZES: [usize; 3] = [4_096, 65_536, 262_144];
            (SIZES[rng.gen_range(0..SIZES.len())], false)
        }
        "multipart" => {
            const SIZES: [usize; 3] = [4_096, 16_384, 65_536];
            (SIZES[rng.gen_range(0..SIZES.len())], true)
        }
        _ => (0, false),
    }
}

/// Generate a deterministic concurrent workload of `PUT`/`GET`/`CAS` (`If-Match`)/`DELETE` ops
/// over `spec.key_space` keys with self-verifying SHA-256 value payloads (supporting small,
/// multi-page 4 KiB..256 KiB, and multipart payloads while keeping Porcupine/seed tokens compact).
pub fn generate_http_stateful_plan(spec: &HttpStatefulFuzzSpec) -> Vec<PlannedHttpFuzzOp> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.seed ^ 0x5333_F022);
    let key_space = spec.key_space.clamp(1, 64);
    let concurrency = spec.concurrency.clamp(1, 8);
    let is_s3 = spec.driver.eq_ignore_ascii_case("s3");

    // Store full raw bodies so `If-Match` ETags hash the exact bytes sent to the server,
    // while `KvOp` stores compact self-verifying canonical tokens (~48 B) so `<5 KB` seeds &
    // Porcupine stay tiny even for 256 KiB payloads!
    let mut last_raw_by_key: BTreeMap<String, String> = BTreeMap::new();
    let mut prev_raw_by_key: BTreeMap<String, String> = BTreeMap::new();
    let mut plan = Vec::with_capacity(spec.ops);

    for i in 0..spec.ops {
        let op_id = (i + 1) as u64;
        let client_id = ((i % concurrency) + 1) as u8;
        let k_idx = rng.gen_range(1..=key_space);
        let key = format!("k{k_idx:02}");
        let path = spec.path_template.replace("{{key}}", &key);

        let roll = rng.gen_range(0..100u8);
        if roll < 35 || ((65..85).contains(&roll) && !last_raw_by_key.contains_key(&key)) {
            // PUT write with self-verifying payload digest (also used when CAS hits an uninitialized
            // key so we never send a headerless PUT modeled as `Cas(expected=None)`!).
            let (target_sz, is_mp) =
                select_payload_size_and_multipart(spec.payload_profile.as_deref(), &mut rng);
            let (raw_val, tok, content_type) = if is_mp {
                let (mp_body, ct, inner) = make_verifiable_multipart_value(op_id, &key, target_sz);
                let t = canonical_token_from_verified(&inner);
                (mp_body, t, Some(ct))
            } else if target_sz > 64 {
                let v = make_verifiable_value_sized(op_id, &key, target_sz);
                let t = canonical_token_from_verified(&v);
                (v, t, None)
            } else {
                let v = make_verifiable_value(op_id, &key);
                let t = canonical_token_from_verified(&v);
                (v, t, None)
            };
            if let Some(prev) = last_raw_by_key.insert(key.clone(), raw_val.clone()) {
                prev_raw_by_key.insert(key.clone(), prev);
            }
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "PUT".to_string(),
                path,
                body: Some(raw_val),
                if_match: None,
                content_type,
                kv_op: KvOp::Write { key, value: tok },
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
                content_type: None,
                kv_op: KvOp::Read { key },
            });
        } else if roll < 85 {
            // Optimistic CAS (`PUT` with non-empty `If-Match: "<etag>"`).
            // On ~35% of CAS ops, deliberately supply a stale value/ETag so servers that ignore
            // `If-Match` fail Porcupine linearizability (`exit 2`), while RFC-compliant servers
            // reject with `412 Precondition Failed` (`swapped = false`, 0% false positives!).
            let cur_raw = last_raw_by_key.get(&key).cloned().unwrap();
            let use_stale = rng.gen_range(0..100u8) < 35;
            let expected_raw = if use_stale {
                prev_raw_by_key
                    .get(&key)
                    .filter(|&p| p != &cur_raw)
                    .cloned()
                    .unwrap_or_else(|| make_verifiable_value(0, &format!("stale-{key}")))
            } else {
                cur_raw
            };
            let (target_sz, is_mp) =
                select_payload_size_and_multipart(spec.payload_profile.as_deref(), &mut rng);
            let (next_raw, next_tok, content_type) = if is_mp {
                let (mp_body, ct, inner) = make_verifiable_multipart_value(op_id, &key, target_sz);
                let t = canonical_token_from_verified(&inner);
                (mp_body, t, Some(ct))
            } else if target_sz > 64 {
                let v = make_verifiable_value_sized(op_id, &key, target_sz);
                let t = canonical_token_from_verified(&v);
                (v, t, None)
            } else {
                let v = make_verifiable_value(op_id, &key);
                let t = canonical_token_from_verified(&v);
                (v, t, None)
            };
            let etag = compute_etag(&expected_raw, is_s3);
            let expected_tok = extract_multipart_payload(expected_raw.trim())
                .map(canonical_token_from_verified)
                .unwrap_or_else(|| canonical_token_from_verified(&expected_raw));
            if !use_stale {
                if let Some(prev) = last_raw_by_key.insert(key.clone(), next_raw.clone()) {
                    prev_raw_by_key.insert(key.clone(), prev);
                }
            }
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "PUT".to_string(),
                path,
                body: Some(next_raw),
                if_match: Some(etag),
                content_type,
                kv_op: KvOp::Cas {
                    key,
                    expected: Some(expected_tok),
                    new_value: next_tok,
                },
            });
        } else {
            // DELETE
            if let Some(prev) = last_raw_by_key.remove(&key) {
                prev_raw_by_key.insert(key.clone(), prev);
            }
            plan.push(PlannedHttpFuzzOp {
                op_id,
                client_id,
                key: key.clone(),
                method: "DELETE".to_string(),
                path,
                body: None,
                if_match: None,
                content_type: None,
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

/// Construct a deterministic multi-page (`target_bytes` up to 512 KiB) self-verifying ASCII payload
/// whose every 512-byte sector has unique sector-indexed content and whose trailing `:sha16` covers
/// the entire payload so ANY 4 KiB tear, truncation, or 1-bit flip fails `verify_value_integrity`.
pub fn make_verifiable_value_sized(op_id: u64, key: &str, target_bytes: usize) -> String {
    let clamped = target_bytes.clamp(128, 512 * 1024);
    let prefix = format!("nemesis-op-{op_id}-{key}-sz{clamped}:");
    // Reserve 17 bytes for trailing `:<16-hex-sha>`.
    let want_body_len = clamped.saturating_sub(17);
    let mut body = String::with_capacity(clamped);
    body.push_str(&prefix);
    let mut sector_idx = 0u64;
    while body.len() < want_body_len {
        let tag = format!("[s{sector_idx:04}:o{op_id}:{key}]");
        let rem = want_body_len - body.len();
        if tag.len() <= rem {
            body.push_str(&tag);
        } else {
            body.push_str(&tag[..rem]);
            break;
        }
        // Fill remaining bytes up to next 512B boundary with deterministic printable chars.
        let pad_target = ((body.len() / 512) + 1) * 512;
        let fill_end = pad_target.min(want_body_len);
        let fill_ch = (b'a' + (((op_id.wrapping_add(sector_idx)) % 26) as u8)) as char;
        while body.len() < fill_end {
            body.push(fill_ch);
        }
        sector_idx += 1;
    }
    let h = short_sha256(&body);
    body.push(':');
    body.push_str(&h);
    body
}

/// Construct a strictly RFC 2046 §5.1.1 / RFC 7578 valid `multipart/form-data` payload,
/// returning `(raw_multipart_body, content_type, inner_verifiable_payload)`.
/// Works with 0% false positives on BOTH raw object stores (S3/MinIO/KV) AND multipart-parsing
/// servers (Go `mime/multipart`, Rust `multer`, Python `python-multipart`)!
pub fn make_verifiable_multipart_value(
    op_id: u64,
    key: &str,
    target_bytes: usize,
) -> (String, String, String) {
    let boundary = format!("nemesis-mp-b{op_id}-{key}");
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let inner = make_verifiable_value_sized(op_id, key, target_bytes.clamp(1024, 256 * 1024));
    let raw = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\n{key}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"payload\"; filename=\"{key}.bin\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n{inner}\r\n--{boundary}--\r\n"
    );
    (raw, content_type, inner)
}

/// Extract the verified `payload` part from an RFC-valid Nemesis `multipart/form-data` body
/// (for raw object stores that store and return the raw multipart body verbatim).
fn extract_multipart_payload(trimmed: &str) -> Option<&str> {
    if !trimmed.starts_with("--nemesis-mp-b") {
        return None;
    }
    let first_crlf = trimmed.find("\r\n")?;
    let open_delim = &trimmed[..first_crlf];
    let close_delim = format!("\r\n{open_delim}--");
    if !trimmed.ends_with(&close_delim) {
        return None;
    }
    let payload_hdr = "Content-Type: application/octet-stream\r\n\r\n";
    let hdr_pos = trimmed.find(payload_hdr)?;
    let inner_start = hdr_pos + payload_hdr.len();
    let inner_end = trimmed.len() - close_delim.len();
    if inner_start >= inner_end {
        return None;
    }
    Some(&trimmed[inner_start..inner_end])
}

const CANONICAL_TOK_PREFIX: &str = "nemesis-tok:";

/// Compress a verified multi-page value (`> 128 B`) into a compact (~48 B) self-verifying
/// canonical token for `HistoryOp` / Porcupine / `<5 KB` `bug.seed`. Small values stay verbatim.
fn canonical_token_from_verified(raw: &str) -> String {
    if raw.len() <= 128 {
        return raw.to_string();
    }
    let digest = short_sha256(raw);
    let payload = format!("len={}:{digest}", raw.len());
    let mac = short_sha256(&format!("tok:{payload}"));
    format!("{CANONICAL_TOK_PREFIX}{payload}:{mac}")
}

/// Verify a raw HTTP response body (rejecting spoofed `nemesis-tok:` strings!).
fn verify_raw_value_integrity(val: &str) -> bool {
    if val.starts_with(CANONICAL_TOK_PREFIX) {
        return false;
    }
    let Some((prefix, hex)) = val.rsplit_once(':') else {
        return false;
    };
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    short_sha256(prefix) == hex
}

pub fn verify_value_integrity(val: &str) -> bool {
    if let Some(rest) = val.strip_prefix(CANONICAL_TOK_PREFIX) {
        let Some((payload, mac)) = rest.rsplit_once(':') else {
            return false;
        };
        return mac.len() == 16 && short_sha256(&format!("tok:{payload}")) == mac;
    }
    if let Some(inner) = extract_multipart_payload(val.trim()) {
        return verify_raw_value_integrity(inner);
    }
    verify_raw_value_integrity(val)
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
/// Verifies full multi-page & multipart payload integrity on `GET` and normalizes verified >128 B
/// payloads into compact canonical tokens so Porcupine and `<5 KB` `bug.seed` stay compact.
pub fn classify_http_stateful_outcome(
    kv_op: &KvOp,
    status: Option<u16>,
    body: &str,
    timed_out: bool,
    err: Option<&str>,
) -> OpOutcome {
    classify_http_stateful_outcome_for_driver("kv", kv_op, status, body, timed_out, err)
}

/// Driver-aware 0-FP HTTP status -> `OpOutcome` classifier.
/// For `driver == "s3"`, HTTP `409 Conflict` on a CAS request is mapped to `Indeterminate`
/// (since distributed S3 servers return `409` for cluster/bucket/leader conflicts that do not
/// prove an ETag mismatch); only `412 Precondition Failed` proves `CasResult { swapped: false }`.
pub fn classify_http_stateful_outcome_for_driver(
    driver: &str,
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
    let is_s3 = driver.eq_ignore_ascii_case("s3");
    match (kv_op, status) {
        (KvOp::Read { .. }, Some(200..=299)) => {
            let trimmed = body.trim();
            let normalized = if trimmed.is_empty() {
                // Nemesis never writes empty values; a 0-byte 200 OK body (e.g. O_TRUNC crash)
                // is deterministic corruption even if Porcupine hits BudgetExceeded.
                "CORRUPT:len=0:".to_string()
            } else if let Some(inner) = extract_multipart_payload(trimmed) {
                if verify_raw_value_integrity(inner) {
                    canonical_token_from_verified(inner)
                } else {
                    let mut end = inner.len().min(60);
                    while end > 0 && !inner.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!("CORRUPT:mp_len={}:{}", inner.len(), &inner[..end])
                }
            } else if verify_raw_value_integrity(trimmed) {
                canonical_token_from_verified(trimmed)
            } else {
                // Preserve a compact corrupted marker so `evaluate_http_stateful_history` always
                // flags `CorruptedWriteValue` without embedding 256 KiB of garbage in `bug.seed`.
                let mut end = trimmed.len().min(60);
                while end > 0 && !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                format!("CORRUPT:len={}:{}", trimmed.len(), &trimmed[..end])
            };
            OpOutcome::Ok {
                output: KvOutput::ReadVal {
                    value: Some(normalized),
                },
            }
        }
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
        (KvOp::Cas { .. }, Some(412)) => OpOutcome::Ok {
            output: KvOutput::CasResult { swapped: false },
        },
        (KvOp::Cas { .. }, Some(409)) => {
            if is_s3 {
                OpOutcome::Indeterminate {
                    reason: "HTTP 409 Conflict on S3 CAS (ambiguous cluster/concurrent conflict; only 412 proves ETag mismatch)".to_string(),
                }
            } else {
                OpOutcome::Ok {
                    output: KvOutput::CasResult { swapped: false },
                }
            }
        }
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
            if !verify_value_integrity(v) {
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

    #[test]
    fn multipage_and_multipart_payloads_verify_catch_1bit_tear_and_block_token_spoofing() {
        for profile in ["mixed", "large", "multipart"] {
            let spec = HttpStatefulFuzzSpec {
                driver: "s3".into(),
                ops: 24,
                concurrency: 4,
                key_space: 3,
                seed: 777,
                payload_profile: Some(profile.into()),
                ..Default::default()
            };
            spec.validate().unwrap();
            let plan = generate_http_stateful_plan(&spec);
            let mut saw_multipage = false;
            for op in &plan {
                if let Some(body) = &op.body {
                    assert!(verify_value_integrity(body));
                    if body.len() >= 4096 {
                        saw_multipage = true;
                        // Compact token in KvOp stays tiny (< 64 B) for <5 KB bug.seed!
                        if let KvOp::Write { value, .. } | KvOp::Cas { new_value: value, .. } =
                            &op.kv_op
                        {
                            assert!(value.len() <= 64, "token too large: {}", value.len());
                            assert!(verify_value_integrity(value));
                            // Valid HTTP GET returns full body -> normalizes to exact same token!
                            let ok_out = classify_http_stateful_outcome(
                                &KvOp::Read {
                                    key: op.key.clone(),
                                },
                                Some(200),
                                body,
                                false,
                                None,
                            );
                            assert_eq!(
                                ok_out,
                                OpOutcome::Ok {
                                    output: KvOutput::ReadVal {
                                        value: Some(value.clone())
                                    }
                                }
                            );
                            // For multipart: BOTH raw multipart body AND extracted inner payload
                            // normalize to the exact same canonical token (0 FP on both store types!),
                            // AND raw body ends strictly with RFC 2046 `--{boundary}--\r\n`!
                            if profile == "multipart" {
                                assert!(
                                    body.ends_with("--\r\n"),
                                    "multipart body must end cleanly with RFC 2046 close-delimiter + CRLF"
                                );
                                let inner = extract_multipart_payload(body.trim()).unwrap();
                                let parsed_out = classify_http_stateful_outcome(
                                    &KvOp::Read {
                                        key: op.key.clone(),
                                    },
                                    Some(200),
                                    inner,
                                    false,
                                    None,
                                );
                                assert_eq!(parsed_out, ok_out);
                            }
                            // 1-bit corruption in middle of 4K+ payload MUST fail verification!
                            let mut torn = body.clone().into_bytes();
                            torn[2048] ^= 0x01;
                            let torn_str = String::from_utf8_lossy(&torn);
                            let bad_out = classify_http_stateful_outcome(
                                &KvOp::Read {
                                    key: op.key.clone(),
                                },
                                Some(200),
                                &torn_str,
                                false,
                                None,
                            );
                            if let OpOutcome::Ok {
                                output: KvOutput::ReadVal { value: Some(v) },
                            } = bad_out
                            {
                                assert!(
                                    !verify_value_integrity(&v),
                                    "1-bit torn payload must fail integrity check"
                                );
                            } else {
                                panic!("expected ReadVal for torn response");
                            }
                            // Spoofing canonical token over HTTP MUST be rejected as corrupt!
                            let spoof_out = classify_http_stateful_outcome(
                                &KvOp::Read {
                                    key: op.key.clone(),
                                },
                                Some(200),
                                value,
                                false,
                                None,
                            );
                            if let OpOutcome::Ok {
                                output: KvOutput::ReadVal { value: Some(v) },
                            } = spoof_out
                            {
                                assert!(
                                    !verify_value_integrity(&v),
                                    "server echoing nemesis-tok: must be rejected as corrupt"
                                );
                            } else {
                                panic!("expected ReadVal for spoof response");
                            }
                        }
                    }
                    if profile == "multipart" {
                        assert!(
                            op.content_type
                                .as_deref()
                                .is_some_and(|ct| ct.starts_with("multipart/form-data; boundary=")),
                            "multipart profile must set multipart Content-Type"
                        );
                    }
                }
            }
            assert!(
                saw_multipage,
                "profile {profile:?} must generate >=4 KiB payloads"
            );
        }
        // Invalid payload_profile must fail validation (never silently downgrade).
        let bad = HttpStatefulFuzzSpec {
            payload_profile: Some("Large".into()),
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        // 0-byte O_TRUNC 200 OK must raise CorruptedWriteValue directly!
        let trunc = vec![HistoryOp {
            op_id: 99,
            client_id: 1,
            target_node: 1,
            invoke_ns: 1,
            return_ns: 2,
            op: KvOp::Read { key: "k01".into() },
            outcome: classify_http_stateful_outcome(
                &KvOp::Read { key: "k01".into() },
                Some(200),
                "",
                false,
                None,
            ),
        }];
        let (_, trunc_v, _) = evaluate_http_stateful_history(&trunc);
        assert!(trunc_v
            .iter()
            .any(|v| v.kind == ViolationKind::CorruptedWriteValue));
    }

    #[test]
    fn s3_cas_409_maps_to_indeterminate_while_412_and_kv_409_prove_not_swapped() {
        let cas = KvOp::Cas {
            key: "k01".to_string(),
            expected: Some("v1".to_string()),
            new_value: "v2".to_string(),
        };
        let s3_409 =
            classify_http_stateful_outcome_for_driver("s3", &cas, Some(409), "", false, None);
        assert!(
            matches!(s3_409, OpOutcome::Indeterminate { .. }),
            "S3 CAS 409 must map to Indeterminate (0-FP on distributed S3 clusters), got {s3_409:?}"
        );
        let s3_412 =
            classify_http_stateful_outcome_for_driver("s3", &cas, Some(412), "", false, None);
        assert_eq!(
            s3_412,
            OpOutcome::Ok {
                output: KvOutput::CasResult { swapped: false }
            }
        );
        let kv_409 =
            classify_http_stateful_outcome_for_driver("kv", &cas, Some(409), "", false, None);
        assert_eq!(
            kv_409,
            OpOutcome::Ok {
                output: KvOutput::CasResult { swapped: false }
            }
        );

        // Herlihy-Wing compaction soundness: an Indeterminate mutating op extends to u64::MAX
        // and MUST NOT be pruned by a subsequent Write (which would fabricate a phantom read!).
        let v1 = make_verifiable_value(1, "k01");
        let v2 = make_verifiable_value(2, "k01");
        let hist = vec![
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
                outcome: OpOutcome::Indeterminate {
                    reason: "HTTP 503".into(),
                },
            },
            HistoryOp {
                op_id: 2,
                client_id: 2,
                target_node: 1,
                invoke_ns: 25,
                return_ns: 30,
                op: KvOp::Write {
                    key: "k01".into(),
                    value: v2,
                },
                outcome: OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            },
            HistoryOp {
                op_id: 3,
                client_id: 3,
                target_node: 1,
                invoke_ns: 40,
                return_ns: 50,
                op: KvOp::Read { key: "k01".into() },
                outcome: OpOutcome::Ok {
                    output: KvOutput::ReadVal { value: Some(v1) },
                },
            },
        ];
        let compacted = compact_fuzz_history_for_seed(&hist);
        assert_eq!(compacted.len(), 3, "Indeterminate write must never be pruned");
        let (lin, viols, _) = evaluate_http_stateful_history(&compacted);
        assert!(
            matches!(lin, LinearizabilityVerdict::Linearizable { .. }) && viols.is_empty(),
            "compacted history must stay Linearizable, got {lin:?} / {viols:?}"
        );

        // Driver validation rejects typos.
        let bad_drv = HttpStatefulFuzzSpec {
            driver: "s3 ".into(),
            ..Default::default()
        };
        assert!(bad_drv.validate().is_err());
    }
}
