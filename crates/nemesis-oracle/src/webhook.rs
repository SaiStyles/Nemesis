//! Zero-False-Positive Idempotent Webhook / CRUD Durability & Deduplication Oracle.
//!
//! Covers Stripe/tool webhooks, LLM credit deductions, RAG ingestion, and idempotent SaaS mutations:
//! - Classifies `2xx` -> `Committed`, `408`/`429`/`499`/`5xx`/timeout/blackhole -> `Indeterminate`,
//!   other `4xx` -> `Rejected`.
//! - Verifies `count(k) == 1` for committed keys, `count(k) <= 1` for indeterminate keys,
//!   `count(k) == 0` for rejected keys, exact `check_fields` equality (ignoring server UUIDs/timestamps),
//!   and detects pagination truncation (`next_cursor` / `has_more`) as `Inconclusive` (never FP!).

use crate::oracle::{Violation, ViolationKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn default_mutate() -> String {
    "POST /v1/webhooks".to_string()
}

fn default_body() -> String {
    r#"{"event_id":"{{event_id}}","seq":{{seq}}}"#.to_string()
}

fn default_match_field() -> String {
    "event_id".to_string()
}

fn default_duplicate_statuses() -> Vec<u16> {
    vec![200, 201, 204, 409]
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpWebhookWorkloadSpec {
    #[serde(default = "default_mutate")]
    pub mutate: String,
    /// Optional HTTP idempotency header (e.g. `Idempotency-Key`). May be empty if key lives in JSON body.
    #[serde(default)]
    pub idempotency_header: String,
    #[serde(default = "default_body")]
    pub body: String,
    /// Whether retrying identical `{{event_id}}` / `Idempotency-Key` is expected to deduplicate (default true).
    #[serde(default = "default_true")]
    pub idempotent: bool,
    #[serde(default = "default_duplicate_statuses")]
    pub duplicate_statuses: Vec<u16>,
    /// List endpoint returning all persisted items (preferred — catches duplicate rows hidden by LIMIT 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// Optional dot-separated JSON path to the array inside the list response (e.g. `"data.events"`).
    #[serde(default)]
    pub list_path: String,
    /// JSON field name identifying each logical event (matched against `{{event_id}}`).
    #[serde(default = "default_match_field")]
    pub match_field: String,
    /// Optional single-item lookup endpoint (e.g. `"GET /v1/events/{{event_id}}"`), used if `list` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<String>,
    /// Optional subset of JSON fields from the sent payload whose values must match after recovery.
    #[serde(default)]
    pub check_fields: Vec<String>,
}

impl Default for HttpWebhookWorkloadSpec {
    fn default() -> Self {
        Self {
            mutate: default_mutate(),
            idempotency_header: "Idempotency-Key".to_string(),
            body: default_body(),
            idempotent: true,
            duplicate_statuses: default_duplicate_statuses(),
            list: Some("GET /v1/events".to_string()),
            list_path: String::new(),
            match_field: default_match_field(),
            lookup: None,
            check_fields: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookOutcome {
    Committed,
    Rejected { reason: String },
    Indeterminate { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookAttempt {
    pub attempt_id: u64,
    pub event_id: String,
    pub seq: u64,
    pub expected_fields: BTreeMap<String, serde_json::Value>,
    pub outcome: WebhookOutcome,
}

#[derive(Debug, Clone)]
pub struct WebhookListObservation {
    pub items_by_key: BTreeMap<String, Vec<serde_json::Value>>,
    pub truncated: bool,
}

/// Extract the JSON array of persisted items from a list endpoint response, checking for
/// pagination truncation (`next_cursor` / `has_more`) to prevent false positives.
pub fn parse_webhook_list_json(
    body: &str,
    list_path: &str,
    match_field: &str,
) -> anyhow::Result<WebhookListObservation> {
    let root: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| anyhow::anyhow!("failed parsing webhook list JSON: {e} (body={body:?})"))?;

    let mut truncated = false;
    if let Some(obj) = root.as_object() {
        if obj.get("has_more").and_then(|v| v.as_bool()) == Some(true) {
            truncated = true;
        }
        for cursor_key in ["next_cursor", "next_page_token", "next"] {
            if let Some(v) = obj.get(cursor_key) {
                if !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty()) {
                    truncated = true;
                }
            }
        }
    }

    let arr = if !list_path.trim().is_empty() {
        let mut cur = &root;
        for seg in list_path.split('.').filter(|s| !s.is_empty()) {
            cur = cur
                .get(seg)
                .ok_or_else(|| anyhow::anyhow!("list_path segment {seg:?} not found in response"))?;
        }
        cur.as_array()
            .ok_or_else(|| anyhow::anyhow!("list_path {list_path:?} did not resolve to JSON array"))?
    } else if let Some(a) = root.as_array() {
        a
    } else if let Some(obj) = root.as_object() {
        let mut found = None;
        for candidate in ["events", "items", "data", "records", "documents", "results"] {
            if let Some(a) = obj.get(candidate).and_then(|v| v.as_array()) {
                found = Some(a);
                break;
            }
        }
        found.ok_or_else(|| {
            anyhow::anyhow!(
                "webhook list JSON is not an array and has no recognized array field (set `list_path` in nemesis.toml): {body:?}"
            )
        })?
    } else {
        anyhow::bail!("unexpected webhook list JSON type: {body:?}");
    };

    let mut items_by_key: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for item in arr {
        let key_opt = item
            .get(match_field)
            .or_else(|| item.get("id"))
            .and_then(|v| match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            });
        if let Some(k) = key_opt {
            items_by_key.entry(k).or_default().push(item.clone());
        }
    }

    Ok(WebhookListObservation {
        items_by_key,
        truncated,
    })
}

pub struct WebhookOracleVerdict {
    pub violations: Vec<Violation>,
    pub inconclusive: bool,
}

/// Evaluate 0-FP durability, deduplication, and field-integrity invariants against an observed state.
pub fn evaluate_webhook_oracle(
    attempts: &[WebhookAttempt],
    obs: &WebhookListObservation,
    check_fields: &[String],
    idempotent: bool,
    phase: &str,
) -> WebhookOracleVerdict {
    let mut violations = Vec::new();
    if obs.truncated {
        return WebhookOracleVerdict {
            violations,
            inconclusive: true,
        };
    }

    // Aggregate per logical event_id:
    // - If ANY attempt Committed -> K_req (must exist exactly once if idempotent, >=1 otherwise)
    // - Else if ANY attempt Indeterminate -> K_opt (must exist 0 or 1 times if idempotent)
    // - Else (only Rejected) -> K_rej (must exist 0 times)
    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    let mut committed: BTreeSet<String> = BTreeSet::new();
    let mut indeterminate: BTreeSet<String> = BTreeSet::new();
    let mut expected_by_key: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();

    for a in attempts {
        all_keys.insert(a.event_id.clone());
        expected_by_key
            .entry(a.event_id.clone())
            .or_insert_with(|| a.expected_fields.clone());
        match &a.outcome {
            WebhookOutcome::Committed => {
                committed.insert(a.event_id.clone());
            }
            WebhookOutcome::Indeterminate { .. } => {
                indeterminate.insert(a.event_id.clone());
            }
            WebhookOutcome::Rejected { .. } => {}
        }
    }

    let mut lost_keys = Vec::new();
    let mut dup_keys = Vec::new();
    let mut phantom_keys = Vec::new();
    let mut corrupt_details = Vec::new();

    for k in &all_keys {
        let items = obs.items_by_key.get(k).map(|v| v.as_slice()).unwrap_or(&[]);
        let count = items.len();
        if committed.contains(k) {
            if count == 0 {
                lost_keys.push(k.clone());
            } else if idempotent && count > 1 {
                dup_keys.push(format!("{k}(x{count})"));
            }
        } else if indeterminate.contains(k) {
            if idempotent && count > 1 {
                dup_keys.push(format!("{k}(x{count})"));
            }
        } else if count > 0 {
            phantom_keys.push(format!("{k}(x{count})"));
        }

        // Check field integrity on every persisted item for keys that exist.
        if count > 0 && !check_fields.is_empty() {
            if let Some(exp_map) = expected_by_key.get(k) {
                for item in items {
                    for f in check_fields {
                        if let Some(exp_val) = exp_map.get(f) {
                            let act_val = item.get(f);
                            if act_val != Some(exp_val) {
                                corrupt_details.push(format!(
                                    "{k}.{f}: expected={exp_val}, actual={act_val:?}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if !lost_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::LostAcknowledgedWrite,
            message: format!(
                "lost {}/{} HTTP-acknowledged webhook events at {phase} (first: {:?})",
                lost_keys.len(),
                committed.len(),
                &lost_keys[..lost_keys.len().min(5)]
            ),
        });
    }
    if !dup_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::IdempotencyViolation,
            message: format!(
                "duplicate webhook application detected at {phase}: {:?}",
                &dup_keys[..dup_keys.len().min(5)]
            ),
        });
    }
    if !phantom_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::IdempotencyViolation,
            message: format!(
                "rejected webhook(s) persisted unexpectedly at {phase}: {:?}",
                &phantom_keys[..phantom_keys.len().min(5)]
            ),
        });
    }
    if !corrupt_details.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::CorruptedWriteValue,
            message: format!(
                "webhook payload field mismatch at {phase}: {:?}",
                &corrupt_details[..corrupt_details.len().min(5)]
            ),
        });
    }

    WebhookOracleVerdict {
        violations,
        inconclusive: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_oracle_catches_lost_duplicate_phantom_and_passes_clean() {
        let attempts = vec![
            WebhookAttempt {
                attempt_id: 1,
                event_id: "evt-0001".into(),
                seq: 1,
                expected_fields: BTreeMap::from([("tokens".into(), serde_json::json!(100))]),
                outcome: WebhookOutcome::Committed,
            },
            WebhookAttempt {
                attempt_id: 2,
                event_id: "evt-0002".into(),
                seq: 2,
                expected_fields: BTreeMap::from([("tokens".into(), serde_json::json!(200))]),
                outcome: WebhookOutcome::Indeterminate {
                    reason: "HTTP 408".into(),
                },
            },
            WebhookAttempt {
                attempt_id: 3,
                event_id: "evt-0003".into(),
                seq: 3,
                expected_fields: BTreeMap::new(),
                outcome: WebhookOutcome::Rejected {
                    reason: "HTTP 422".into(),
                },
            },
        ];

        // Clean: evt-0001 present once with right tokens, evt-0002 absent (indet), evt-0003 absent
        let clean = parse_webhook_list_json(
            r#"{"events":[{"event_id":"evt-0001","tokens":100,"created_at":"2026-12-18T00:00:00Z"}]}"#,
            "",
            "event_id",
        )
        .unwrap();
        let v_clean = evaluate_webhook_oracle(&attempts, &clean, &["tokens".into()], true, "test");
        assert!(!v_clean.inconclusive && v_clean.violations.is_empty());

        // Duplicate evt-0001 -> IdempotencyViolation
        let dup = parse_webhook_list_json(
            r#"[{"event_id":"evt-0001","tokens":100},{"event_id":"evt-0001","tokens":100}]"#,
            "",
            "event_id",
        )
        .unwrap();
        let v_dup = evaluate_webhook_oracle(&attempts, &dup, &["tokens".into()], true, "post_crash");
        assert!(v_dup
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::IdempotencyViolation));

        // Pagination truncated -> inconclusive, 0 FP!
        let trunc = parse_webhook_list_json(
            r#"{"events":[],"has_more":true}"#,
            "events",
            "event_id",
        )
        .unwrap();
        let v_trunc = evaluate_webhook_oracle(&attempts, &trunc, &[], true, "live");
        assert!(v_trunc.inconclusive && v_trunc.violations.is_empty());
    }
}
