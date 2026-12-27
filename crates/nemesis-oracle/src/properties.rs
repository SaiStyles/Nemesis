//! Antithesis-style property assertions engine (`always` / `always_or_unreachable` / `sometimes` /
//! `reachable` / `unreachable`) for Nemesis v0.5 (`SCHEMA_VERSION = 3`).
//!
//! Targets write single-line JSONL events (`<= 4096 B`, atomic Linux `O_APPEND` under `PIPE_BUF`)
//! to `$NEMESIS_ASSERTIONS_FILE` (`/run/nemesis/props.jsonl`, RAM tmpfs bind-mounted into OCI
//! containers, streamed live to host RAM over the 2nd virtio-serial port `nemesis.props`).
//!
//! Zero-FP contract:
//! - `always` / `always_or_unreachable` evaluating `cond == false` -> immediate `Fail` (`exit 2`).
//! - `unreachable` hit -> immediate `Fail` (`exit 2`).
//! - Unmet `sometimes` / `reachable` or unevaluated `always` on an aggregate campaign defaults to
//!   `Inconclusive` (`exit 3`, never false `Fail`), unless the property explicitly sets
//!   `severity = "fail"` or the user passes `--strict-properties`.
//! - Any dropped, truncated, or malformed JSONL line sets `properties_dropped > 0` (fail-closed `Inconclusive`).

use crate::oracle::{Violation, ViolationKind};
use crate::redact::{cap_utf8_bytes, Redactor};
use crate::verdict::{CoverageProof, CoverageRequirements};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyKind {
    Always,
    AlwaysOrUnreachable,
    Sometimes,
    Reachable,
    Unreachable,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertySeverity {
    #[default]
    Inconclusive,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyExpectation {
    pub id: String,
    pub kind: PropertyKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<PropertySeverity>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyConfig {
    #[serde(default)]
    pub on_unmet_sometimes: PropertySeverity,
    #[serde(default)]
    pub expect: Vec<PropertyExpectation>,
}

impl PropertyConfig {
    pub fn is_default(&self) -> bool {
        self.on_unmet_sometimes == PropertySeverity::Inconclusive && self.expect.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PropertyRecord {
    pub id: String,
    pub kind: Option<PropertyKind>,
    pub declared: bool,
    pub severity_override: Option<PropertySeverity>,
    pub pass_count: u64,
    pub fail_count: u64,
    pub hit_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_guidance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failure_witness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_loc: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawCatalogDecl {
    id: String,
    kind: PropertyKind,
}

#[derive(Debug, Deserialize)]
struct RawPropLine {
    #[serde(default)]
    v: Option<u32>,
    #[serde(default)]
    id: Option<String>,
    kind: String,
    #[serde(default)]
    cond: Option<bool>,
    #[serde(default)]
    guidance: Option<f64>,
    #[serde(default)]
    loc: Option<String>,
    #[serde(default)]
    details: Option<serde_json::Value>,
    #[serde(default)]
    declarations: Vec<RawCatalogDecl>,
}

/// Aggregated property assertion ledger across one VM boot or an entire multiverse/sweep campaign.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PropertyLedger {
    pub on_unmet_sometimes: PropertySeverity,
    pub records: BTreeMap<String, PropertyRecord>,
    pub dropped_events: u64,
    pub malformed_lines: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PropertyEvalResult {
    pub violations: Vec<Violation>,
    pub declared_count: usize,
    pub always_failed: usize,
    pub always_unevaluated: usize,
    pub sometimes_met: usize,
    pub sometimes_unmet: usize,
    pub reachable_missed: usize,
    pub total_dropped: u64,
    pub unmet_ids: Vec<String>,
}

impl PropertyLedger {
    pub fn from_config(cfg: &PropertyConfig) -> Self {
        let mut ledger = Self {
            on_unmet_sometimes: cfg.on_unmet_sometimes,
            records: BTreeMap::new(),
            dropped_events: 0,
            malformed_lines: 0,
            truncated: false,
        };
        for exp in &cfg.expect {
            ledger.declare(&exp.id, exp.kind, exp.severity);
        }
        ledger
    }

    pub fn declare(
        &mut self,
        id: &str,
        kind: PropertyKind,
        severity_override: Option<PropertySeverity>,
    ) {
        let clean_id = id.trim();
        if clean_id.is_empty() {
            return;
        }
        let rec = self
            .records
            .entry(clean_id.to_string())
            .or_insert_with(|| PropertyRecord {
                id: clean_id.to_string(),
                ..Default::default()
            });
        rec.declared = true;
        if rec.kind.is_none() {
            rec.kind = Some(kind);
        }
        if severity_override.is_some() {
            rec.severity_override = severity_override;
        }
    }

    pub fn record_dropped(&mut self, count: u64, truncated: bool) {
        self.dropped_events = self.dropped_events.saturating_add(count);
        self.truncated |= truncated;
    }

    /// Ingest raw JSONL lines (from `nemesis.props` stream or `DrainProperties` RPC),
    /// scrubbing all untrusted fields through `redactor`.
    pub fn ingest_lines(&mut self, lines: &[String], redactor: &Redactor) {
        for raw in lines {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: RawPropLine = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => {
                    self.malformed_lines = self.malformed_lines.saturating_add(1);
                    continue;
                }
            };
            if let Some(v) = parsed.v {
                if v != 1 {
                    self.malformed_lines = self.malformed_lines.saturating_add(1);
                    continue;
                }
            }

            if parsed.kind == "catalog" {
                for decl in parsed.declarations {
                    self.declare(&decl.id, decl.kind, None);
                }
                continue;
            }

            let kind = match parsed.kind.as_str() {
                "always" => PropertyKind::Always,
                "always_or_unreachable" => PropertyKind::AlwaysOrUnreachable,
                "sometimes" => PropertyKind::Sometimes,
                "reachable" => PropertyKind::Reachable,
                "unreachable" => PropertyKind::Unreachable,
                _ => {
                    self.malformed_lines = self.malformed_lines.saturating_add(1);
                    continue;
                }
            };

            let Some(id_raw) = parsed.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                self.malformed_lines = self.malformed_lines.saturating_add(1);
                continue;
            };
            let id = cap_utf8_bytes(&redactor.scrub_untrusted_output(id_raw), 128);
            let loc = parsed
                .loc
                .as_deref()
                .map(|l| cap_utf8_bytes(&redactor.scrub_untrusted_output(l), 160));
            let details_str = parsed.details.map(|mut val| {
                redactor.scrub_json_value(&mut val);
                cap_utf8_bytes(&val.to_string(), 320)
            });

            let rec = self
                .records
                .entry(id.clone())
                .or_insert_with(|| PropertyRecord {
                    id: id.clone(),
                    ..Default::default()
                });
            if rec.kind.is_none() {
                rec.kind = Some(kind);
            }
            rec.hit_count = rec.hit_count.saturating_add(1);
            if let Some(l) = &loc {
                rec.last_loc = Some(l.clone());
            }

            if let Some(g) = parsed.guidance {
                if g.is_finite() {
                    let clamped = g.max(0.0);
                    rec.min_guidance = Some(match rec.min_guidance {
                        Some(prev) => prev.min(clamped),
                        None => clamped,
                    });
                }
            }

            match kind {
                PropertyKind::Always | PropertyKind::AlwaysOrUnreachable => {
                    let ok = parsed.cond.unwrap_or(false);
                    if ok {
                        rec.pass_count = rec.pass_count.saturating_add(1);
                    } else {
                        rec.fail_count = rec.fail_count.saturating_add(1);
                        if rec.first_failure_witness.is_none() {
                            rec.first_failure_witness = Some(format_witness(
                                &id,
                                loc.as_deref(),
                                details_str.as_deref(),
                            ));
                        }
                    }
                }
                PropertyKind::Sometimes => {
                    let ok = parsed.cond.unwrap_or(false);
                    if ok {
                        rec.pass_count = rec.pass_count.saturating_add(1);
                        rec.min_guidance = Some(0.0);
                    } else {
                        rec.fail_count = rec.fail_count.saturating_add(1);
                    }
                }
                PropertyKind::Reachable => {
                    rec.pass_count = rec.pass_count.saturating_add(1);
                    rec.min_guidance = Some(0.0);
                }
                PropertyKind::Unreachable => {
                    rec.fail_count = rec.fail_count.saturating_add(1);
                    if rec.first_failure_witness.is_none() {
                        rec.first_failure_witness = Some(format_witness(
                            &id,
                            loc.as_deref(),
                            details_str.as_deref(),
                        ));
                    }
                }
            }
        }
    }

    /// Merge observations from a child multiverse branch / trial into this aggregate ledger.
    pub fn merge(&mut self, other: &PropertyLedger) {
        self.dropped_events = self.dropped_events.saturating_add(other.dropped_events);
        self.malformed_lines = self.malformed_lines.saturating_add(other.malformed_lines);
        self.truncated |= other.truncated;

        for (id, orec) in &other.records {
            let rec = self
                .records
                .entry(id.clone())
                .or_insert_with(|| PropertyRecord {
                    id: id.clone(),
                    ..Default::default()
                });
            rec.declared |= orec.declared;
            if rec.kind.is_none() {
                rec.kind = orec.kind;
            }
            if rec.severity_override.is_none() {
                rec.severity_override = orec.severity_override;
            }
            rec.pass_count = rec.pass_count.saturating_add(orec.pass_count);
            rec.fail_count = rec.fail_count.saturating_add(orec.fail_count);
            rec.hit_count = rec.hit_count.saturating_add(orec.hit_count);
            if let Some(og) = orec.min_guidance {
                rec.min_guidance = Some(match rec.min_guidance {
                    Some(prev) => prev.min(og),
                    None => og,
                });
            }
            if rec.first_failure_witness.is_none() && orec.first_failure_witness.is_some() {
                rec.first_failure_witness = orec.first_failure_witness.clone();
            }
            if orec.last_loc.is_some() {
                rec.last_loc = orec.last_loc.clone();
            }
        }
    }

    /// Compute positive progress score (`>= 0.0`) when `branch` shrinks `min_guidance` or
    /// satisfies a previously unmet `sometimes`/`reachable` property relative to `self`.
    pub fn guidance_improvement_from(&self, branch: &PropertyLedger) -> f64 {
        let mut score = 0.0f64;
        for (id, brec) in &branch.records {
            let kind = brec.kind.or_else(|| self.records.get(id).and_then(|r| r.kind));
            if !matches!(kind, Some(PropertyKind::Sometimes | PropertyKind::Reachable)) {
                continue;
            }
            let prev = self.records.get(id);
            let prev_met = prev.is_some_and(|r| r.pass_count > 0);
            if !prev_met && brec.pass_count > 0 {
                // Newly satisfied a previously unmet sometimes/reachable property!
                score += 2.0;
                continue;
            }
            if let Some(bg) = brec.min_guidance {
                match prev.and_then(|r| r.min_guidance) {
                    Some(pg) if bg < pg && pg > 0.0 => {
                        let frac = ((pg - bg) / pg.max(1.0)).clamp(0.0, 1.0);
                        score += frac;
                    }
                    None if bg.is_finite() => {
                        score += 0.25;
                    }
                    _ => {}
                }
            }
        }
        score.min(4.0)
    }

    /// Evaluate safety and (when `is_aggregate == true`) liveness/reachability properties.
    pub fn evaluate(&self, is_aggregate: bool, strict_properties: bool) -> PropertyEvalResult {
        let mut out = PropertyEvalResult {
            total_dropped: self
                .dropped_events
                .saturating_add(self.malformed_lines)
                .saturating_add(u64::from(self.truncated)),
            ..Default::default()
        };

        for rec in self.records.values() {
            if rec.declared {
                out.declared_count += 1;
            }
            let Some(kind) = rec.kind else {
                continue;
            };
            match kind {
                PropertyKind::Always | PropertyKind::AlwaysOrUnreachable => {
                    if rec.fail_count > 0 {
                        out.always_failed += 1;
                        let msg = rec.first_failure_witness.clone().unwrap_or_else(|| {
                            format!(
                                "property `{}` ({kind:?}) failed {} time(s)",
                                rec.id, rec.fail_count
                            )
                        });
                        out.violations.push(Violation {
                            kind: ViolationKind::PropertyAlwaysViolated,
                            message: msg,
                        });
                    } else if is_aggregate
                        && matches!(kind, PropertyKind::Always)
                        && rec.declared
                        && rec.hit_count == 0
                    {
                        out.always_unevaluated += 1;
                        out.unmet_ids.push(rec.id.clone());
                    }
                }
                PropertyKind::Unreachable => {
                    if rec.hit_count > 0 {
                        let msg = rec.first_failure_witness.clone().unwrap_or_else(|| {
                            format!(
                                "unreachable property `{}` was hit {} time(s)",
                                rec.id, rec.hit_count
                            )
                        });
                        out.violations.push(Violation {
                            kind: ViolationKind::PropertyUnreachableHit,
                            message: msg,
                        });
                    }
                }
                PropertyKind::Sometimes => {
                    if rec.pass_count > 0 {
                        out.sometimes_met += 1;
                    } else if is_aggregate {
                        out.sometimes_unmet += 1;
                        out.unmet_ids.push(rec.id.clone());
                        let eff_sev = rec.severity_override.unwrap_or(self.on_unmet_sometimes);
                        if strict_properties || eff_sev == PropertySeverity::Fail {
                            out.violations.push(Violation {
                                kind: ViolationKind::PropertySometimesUnmet,
                                message: format!(
                                    "property `{}` (sometimes) never evaluated true across campaign (hits={}, min_guidance={:?})",
                                    rec.id, rec.hit_count, rec.min_guidance
                                ),
                            });
                        }
                    }
                }
                PropertyKind::Reachable => {
                    if rec.hit_count > 0 {
                        out.sometimes_met += 1;
                    } else if is_aggregate {
                        out.reachable_missed += 1;
                        out.unmet_ids.push(rec.id.clone());
                        let eff_sev = rec.severity_override.unwrap_or(self.on_unmet_sometimes);
                        if strict_properties || eff_sev == PropertySeverity::Fail {
                            out.violations.push(Violation {
                                kind: ViolationKind::PropertySometimesUnmet,
                                message: format!(
                                    "property `{}` (reachable) was never reached across campaign",
                                    rec.id
                                ),
                            });
                        }
                    }
                }
            }
        }

        out
    }

    /// Populate `CoverageProof` and aggregate `CoverageRequirements` from this evaluation.
    pub fn apply_to_coverage(
        &self,
        eval: &PropertyEvalResult,
        is_aggregate: bool,
        cov: &mut CoverageProof,
        reqs: &mut CoverageRequirements,
    ) {
        cov.properties_declared = eval.declared_count;
        cov.properties_always_failed = eval.always_failed;
        cov.properties_always_unevaluated = eval.always_unevaluated;
        cov.properties_sometimes_met = eval.sometimes_met;
        cov.properties_sometimes_unmet = eval.sometimes_unmet;
        cov.properties_reachable_missed = eval.reachable_missed;
        cov.properties_dropped = eval.total_dropped;
        cov.unmet_property_ids = eval.unmet_ids.clone();

        if is_aggregate && !self.records.is_empty() {
            reqs.require_all_always_evaluated = true;
            reqs.require_all_sometimes_met = true;
        }
    }
}

fn format_witness(id: &str, loc: Option<&str>, details: Option<&str>) -> String {
    let mut s = format!("property `{id}` violated");
    if let Some(l) = loc {
        s.push_str(" at ");
        s.push_str(l);
    }
    if let Some(d) = details {
        s.push_str(" details=");
        s.push_str(d);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::FsType;
    use crate::verdict::{ArtifactPaths, TrialVerdict, VerdictStatus};
    use nemesis_vm::VmAccel;

    #[test]
    fn property_ledger_enforces_all_five_modalities_and_zero_fp_defaults() {
        let cfg = PropertyConfig {
            on_unmet_sometimes: PropertySeverity::Inconclusive,
            expect: vec![
                PropertyExpectation {
                    id: "ledger.no_neg".into(),
                    kind: PropertyKind::Always,
                    severity: None,
                },
                PropertyExpectation {
                    id: "raft.reelect".into(),
                    kind: PropertyKind::Sometimes,
                    severity: None,
                },
                PropertyExpectation {
                    id: "wal.repair".into(),
                    kind: PropertyKind::Reachable,
                    severity: Some(PropertySeverity::Fail),
                },
            ],
        };
        let mut redactor = Redactor::new();
        redactor.taint_value("secret_key_xyz");

        let mut b1 = PropertyLedger::from_config(&cfg);
        b1.ingest_lines(
            &[
                r#"{"v":1,"id":"ledger.no_neg","kind":"always","cond":true,"loc":"ledger.rs:42"}"#
                    .into(),
                r#"{"v":1,"id":"raft.reelect","kind":"sometimes","cond":false,"guidance":10.0}"#
                    .into(),
            ],
            &redactor,
        );

        let mut b2 = PropertyLedger::from_config(&cfg);
        b2.ingest_lines(
            &[
                r#"{"v":1,"id":"ledger.no_neg","kind":"always","cond":true}"#.into(),
                r#"{"v":1,"id":"raft.reelect","kind":"sometimes","cond":true,"guidance":0.0}"#
                    .into(),
            ],
            &redactor,
        );

        // Guidance improvement detects newly met sometimes property!
        assert!(b1.guidance_improvement_from(&b2) >= 2.0);

        let mut agg = PropertyLedger::from_config(&cfg);
        agg.merge(&b1);
        agg.merge(&b2);

        // `wal.repair` has severity=Fail and was never reached -> Fail violation!
        let eval = agg.evaluate(true, false);
        assert_eq!(eval.sometimes_met, 1);
        assert_eq!(eval.reachable_missed, 1);
        assert_eq!(eval.violations.len(), 1);
        assert_eq!(eval.violations[0].kind, ViolationKind::PropertySometimesUnmet);

        // Now hit `wal.repair`, verify clean Pass!
        agg.ingest_lines(
            &[r#"{"v":1,"id":"wal.repair","kind":"reachable","loc":"wal.rs:88"}"#.into()],
            &redactor,
        );
        let clean = agg.evaluate(true, false);
        assert!(clean.violations.is_empty());
        assert_eq!(clean.reachable_missed, 0);

        // Unreachable hit with secret details -> immediate Fail with scrubbed witness!
        agg.ingest_lines(
            &[r#"{"v":1,"id":"double_apply","kind":"unreachable","details":{"tok":"secret_key_xyz"}}"#.into()],
            &redactor,
        );
        let fail_eval = agg.evaluate(false, false);
        assert_eq!(fail_eval.violations.len(), 1);
        assert_eq!(fail_eval.violations[0].kind, ViolationKind::PropertyUnreachableHit);
        assert!(!fail_eval.violations[0].message.contains("secret_key_xyz"));
    }

    #[test]
    fn unmet_default_sometimes_and_dropped_events_yield_inconclusive_not_false_fail() {
        let cfg = PropertyConfig {
            on_unmet_sometimes: PropertySeverity::Inconclusive,
            expect: vec![PropertyExpectation {
                id: "retry.fired".into(),
                kind: PropertyKind::Sometimes,
                severity: None,
            }],
        };
        let ledger = PropertyLedger::from_config(&cfg);
        let eval = ledger.evaluate(true, false);
        assert!(eval.violations.is_empty());

        let mut cov = CoverageProof {
            ops_attempted: 2,
            ops_committed: 2,
            nbd_writes_workload: 5,
            barriers_captured: 1,
            barriers_evaluated: 1,
            crash_states_evaluated: 1,
            ..Default::default()
        };
        let mut reqs = CoverageRequirements::default();
        ledger.apply_to_coverage(&eval, true, &mut cov, &mut reqs);

        let (verdict, proof) = TrialVerdict::finalize(
            "test-app",
            VmAccel::Kvm,
            FsType::Ext4,
            100,
            None,
            eval.violations,
            None,
            cov,
            &reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(verdict.status, VerdictStatus::Inconclusive);
        assert_eq!(verdict.exit_code, 3);
        assert!(proof.is_none());
        assert!(verdict
            .inconclusive_reason
            .unwrap()
            .contains("PROPERTY_SOMETIMES_UNMET"));
    }
}
