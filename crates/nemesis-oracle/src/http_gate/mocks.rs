use super::*;
use nemesis_protocol::MockFaultSpec;

/// Single durable external side effect reported by `verify_cmd` via `$NEMESIS_EFFECTS_OUT`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DbCommittedEffect {
    pub mock: String,
    pub effect_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DbEffectsFile {
    #[serde(default)]
    pub committed_effects: Vec<DbCommittedEffect>,
}

pub(super) fn parse_db_effects_json(raw: &str) -> Result<Vec<DbCommittedEffect>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: DbEffectsFile = serde_json::from_str(trimmed)
        .with_context(|| "invalid JSON in $NEMESIS_EFFECTS_OUT (expected {\"committed_effects\":[{\"mock\",\"effect_id\"}]})")?;
    Ok(parsed.committed_effects)
}

pub(super) fn format_mock_env_key(mock_name: &str) -> String {
    let key: String = mock_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("NEMESIS_MOCK_{key}_URL")
}

/// Clone `svc` and inject `NEMESIS_MOCK_<UPPER>_URL` for every started mock server into
/// BOTH the primary service env and every sidecar env.
pub(super) fn inject_mock_env_into_service(
    svc: &HttpServiceSpec,
    endpoints: &BTreeMap<String, String>,
) -> HttpServiceSpec {
    if endpoints.is_empty() {
        return svc.clone();
    }
    let mut out = svc.clone();
    for (name, url) in endpoints {
        let env_k = format_mock_env_key(name);
        out.env.insert(env_k.clone(), url.clone());
        for sc in &mut out.sidecars {
            sc.env.insert(env_k.clone(), url.clone());
        }
    }
    out
}

/// Start all configured `[[service.mocks]]` servers inside `vm` (with optional Boot-1 `seed_effects`).
pub(super) async fn start_service_mocks(
    vm: &mut RunningVm,
    specs: &[MockServerSpec],
    seed_effects: &[MockEffectRecord],
) -> Result<BTreeMap<String, String>> {
    if specs.is_empty() {
        return Ok(BTreeMap::new());
    }
    vm.mock_start(specs.to_vec(), seed_effects.to_vec())
        .await
        .context("failed starting guest [[service.mocks]] servers")
}

/// Slice Boot-1 recorded mock effects using exact NBD `trace_seq` happens-before when captured
/// via guest `MockEffectHook`, falling back to marker ordering only when `effect_trace_seqs` is empty.
/// Returns `(effects_at_cut, has_unsynced)` — NEVER silently includes unstamped records (`None => true`).
pub(super) fn slice_effects_at_cut(
    all_records: &[MockEffectRecord],
    effect_trace_seqs: &BTreeMap<(String, u64), u64>,
    barrier_trace_seq: u64,
    barrier_marker_id: Option<&str>,
    marker_order: &[String],
) -> (Vec<MockEffectRecord>, bool) {
    if !effect_trace_seqs.is_empty() {
        let mut out = Vec::new();
        let mut has_unsynced = false;
        for rec in all_records {
            if let Some(&tseq) = effect_trace_seqs.get(&(rec.mock.clone(), rec.seq)) {
                if !rec.hb_unsynced && tseq <= barrier_trace_seq {
                    out.push(rec.clone());
                } else if rec.hb_unsynced && rec.committed {
                    has_unsynced = true;
                }
            } else if rec.marker_id.as_deref() == Some("post_workload") {
                // Strictly happened after all workload barriers; only belongs in `post_workload_cut`.
            } else if rec.committed {
                has_unsynced = true;
            }
        }
        return (out, has_unsynced);
    }
    slice_effects_at_marker(all_records, barrier_marker_id, marker_order)
}

/// Slice Boot-1 recorded mock effects up to (and including) the active marker at a CoW barrier cut.
/// Returns `(effects_at_cut, has_unsynced)` without blindly including unknown markers.
pub(super) fn slice_effects_at_marker(
    all_records: &[MockEffectRecord],
    barrier_marker_id: Option<&str>,
    marker_order: &[String],
) -> (Vec<MockEffectRecord>, bool) {
    let Some(bm) = barrier_marker_id else {
        let unsynced = all_records.iter().any(|r| r.committed && r.hb_unsynced);
        return (all_records.to_vec(), unsynced);
    };
    let Some(cut_pos) = marker_order.iter().rposition(|m| m == bm) else {
        let unsynced = all_records.iter().any(|r| r.committed);
        return (Vec::new(), unsynced);
    };
    let mut out = Vec::new();
    let mut has_unsynced = false;
    for rec in all_records {
        match rec.marker_id.as_deref() {
            None => {
                if rec.committed {
                    has_unsynced = true;
                }
            }
            Some(rm) => match marker_order.iter().position(|m| m == rm) {
                Some(p) if p <= cut_pos => out.push(rec.clone()),
                Some(_) => {}
                None => {
                    if rec.committed {
                        has_unsynced = true;
                    }
                }
            },
        }
    }
    (out, has_unsynced)
}

/// Per-mock anti-vacuity gap detector (checks every configured mock individually, never masking
/// an unexercised mock behind another mock's traffic).
pub(super) fn find_mock_anti_vacuity_gap(
    specs: &[MockServerSpec],
    records: &[MockEffectRecord],
    dropped: u64,
) -> Option<String> {
    if specs.is_empty() {
        return None;
    }
    if dropped > 0 {
        return Some(format!(
            "MOCK_LOG_OVERFLOW: mock effect log dropped {dropped} record(s) (exceeded 4096-entry cap) — refusing incomplete side-effect verdict"
        ));
    }
    for sp in specs {
        let reqs = records.iter().filter(|r| r.mock == sp.name).count();
        if reqs == 0 {
            return Some(format!(
                "MOCK_UNUSED: configured [[service.mocks]] {:?} received 0 requests during Boot-1 — refusing vacuous PASS",
                sp.name
            ));
        }
        let has_fault_rule = sp
            .rules
            .iter()
            .any(|r| !matches!(r.fault, MockFaultSpec::None));
        if has_fault_rule {
            let fired = records
                .iter()
                .filter(|r| r.mock == sp.name && r.fault_fired)
                .count();
            if fired == 0 {
                return Some(format!(
                    "MOCK_FAULT_NEVER_FIRED: configured [[service.mocks]] {:?} defines fault rule(s) but 0 fired during Boot-1",
                    sp.name
                ));
            }
        }
    }
    None
}

/// Summarize mock coverage & anti-vacuity flags for `CoverageProof` / `CoverageRequirements`.
/// Returns `(requests_total, faults_fired, dropped, require_exercised, require_faults_fired)`.
pub(super) fn summarize_mock_coverage(
    specs: &[MockServerSpec],
    records: &[MockEffectRecord],
    dropped: u64,
) -> (u64, u64, u64, bool, bool) {
    let requests_total = records.len() as u64;
    let faults_fired = records.iter().filter(|r| r.fault_fired).count() as u64;
    let require_exercised = !specs.is_empty();
    let require_faults_fired = specs.iter().any(|s| {
        s.rules
            .iter()
            .any(|r| !matches!(r.fault, MockFaultSpec::None))
    });
    (
        requests_total,
        faults_fired,
        dropped,
        require_exercised,
        require_faults_fired,
    )
}

/// Reconcile external side effects recorded by `[[service.mocks]]` (`E_ext`) against
/// durable DB effects reported via `$NEMESIS_EFFECTS_OUT` (`E_db`) and `ops_attempted`:
/// - **Duplicate:** `ext_count(mock, effect_id) > 1` or total committed effects for a mock `> ops_attempted`
/// - **Orphan:** `(mock, effect_id) ∈ E_ext \ E_db` (e.g. `commit_before_fault` + SSE/TCP drop + crash)
/// - **Phantom:** `(mock, effect_id) ∈ E_db \ E_ext`
pub(super) fn evaluate_side_effect_divergence(
    specs: &[MockServerSpec],
    ext_effects: &[MockEffectRecord],
    db_effects: Option<&[DbCommittedEffect]>,
    ops_attempted: usize,
    phase: &str,
) -> Vec<Violation> {
    let side_effect_specs: BTreeMap<&str, &MockServerSpec> = specs
        .iter()
        .filter(|s| s.side_effect)
        .map(|s| (s.name.as_str(), s))
        .collect();
    if side_effect_specs.is_empty() {
        return Vec::new();
    }

    let mut violations = Vec::new();
    let mut named_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut anon_counts: BTreeMap<String, usize> = BTreeMap::new();

    for rec in ext_effects {
        if !rec.committed || !side_effect_specs.contains_key(rec.mock.as_str()) {
            continue;
        }
        if let Some(eid) = &rec.effect_id {
            *named_counts
                .entry((rec.mock.clone(), eid.clone()))
                .or_insert(0) += 1;
        } else {
            *anon_counts.entry(rec.mock.clone()).or_insert(0) += 1;
        }
    }

    // 1. Duplicate named side effects (`ext_count(mock, id) > 1`).
    // Named multi-call-per-op workflows (e.g. create + confirm, multi-turn LLM) are allowed as long
    // as each distinct `effect_id` commits at most once and reconciles with `E_db`.
    for ((mock, eid), count) in &named_counts {
        if *count > 1 {
            violations.push(Violation {
                kind: ViolationKind::ExternalSideEffectDivergence,
                message: format!(
                    "duplicate external side effect at {phase}: mock={mock:?} effect_id={eid:?} committed {count} times"
                ),
            });
        }
    }

    // 2. Excess ANONYMOUS committed side effects (`effect_id == None`): catches unkeyed duplicate retries
    // without false-failing legitimate named multi-call-per-op apps!
    if ops_attempted > 0 {
        for (mock, anon_total) in &anon_counts {
            let max_per_op = side_effect_specs
                .get(mock.as_str())
                .and_then(|s| s.max_effects_per_op)
                .unwrap_or(1)
                .max(1);
            let allowed = ops_attempted.saturating_mul(max_per_op);
            if *anon_total > allowed {
                violations.push(Violation {
                    kind: ViolationKind::ExternalSideEffectDivergence,
                    message: format!(
                        "excess/duplicate anonymous external side effects at {phase}: mock={mock:?} committed {anon_total} unkeyed effects for {ops_attempted} attempted ops (limit {allowed})"
                    ),
                });
            }
        }
    }

    // 3. Orphan (`E_ext \ E_db`) and Phantom (`E_db \ E_ext`) reconciliation when `$NEMESIS_EFFECTS_OUT` provided.
    if let Some(db_list) = db_effects {
        let ext_set: BTreeSet<(String, String)> = named_counts.keys().cloned().collect();
        let db_set: BTreeSet<(String, String)> = db_list
            .iter()
            .filter(|e| side_effect_specs.contains_key(e.mock.as_str()))
            .map(|e| (e.mock.clone(), e.effect_id.clone()))
            .collect();

        for (mock, eid) in ext_set.difference(&db_set) {
            violations.push(Violation {
                kind: ViolationKind::ExternalSideEffectDivergence,
                message: format!(
                    "orphan external side effect at {phase}: mock={mock:?} effect_id={eid:?} committed externally (e.g. commit_before_fault / stream drop before DB commit) but missing from durable DB state"
                ),
            });
        }
        for (mock, eid) in db_set.difference(&ext_set) {
            violations.push(Violation {
                kind: ViolationKind::ExternalSideEffectDivergence,
                message: format!(
                    "phantom external side effect at {phase}: mock={mock:?} effect_id={eid:?} recorded in durable DB state but never committed on mock server"
                ),
            });
        }
    }

    violations
}
