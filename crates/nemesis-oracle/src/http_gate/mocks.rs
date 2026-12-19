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
pub(super) fn slice_effects_at_cut(
    all_records: &[MockEffectRecord],
    effect_trace_seqs: &BTreeMap<(String, u64), u64>,
    barrier_trace_seq: u64,
    barrier_marker_id: Option<&str>,
    marker_order: &[String],
) -> Vec<MockEffectRecord> {
    if !effect_trace_seqs.is_empty() {
        return all_records
            .iter()
            .filter(
                |rec| match effect_trace_seqs.get(&(rec.mock.clone(), rec.seq)) {
                    Some(&tseq) => tseq <= barrier_trace_seq,
                    None => true,
                },
            )
            .cloned()
            .collect();
    }
    slice_effects_at_marker(all_records, barrier_marker_id, marker_order)
}

/// Slice Boot-1 recorded mock effects up to (and including) the active marker at a CoW barrier cut.
pub(super) fn slice_effects_at_marker(
    all_records: &[MockEffectRecord],
    barrier_marker_id: Option<&str>,
    marker_order: &[String],
) -> Vec<MockEffectRecord> {
    let Some(bm) = barrier_marker_id else {
        return all_records.to_vec();
    };
    let Some(cut_pos) = marker_order.iter().rposition(|m| m == bm) else {
        return all_records.to_vec();
    };
    all_records
        .iter()
        .filter(|rec| match rec.marker_id.as_deref() {
            None => true,
            Some(rm) => marker_order
                .iter()
                .position(|m| m == rm)
                .is_none_or(|p| p <= cut_pos),
        })
        .cloned()
        .collect()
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
    let side_effect_mocks: BTreeSet<&str> = specs
        .iter()
        .filter(|s| s.side_effect)
        .map(|s| s.name.as_str())
        .collect();
    if side_effect_mocks.is_empty() {
        return Vec::new();
    }

    let mut violations = Vec::new();
    let mut named_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut per_mock_total: BTreeMap<String, usize> = BTreeMap::new();

    for rec in ext_effects {
        if !rec.committed || !side_effect_mocks.contains(rec.mock.as_str()) {
            continue;
        }
        *per_mock_total.entry(rec.mock.clone()).or_insert(0) += 1;
        if let Some(eid) = &rec.effect_id {
            *named_counts
                .entry((rec.mock.clone(), eid.clone()))
                .or_insert(0) += 1;
        }
    }

    // 1. Duplicate named side effects (`ext_count(id) > 1`).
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

    // 2. Excess total committed side effects (`|E_ext| > ops_attempted`, catches anonymous retries).
    if ops_attempted > 0 {
        for (mock, total) in &per_mock_total {
            if *total > ops_attempted {
                violations.push(Violation {
                    kind: ViolationKind::ExternalSideEffectDivergence,
                    message: format!(
                        "excess/duplicate external side effects at {phase}: mock={mock:?} committed {total} effects for only {ops_attempted} attempted ops"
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
            .filter(|e| side_effect_mocks.contains(e.mock.as_str()))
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
