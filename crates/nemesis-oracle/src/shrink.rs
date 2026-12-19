use crate::engine::{verify_snapshot_recovery_with_ambiguous, TrialArtifacts};
use crate::oracle::{OracleVerdict, ViolationKind};
use anyhow::{bail, Result};
use nemesis_nbd::{apply_crash, CrashOutcome, CrashPolicy, ExplicitOpAction, OpCrashAction};
use nemesis_vm::GuestAssets;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShrinkReport {
    pub initial_faulted_ops: usize,
    pub shrunk_faulted_ops: usize,
    pub candidate_boots: usize,
    pub preserved_violation_kinds: Vec<ViolationKind>,
    pub wall_ms: u64,
    pub minimal_policy: CrashPolicy,
    pub post_crash_disk_sha256: String,
}

pub struct ShrinkOutcome {
    pub report: ShrinkReport,
    pub policy: CrashPolicy,
    pub crash_outcome: CrashOutcome,
    pub verdict: OracleVerdict,
    pub recovered: BTreeMap<String, String>,
}

/// Violation-Preserving, Memoized Causal Delta-Minimizer (`ddmin`) over the volatile write buffer.
///
/// Hard soundness guarantees:
/// 1. Preserves ALL `ViolationKind`s from the original failure (never shrinks `IntegrityCorruption`
///    down into a weaker `LostAcknowledgedWrite`).
/// 2. If `initial_faulted_ops == 0`, skips all redundant VM boots and preserves the original `CrashPolicy`.
/// 3. If 0 disk-cache faults still reproduce ALL original violation kinds, emits explicit
///    `CrashPolicy::KeepAllUnflushed` (never inverting `DropAllUnflushed` via empty `ExplicitMask`).
/// 4. Resiliently annotates each `ExplicitOpAction` with `(op_seq, offset, len)`.
pub async fn shrink_crash(
    assets: &GuestAssets,
    trial: &TrialArtifacts,
) -> Result<ShrinkOutcome> {
    if trial.report.passed {
        bail!("cannot shrink a passing trial");
    }
    if trial.report.crash.nested_crash.is_some() {
        bail!("cannot ddmin-shrink a nested double-crash trial yet (use --exact-disk replay on the saved bug.seed)");
    }
    let orig_sig = trial
        .report
        .verdict
        .failure_signature
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("failing trial missing failure_signature"))?;
    let required_kinds = orig_sig.violation_kinds.clone();

    let start = Instant::now();
    let faulted: Vec<ExplicitOpAction> = trial
        .crash_outcome
        .decisions
        .iter()
        .filter(|d| !matches!(d.action, OpCrashAction::KeepAll))
        .map(|d| ExplicitOpAction {
            op_seq: d.op_seq,
            offset: Some(d.offset),
            len: Some(d.len),
            action: d.action.clone(),
        })
        .collect();

    let initial_faulted_ops = faulted.len();

    // Fast path: 0 faulted volatile ops -> preserve original policy with 0 wasted recovery boots!
    if initial_faulted_ops == 0 {
        let policy = trial.report.crash.policy.clone();
        let report = ShrinkReport {
            initial_faulted_ops: 0,
            shrunk_faulted_ops: 0,
            candidate_boots: 0,
            preserved_violation_kinds: required_kinds,
            wall_ms: start.elapsed().as_millis() as u64,
            minimal_policy: policy.clone(),
            post_crash_disk_sha256: trial.crash_outcome.post_crash_disk_sha256.clone(),
        };
        return Ok(ShrinkOutcome {
            report,
            policy,
            crash_outcome: trial.crash_outcome.clone(),
            verdict: trial.report.verdict.clone(),
            recovered: trial.recovered.clone(),
        });
    }

    let expected_db_exists = trial.bootstrap_completed || trial.acked_op_count > 0;
    let allow_preexisting_ext4_errors = trial.report.nbd_summary.faults_injected > 0;
    let orig_missing_keys: std::collections::BTreeSet<String> =
        trial.report.verdict.missing_keys.iter().cloned().collect();
    let mut candidate_boots = 0usize;
    type ShrinkMemoEntry = Option<(OracleVerdict, BTreeMap<String, String>)>;
    let mut memo: HashMap<String, ShrinkMemoEntry> = HashMap::new();

    // Keep track of the winning (policy, outcome, verdict, recovered) so we never waste a redundant final boot!
    let mut best_policy = trial.report.crash.policy.clone();
    let mut best_outcome = trial.crash_outcome.clone();
    let mut best_verdict = trial.report.verdict.clone();
    let mut best_recovered = trial.recovered.clone();

    // Step 0: Check whether keeping ALL volatile disk-cache ops (`KeepAllUnflushed`) still reproduces
    // ALL original violation kinds (isolating pure OS RAM page-cache loss bugs!).
    {
        let keep_all = CrashPolicy::KeepAllUnflushed;
        let out = apply_crash(
            &trial.pre_crash_durable,
            &trial.volatile_ops,
            &keep_all,
            trial.report.crash.seed,
        );
        candidate_boots += 1;
        let (verdict, recovered, _) = verify_snapshot_recovery_with_ambiguous(
            assets,
            &trial.report.target,
            trial.report.crash.accel,
            trial.report.crash.fs_type,
            out.snapshot.clone(),
            &trial.acknowledged,
            &trial.deleted,
            trial.in_flight.as_ref(),
            &trial.ambiguous_ops,
            expected_db_exists,
            allow_preexisting_ext4_errors,
        )
        .await?;
        let ok = preserves_failure_instance(&verdict, &required_kinds, &orig_missing_keys);
        memo.insert(
            out.post_crash_disk_sha256.clone(),
            if ok {
                Some((verdict.clone(), recovered.clone()))
            } else {
                None
            },
        );
        if ok {
            let report = ShrinkReport {
                initial_faulted_ops,
                shrunk_faulted_ops: 0,
                candidate_boots,
                preserved_violation_kinds: required_kinds,
                wall_ms: start.elapsed().as_millis() as u64,
                minimal_policy: keep_all.clone(),
                post_crash_disk_sha256: out.post_crash_disk_sha256.clone(),
            };
            return Ok(ShrinkOutcome {
                report,
                policy: keep_all,
                crash_outcome: out,
                verdict,
                recovered,
            });
        }
    }

    // Step 1: Classic Zeller ddmin over faulted volatile ops with SHA-256 memoization & kind preservation
    let mut current = faulted;
    let mut n = 2usize;
    while current.len() >= 2 {
        let subset_size = current.len().div_ceil(n);
        let mut reduced = false;

        let mut i = 0;
        while i < current.len() {
            let end = (i + subset_size).min(current.len());
            let candidate = current[i..end].to_vec();
            if candidate.len() < current.len() {
                if let Some((pol, out, verd, rec)) = try_candidate(
                    assets,
                    trial,
                    &candidate,
                    &required_kinds,
                    &orig_missing_keys,
                    expected_db_exists,
                    allow_preexisting_ext4_errors,
                    &mut memo,
                    &mut candidate_boots,
                )
                .await?
                {
                    current = candidate;
                    best_policy = pol;
                    best_outcome = out;
                    best_verdict = verd;
                    best_recovered = rec;
                    n = 2;
                    reduced = true;
                    break;
                }
            }
            i = end;
        }
        if reduced {
            continue;
        }

        if n > 2 {
            let mut i = 0;
            while i < current.len() {
                let end = (i + subset_size).min(current.len());
                let mut complement = Vec::with_capacity(current.len() - (end - i));
                complement.extend_from_slice(&current[..i]);
                complement.extend_from_slice(&current[end..]);
                if !complement.is_empty() && complement.len() < current.len() {
                    if let Some((pol, out, verd, rec)) = try_candidate(
                        assets,
                        trial,
                        &complement,
                        &required_kinds,
                        &orig_missing_keys,
                        expected_db_exists,
                        allow_preexisting_ext4_errors,
                        &mut memo,
                        &mut candidate_boots,
                    )
                    .await?
                    {
                        current = complement;
                        best_policy = pol;
                        best_outcome = out;
                        best_verdict = verd;
                        best_recovered = rec;
                        n = (n - 1).max(2);
                        reduced = true;
                        break;
                    }
                }
                i = end;
            }
            if reduced {
                continue;
            }
        }

        if n >= current.len() {
            break;
        }
        n = (n * 2).min(current.len());
    }

    // If ddmin could not shrink at all, emit ExplicitMask over `current` cleanly
    if current.len() == initial_faulted_ops {
        best_policy = CrashPolicy::ExplicitMask {
            actions: current.clone(),
        };
    }

    let report = ShrinkReport {
        initial_faulted_ops,
        shrunk_faulted_ops: current.len(),
        candidate_boots,
        preserved_violation_kinds: required_kinds,
        wall_ms: start.elapsed().as_millis() as u64,
        minimal_policy: best_policy.clone(),
        post_crash_disk_sha256: best_outcome.post_crash_disk_sha256.clone(),
    };

    Ok(ShrinkOutcome {
        report,
        policy: best_policy,
        crash_outcome: best_outcome,
        verdict: best_verdict,
        recovered: best_recovered,
    })
}

fn preserves_failure_instance(
    verdict: &OracleVerdict,
    required: &[ViolationKind],
    orig_missing: &std::collections::BTreeSet<String>,
) -> bool {
    let Some(sig) = &verdict.failure_signature else {
        return false;
    };
    if sig.violation_kinds != required {
        return false;
    }
    if !orig_missing.is_empty()
        && (verdict.missing_keys.is_empty()
            || !verdict.missing_keys.iter().all(|k| orig_missing.contains(k)))
    {
        return false;
    }
    true
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
async fn try_candidate(
    assets: &GuestAssets,
    trial: &TrialArtifacts,
    actions: &[ExplicitOpAction],
    required_kinds: &[ViolationKind],
    orig_missing: &std::collections::BTreeSet<String>,
    expected_db_exists: bool,
    allow_preexisting_ext4_errors: bool,
    memo: &mut HashMap<String, Option<(OracleVerdict, BTreeMap<String, String>)>>,
    candidate_boots: &mut usize,
) -> Result<Option<(CrashPolicy, CrashOutcome, OracleVerdict, BTreeMap<String, String>)>> {
    let policy = CrashPolicy::ExplicitMask {
        actions: actions.to_vec(),
    };
    let outcome = apply_crash(
        &trial.pre_crash_durable,
        &trial.volatile_ops,
        &policy,
        trial.report.crash.seed,
    );
    if let Some(cached) = memo.get(&outcome.post_crash_disk_sha256) {
        return Ok(cached
            .as_ref()
            .map(|(v, r)| (policy, outcome, v.clone(), r.clone())));
    }
    *candidate_boots += 1;
    let (verdict, recovered, _boot_ms) = verify_snapshot_recovery_with_ambiguous(
        assets,
        &trial.report.target,
        trial.report.crash.accel,
        trial.report.crash.fs_type,
        outcome.snapshot.clone(),
        &trial.acknowledged,
        &trial.deleted,
        trial.in_flight.as_ref(),
        &trial.ambiguous_ops,
        expected_db_exists,
        allow_preexisting_ext4_errors,
    )
    .await?;
    let ok = preserves_failure_instance(&verdict, required_kinds, orig_missing);
    memo.insert(
        outcome.post_crash_disk_sha256.clone(),
        if ok {
            Some((verdict.clone(), recovered.clone()))
        } else {
            None
        },
    );
    if ok {
        Ok(Some((policy, outcome, verdict, recovered)))
    } else {
        Ok(None)
    }
}
