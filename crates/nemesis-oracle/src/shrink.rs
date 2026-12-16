use crate::engine::{verify_snapshot_recovery, TrialArtifacts};
use crate::schema::{BugSeed, CrashSpec, NbdSummary, SCHEMA_VERSION};
use anyhow::{bail, Result};
use nemesis_nbd::{
    apply_crash, CowDiskPatch, CrashDecision, CrashPolicy, ExplicitOpAction, OpCrashAction,
};
use nemesis_vm::GuestAssets;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShrinkReport {
    pub initial_faulted_ops: usize,
    pub shrunk_faulted_ops: usize,
    pub candidate_boots: usize,
    pub wall_ms: u64,
    pub minimal_actions: Vec<ExplicitOpAction>,
    pub post_crash_disk_sha256: String,
}

/// Causal Delta-Minimizer (`ddmin`) over the volatile write buffer of a failing trial.
///
/// Starting from all volatile ops that were `Drop`ped or `KeepSectors` (torn) in the original crash,
/// iteratively attempts to promote faulted ops back to `KeepAll` (testing each candidate disk
/// directly via 325ms KVM recovery boot) until we find a 1-minimal set of dropped/torn volatile
/// writes that STILL violates the target's invariant!
pub async fn shrink_crash(
    assets: &GuestAssets,
    trial: &TrialArtifacts,
) -> Result<(ShrinkReport, BugSeed, CowDiskPatch)> {
    if trial.report.passed {
        bail!("cannot shrink a passing trial");
    }

    let start = Instant::now();
    let faulted: Vec<ExplicitOpAction> = trial
        .crash_outcome
        .decisions
        .iter()
        .filter(|d| !matches!(d.action, OpCrashAction::KeepAll))
        .map(|d| ExplicitOpAction {
            op_seq: d.op_seq,
            action: d.action.clone(),
        })
        .collect();

    let initial_faulted_ops = faulted.len();
    let mut current = faulted;
    let mut candidate_boots = 0usize;

    // 0. First check if 0 disk-cache faults (keeping ALL volatile writes, losing only guest OS RAM page cache)
    // already reproduces the failure — separates pure missing-fsync bugs from NVMe cache reorder/tear bugs!
    if !current.is_empty() {
        candidate_boots += 1;
        if still_fails(assets, trial, &[]).await? {
            current.clear();
        }
    }

    // Classic Zeller ddmin over faulted volatile operations
    let mut n = 2usize;
    while current.len() >= 2 {
        let subset_size = current.len().div_ceil(n);
        let mut reduced = false;

        // 1. Try keeping ONLY a single chunk faulted (aggressively shrinks from N -> N/2 -> ...)
        let mut i = 0;
        while i < current.len() {
            let end = (i + subset_size).min(current.len());
            let candidate = current[i..end].to_vec();
            if candidate.len() < current.len() {
                candidate_boots += 1;
                if still_fails(assets, trial, &candidate).await? {
                    current = candidate;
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

        // 2. Try dropping a chunk of faults (promoting that chunk back to KeepAll)
        if n > 2 {
            let mut i = 0;
            while i < current.len() {
                let end = (i + subset_size).min(current.len());
                let mut complement = Vec::with_capacity(current.len() - (end - i));
                complement.extend_from_slice(&current[..i]);
                complement.extend_from_slice(&current[end..]);
                if !complement.is_empty() && complement.len() < current.len() {
                    candidate_boots += 1;
                    if still_fails(assets, trial, &complement).await? {
                        current = complement;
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

    // Re-evaluate final minimal mask to construct the shrunk BugSeed + CowDiskPatch
    let policy = CrashPolicy::ExplicitMask {
        actions: current.clone(),
    };
    let final_outcome = apply_crash(
        &trial.pre_crash_durable,
        &trial.volatile_ops,
        &policy,
        trial.report.crash.seed,
    );
    candidate_boots += 1;
    let (verdict, _rec, _boot_ms) = verify_snapshot_recovery(
        assets,
        &trial.report.target,
        trial.report.crash.accel,
        final_outcome.snapshot.clone(),
        &trial.acknowledged,
    )
    .await?;

    let sig = verdict
        .failure_signature
        .ok_or_else(|| anyhow::anyhow!("shrunk mask unexpectedly passed verification"))?;

    let highlighted: Vec<CrashDecision> = final_outcome
        .decisions
        .iter()
        .filter(|d| !matches!(d.action, OpCrashAction::KeepAll))
        .cloned()
        .collect();

    let nbd_summary = NbdSummary {
        base_disk_sha256: trial.pre_crash_durable.base().sha256().to_string(),
        pre_crash_durable_sha256: final_outcome.pre_crash_durable_sha256.clone(),
        post_crash_disk_sha256: final_outcome.post_crash_disk_sha256.clone(),
        writes: trial.report.nbd_metrics.writes,
        fua_writes: trial.report.nbd_metrics.fua_writes,
        flushes: trial.report.nbd_metrics.flushes,
        volatile_ops_total: final_outcome.volatile_ops_total,
        volatile_ops_kept: final_outcome.volatile_ops_kept,
        volatile_ops_dropped: final_outcome.volatile_ops_dropped,
        volatile_ops_torn: final_outcome.volatile_ops_torn,
        dirty_sectors_post_crash: final_outcome.snapshot.dirty_sector_count(),
    };

    let shrunk_seed = BugSeed {
        schema_version: SCHEMA_VERSION,
        nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
        target: trial.report.target.clone(),
        workload: trial.report.workload.clone(),
        crash: CrashSpec {
            seed: trial.report.crash.seed,
            policy,
            accel: trial.report.crash.accel,
            freeze_before_flush: trial.report.crash.freeze_before_flush,
        },
        acknowledged_count: trial.acknowledged.len(),
        expected_failure: sig,
        nbd_summary,
        exact_disk_patch_file: None,
        highlighted_decisions: highlighted,
    };

    let patch = CowDiskPatch::from_snapshot(&final_outcome.snapshot)?;
    let report = ShrinkReport {
        initial_faulted_ops,
        shrunk_faulted_ops: current.len(),
        candidate_boots,
        wall_ms: start.elapsed().as_millis() as u64,
        minimal_actions: current,
        post_crash_disk_sha256: final_outcome.post_crash_disk_sha256,
    };

    Ok((report, shrunk_seed, patch))
}

async fn still_fails(
    assets: &GuestAssets,
    trial: &TrialArtifacts,
    actions: &[ExplicitOpAction],
) -> Result<bool> {
    let policy = CrashPolicy::ExplicitMask {
        actions: actions.to_vec(),
    };
    let outcome = apply_crash(
        &trial.pre_crash_durable,
        &trial.volatile_ops,
        &policy,
        trial.report.crash.seed,
    );
    let (verdict, _rec, _boot_ms) = verify_snapshot_recovery(
        assets,
        &trial.report.target,
        trial.report.crash.accel,
        outcome.snapshot,
        &trial.acknowledged,
    )
    .await?;
    Ok(!verdict.passed)
}
