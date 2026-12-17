//! Conservation, non-negativity, exact-once idempotency, durability, and convergence oracle
//! for payment/ledger HTTP services and distributed clusters.
//!
//! Design invariants (zero false positives):
//! - Uses `i128` for all balance sums so conservation checks can never overflow.
//! - Classifies every logical `idempotency_key` across all retry attempts into:
//!   - `MustBeAppliedOnce` (`K_req`): >=1 attempt returned `Committed`
//!   - `MayBeAppliedAtMostOnce` (`K_opt`): 0 `Committed`, >=1 `Indeterminate` (0 or 1 times, NEVER >=2!)
//!   - `MustNotBeApplied` (`K_rej`): all attempts definitively `Rejected`
//! - Works BOTH with explicit `committed_keys` (`GET /v1/transfers/:key` -> O(N) exact attribution)
//!   AND pure black-box (`POST /v1/transfers` + `GET /v1/accounts` only -> bounded exact subset-sum
//!   reconciliation over `K_opt`, capped at `MAX_BLACKBOX_INDET = 24` -> `budget_exceeded = true`
//!   instead of fabricating a false positive).

use crate::oracle::{Violation, ViolationKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum indeterminate keys explored by black-box subset-sum before reporting `budget_exceeded`.
pub const MAX_BLACKBOX_INDET: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerSpec {
    pub initial_balances: BTreeMap<String, i64>,
    #[serde(default)]
    pub min_balance: i64,
}

impl LedgerSpec {
    pub fn initial_total(&self) -> i128 {
        self.initial_balances.values().map(|&v| v as i128).sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TransferOutcome {
    Committed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tx_id: Option<String>,
    },
    /// Definitive pre-commit business rejection (e.g. HTTP 400/409/422 insufficient funds).
    Rejected { reason: String },
    /// Timeout, response blackhole, TCP reset, HTTP 5xx, or in-flight across power-cut.
    Indeterminate { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferAttempt {
    pub attempt_id: u64,
    pub idempotency_key: String,
    pub from_account: String,
    pub to_account: String,
    pub amount: i64,
    pub client_id: u8,
    pub target_node: u8,
    pub invoke_ns: u64,
    pub return_ns: u64,
    pub outcome: TransferOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceSnapshot {
    pub snapshot_id: u64,
    pub taken_at_ns: u64,
    pub node_id: u8,
    pub phase: String,
    pub balances: BTreeMap<String, i64>,
    /// Optional exact commit multiplicity map (`idempotency_key -> apply_count`) or
    /// presence map (`key -> 1`) obtained from `GET /v1/transfers/:key` or DB lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_keys: Option<BTreeMap<String, u64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerOracleVerdict {
    pub passed: bool,
    pub budget_exceeded: bool,
    pub initial_total: i128,
    pub required_transfers: usize,
    pub indeterminate_transfers: usize,
    pub rejected_transfers: usize,
    pub violations: Vec<Violation>,
}

#[derive(Debug, Clone)]
struct LogicalTransfer {
    key: String,
    from: String,
    to: String,
    amount: i64,
    attempt_count: usize,
    has_committed: bool,
    has_indeterminate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyClass {
    MustBeAppliedOnce,
    MayBeAppliedAtMostOnce,
    MustNotBeApplied,
}

impl LogicalTransfer {
    fn class(&self) -> KeyClass {
        if self.has_committed {
            KeyClass::MustBeAppliedOnce
        } else if self.has_indeterminate {
            KeyClass::MayBeAppliedAtMostOnce
        } else {
            KeyClass::MustNotBeApplied
        }
    }
}

/// Evaluate all 5 ledger invariants across mid-run, post-crash, and final converged snapshots.
/// `final_snapshots` are snapshots taken AFTER all client retries finished and cluster healed;
/// they are checked for exact-once durability, idempotency, AND cross-node convergence.
/// `mid_snapshots` (taken while transfers were still in-flight) are checked for conservation and
/// non-negativity.
pub fn evaluate_ledger_oracle(
    spec: &LedgerSpec,
    attempts: &[TransferAttempt],
    mid_snapshots: &[BalanceSnapshot],
    final_snapshots: &[BalanceSnapshot],
) -> LedgerOracleVerdict {
    let mut violations = Vec::new();
    let mut budget_exceeded = false;
    let initial_total = spec.initial_total();

    // 1. Group retry attempts by idempotency_key, enforcing payload invariance & known accounts.
    let expected_accounts: BTreeSet<&String> = spec.initial_balances.keys().collect();
    let mut logical: BTreeMap<String, LogicalTransfer> = BTreeMap::new();
    let mut conflicted_keys: BTreeSet<String> = BTreeSet::new();
    for att in attempts {
        if let Some(existing) = logical.get_mut(&att.idempotency_key) {
            if (existing.from != att.from_account
                || existing.to != att.to_account
                || existing.amount != att.amount)
                && conflicted_keys.insert(att.idempotency_key.clone())
            {
                violations.push(Violation {
                    kind: ViolationKind::IdempotencyViolation,
                    message: format!(
                        "conflicting transfer parameters reused under idempotency_key {:?}: ({} -> {}, {}) vs ({} -> {}, {})",
                        att.idempotency_key,
                        existing.from,
                        existing.to,
                        existing.amount,
                        att.from_account,
                        att.to_account,
                        att.amount
                    ),
                });
            }
            existing.attempt_count += 1;
            match &att.outcome {
                TransferOutcome::Committed { .. } => existing.has_committed = true,
                TransferOutcome::Indeterminate { .. } => existing.has_indeterminate = true,
                TransferOutcome::Rejected { .. } => {}
            }
        } else {
            let has_committed = matches!(att.outcome, TransferOutcome::Committed { .. });
            let has_indeterminate = matches!(att.outcome, TransferOutcome::Indeterminate { .. });
            if (has_committed || has_indeterminate)
                && (!spec.initial_balances.contains_key(&att.from_account)
                    || !spec.initial_balances.contains_key(&att.to_account))
            {
                violations.push(Violation {
                    kind: ViolationKind::ConservationViolation,
                    message: format!(
                        "transfer {:?} references account outside LedgerSpec ({} -> {})",
                        att.idempotency_key, att.from_account, att.to_account
                    ),
                });
            }
            logical.insert(
                att.idempotency_key.clone(),
                LogicalTransfer {
                    key: att.idempotency_key.clone(),
                    from: att.from_account.clone(),
                    to: att.to_account.clone(),
                    amount: att.amount,
                    attempt_count: 1,
                    has_committed,
                    has_indeterminate,
                },
            );
        }
    }

    let mut req_keys = Vec::new();
    let mut opt_keys = Vec::new();
    let mut rej_keys = Vec::new();
    for lt in logical.values() {
        match lt.class() {
            KeyClass::MustBeAppliedOnce => req_keys.push(lt),
            KeyClass::MayBeAppliedAtMostOnce => opt_keys.push(lt),
            KeyClass::MustNotBeApplied => rej_keys.push(lt),
        }
    }

    if final_snapshots.is_empty() && !req_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::LostCommittedTransfer,
            message: format!(
                "no final balance snapshot collected to verify {} committed transfer(s)",
                req_keys.len()
            ),
        });
    }

    // 2. Conservation & Non-Negativity across EVERY snapshot (mid-run + final).
    for snap in mid_snapshots.iter().chain(final_snapshots.iter()) {
        check_snapshot_conservation_and_nonneg(
            spec,
            initial_total,
            &expected_accounts,
            snap,
            &mut violations,
        );
    }

    // 3. Cross-Node Convergence across final snapshots (balances AND committed_keys).
    if final_snapshots.len() > 1 {
        let first = &final_snapshots[0];
        for other in &final_snapshots[1..] {
            if other.balances != first.balances {
                violations.push(Violation {
                    kind: ViolationKind::DivergentClusterState,
                    message: format!(
                        "converged node {} balances ({:?}) diverge from node {} ({:?})",
                        other.node_id, other.balances, first.node_id, first.balances
                    ),
                });
            }
            if let (Some(c_first), Some(c_other)) = (&first.committed_keys, &other.committed_keys) {
                if c_other != c_first {
                    violations.push(Violation {
                        kind: ViolationKind::DivergentClusterState,
                        message: format!(
                            "converged node {} committed_keys ({} keys) diverge from node {} ({} keys)",
                            other.node_id,
                            c_other.len(),
                            first.node_id,
                            c_first.len()
                        ),
                    });
                }
            }
        }
    }

    // 4. Exact-once Durability + Idempotency on each final snapshot.
    for snap in final_snapshots {
        let snap_accounts: BTreeSet<&String> = snap.balances.keys().collect();
        let accounts_match = snap_accounts == expected_accounts;
        let snap_total: i128 = snap.balances.values().map(|&v| v as i128).sum();
        let sum_conserved = accounts_match && snap_total == initial_total;

        if let Some(committed) = &snap.committed_keys {
            // Always verify white-box key presence/multiplicity/phantoms even if sum conservation failed!
            reconcile_with_committed_keys(
                spec,
                snap,
                committed,
                &logical,
                &req_keys,
                &opt_keys,
                &rej_keys,
                sum_conserved,
                &mut violations,
            );
        } else if sum_conserved {
            let hit_budget = reconcile_black_box(
                spec,
                snap,
                &req_keys,
                &opt_keys,
                &rej_keys,
                &mut violations,
            );
            if hit_budget {
                budget_exceeded = true;
            }
        }
    }

    LedgerOracleVerdict {
        passed: violations.is_empty() && !budget_exceeded,
        budget_exceeded,
        initial_total,
        required_transfers: req_keys.len(),
        indeterminate_transfers: opt_keys.len(),
        rejected_transfers: rej_keys.len(),
        violations,
    }
}

fn check_snapshot_conservation_and_nonneg(
    spec: &LedgerSpec,
    initial_total: i128,
    expected_accounts: &BTreeSet<&String>,
    snap: &BalanceSnapshot,
    violations: &mut Vec<Violation>,
) {
    let actual_accounts: BTreeSet<&String> = snap.balances.keys().collect();
    if actual_accounts != *expected_accounts {
        violations.push(Violation {
            kind: ViolationKind::ConservationViolation,
            message: format!(
                "snapshot#{} (node={}, phase={}) account set mismatch: expected {:?}, got {:?}",
                snap.snapshot_id, snap.node_id, snap.phase, expected_accounts, actual_accounts
            ),
        });
    } else {
        let total: i128 = snap.balances.values().map(|&v| v as i128).sum();
        if total != initial_total {
            violations.push(Violation {
                kind: ViolationKind::ConservationViolation,
                message: format!(
                    "money conservation violated in snapshot#{} (node={}, phase={}): sum(balances)={total} != initial_total={initial_total} (delta={})",
                    snap.snapshot_id,
                    snap.node_id,
                    snap.phase,
                    total - initial_total
                ),
            });
        }
    }

    // Always enforce min_balance across all reported accounts even when account set mismatched.
    for (acct, &bal) in &snap.balances {
        if bal < spec.min_balance {
            violations.push(Violation {
                kind: ViolationKind::NegativeBalance,
                message: format!(
                    "account {acct:?} fell below min_balance ({}) in snapshot#{} (node={}, phase={}): balance={bal}",
                    spec.min_balance, snap.snapshot_id, snap.node_id, snap.phase
                ),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_with_committed_keys(
    spec: &LedgerSpec,
    snap: &BalanceSnapshot,
    committed: &BTreeMap<String, u64>,
    logical: &BTreeMap<String, LogicalTransfer>,
    req_keys: &[&LogicalTransfer],
    opt_keys: &[&LogicalTransfer],
    rej_keys: &[&LogicalTransfer],
    check_balances: bool,
    violations: &mut Vec<Violation>,
) {
    let mut missing_req = Vec::new();
    let mut dup_keys = Vec::new();
    let mut applied_rej = Vec::new();
    let mut phantom_keys = Vec::new();

    for (k, &count) in committed {
        if count > 0 && !logical.contains_key(k) {
            phantom_keys.push(k.clone());
        }
    }

    // Expected single-application balance vector across all transfers present in `committed`.
    let mut expected_single: BTreeMap<String, i128> = spec
        .initial_balances
        .iter()
        .map(|(k, &v)| (k.clone(), v as i128))
        .collect();

    for lt in req_keys {
        let count = committed.get(&lt.key).copied().unwrap_or(0);
        if count == 0 {
            missing_req.push(lt.key.clone());
        } else {
            if count > 1 {
                dup_keys.push((lt.key.clone(), count));
            }
            apply_delta(&mut expected_single, lt, 1);
        }
    }
    for lt in opt_keys {
        let count = committed.get(&lt.key).copied().unwrap_or(0);
        if count > 1 {
            dup_keys.push((lt.key.clone(), count));
        }
        if count >= 1 {
            apply_delta(&mut expected_single, lt, 1);
        }
    }
    for lt in rej_keys {
        let count = committed.get(&lt.key).copied().unwrap_or(0);
        if count > 0 {
            applied_rej.push(lt.key.clone());
        }
    }

    if !missing_req.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::LostCommittedTransfer,
            message: format!(
                "lost {}/{} HTTP-acknowledged transfers after recovery on node {} (first: {:?})",
                missing_req.len(),
                req_keys.len(),
                snap.node_id,
                &missing_req[..missing_req.len().min(5)]
            ),
        });
    }
    if !dup_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::IdempotencyViolation,
            message: format!(
                "idempotency violation on node {}: duplicate committed keys {:?}",
                snap.node_id,
                &dup_keys[..dup_keys.len().min(5)]
            ),
        });
    }
    if !applied_rej.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::RejectedTransferApplied,
            message: format!(
                "definitively rejected transfers were applied on node {}: {:?}",
                snap.node_id,
                &applied_rej[..applied_rej.len().min(5)]
            ),
        });
    }
    if !phantom_keys.is_empty() {
        violations.push(Violation {
            kind: ViolationKind::IntegrityCorruption,
            message: format!(
                "unexpected phantom committed key(s) present on node {}: {:?}",
                snap.node_id,
                &phantom_keys[..phantom_keys.len().min(5)]
            ),
        });
    }

    // Even if `committed_keys` only records boolean presence (count==1 from `GET /v1/transfers/:key`),
    // check whether actual account balances match EXACTLY 1× application of all present keys!
    // If balances diverge despite conservation holding, a retried key double-charged the accounts!
    if check_balances
        && missing_req.is_empty()
        && dup_keys.is_empty()
        && applied_rej.is_empty()
        && phantom_keys.is_empty()
    {
        let actual: BTreeMap<String, i128> = snap
            .balances
            .iter()
            .map(|(k, &v)| (k.clone(), v as i128))
            .collect();
        if actual != expected_single {
            let residual = sub_vec(&actual, &expected_single);
            let applied_retried: Vec<&LogicalTransfer> = req_keys
                .iter()
                .chain(opt_keys.iter())
                .copied()
                .filter(|lt| {
                    lt.attempt_count > 1 && committed.get(&lt.key).copied().unwrap_or(0) >= 1
                })
                .collect();
            if let Some(hit) = find_double_charge_explanation(&applied_retried, &residual) {
                violations.push(Violation {
                    kind: ViolationKind::IdempotencyViolation,
                    message: format!(
                        "idempotency double-charge detected on node {}: retried transfer(s) {:?} applied multiple times (actual={:?}, expected_single={:?})",
                        snap.node_id, hit, snap.balances, expected_single
                    ),
                });
            } else {
                violations.push(Violation {
                    kind: ViolationKind::IdempotencyViolation,
                    message: format!(
                        "balance mismatch against committed transfer set on node {}: actual={:?}, expected_single={:?}",
                        snap.node_id, snap.balances, expected_single
                    ),
                });
            }
        }
    }
}

/// Pure black-box reconciliation when the HTTP server exposes only `POST /transfers` + `GET /accounts`.
/// Strips zero-delta transfers and decomposes the transfer graph into connected account components,
/// solving ALL bounded components (`|opt| <= MAX_BLACKBOX_INDET`) before flagging `budget_exceeded`
/// so an oversized component never masks a real bug on another component!
fn reconcile_black_box(
    spec: &LedgerSpec,
    snap: &BalanceSnapshot,
    req_keys: &[&LogicalTransfer],
    opt_keys: &[&LogicalTransfer],
    rej_keys: &[&LogicalTransfer],
    violations: &mut Vec<Violation>,
) -> bool {
    let mut base_req: BTreeMap<String, i128> = spec
        .initial_balances
        .iter()
        .map(|(k, &v)| (k.clone(), v as i128))
        .collect();
    for lt in req_keys {
        apply_delta(&mut base_req, lt, 1);
    }

    let actual: BTreeMap<String, i128> = snap
        .balances
        .iter()
        .map(|(k, &v)| (k.clone(), v as i128))
        .collect();
    let residual = sub_vec(&actual, &base_req);

    let accts: Vec<String> = spec.initial_balances.keys().cloned().collect();
    let acct_idx: BTreeMap<&str, usize> = accts
        .iter()
        .enumerate()
        .map(|(i, a)| (a.as_str(), i))
        .collect();

    // Strip zero-delta indeterminate ops (self-transfer or amount == 0) before subset-sum.
    let active_opt: Vec<&LogicalTransfer> = opt_keys
        .iter()
        .copied()
        .filter(|lt| lt.amount != 0 && lt.from != lt.to)
        .collect();

    // Union-Find over accounts connected by active indeterminate transfers.
    let mut parent: Vec<usize> = (0..accts.len()).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    for lt in &active_opt {
        if let (Some(&u), Some(&v)) = (acct_idx.get(lt.from.as_str()), acct_idx.get(lt.to.as_str()))
        {
            let ru = find(&mut parent, u);
            let rv = find(&mut parent, v);
            if ru != rv {
                parent[ru] = rv;
            }
        }
    }

    let mut comp_accts: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (i, acct) in accts.iter().enumerate() {
        let r = find(&mut parent, i);
        comp_accts.entry(r).or_default().push(acct.clone());
    }
    let mut comp_opts: BTreeMap<usize, Vec<&LogicalTransfer>> = BTreeMap::new();
    for &lt in &active_opt {
        if let Some(&u) = acct_idx.get(lt.from.as_str()) {
            let r = find(&mut parent, u);
            comp_opts.entry(r).or_default().push(lt);
        }
    }

    let mut any_budget_exceeded = false;
    let mut failed_component: Option<(Vec<String>, Vec<&LogicalTransfer>, Vec<i128>)> = None;

    for (root, c_accts) in comp_accts {
        let c_opts = comp_opts.remove(&root).unwrap_or_default();
        let c_target: Vec<i128> = c_accts.iter().map(|a| residual[a]).collect();
        if c_opts.len() > MAX_BLACKBOX_INDET {
            any_budget_exceeded = true;
            continue;
        }
        let opt_deltas: Vec<Vec<i128>> = c_opts.iter().map(|lt| delta_vec(&c_accts, lt)).collect();
        if !subset_sum_exists(&opt_deltas, &c_target) {
            failed_component = Some((c_accts, c_opts, c_target));
            break;
        }
    }

    let Some((f_accts, f_opts, f_target)) = failed_component else {
        return any_budget_exceeded;
    };

    // A bounded component is PROVABLY unreconcilable! Diagnose exact root cause.
    let f_acct_set: BTreeSet<&str> = f_accts.iter().map(|s| s.as_str()).collect();
    let all_retried: Vec<&LogicalTransfer> = req_keys
        .iter()
        .chain(active_opt.iter())
        .copied()
        .filter(|lt| {
            lt.attempt_count > 1
                && (f_acct_set.contains(lt.from.as_str()) || f_acct_set.contains(lt.to.as_str()))
        })
        .collect();

    // Check if an extra application of 1+ retried key explains the discrepancy -> IdempotencyViolation!
    if let Some(hit) = find_double_charge_with_opt(&all_retried, &f_opts, &f_accts, &f_target) {
        violations.push(Violation {
            kind: ViolationKind::IdempotencyViolation,
            message: format!(
                "idempotency double-charge detected on node {} (black-box balance reconciliation): retried key(s) {:?} applied >=2x (actual={:?}, min_required={:?})",
                snap.node_id, hit, snap.balances, base_req
            ),
        });
        return false;
    }

    // Check if a definitively rejected transfer was erroneously applied -> RejectedTransferApplied!
    let comp_rej: Vec<&LogicalTransfer> = rej_keys
        .iter()
        .copied()
        .filter(|lt| {
            lt.amount != 0
                && lt.from != lt.to
                && (f_acct_set.contains(lt.from.as_str()) || f_acct_set.contains(lt.to.as_str()))
        })
        .collect();
    if let Some(hit) = find_rejected_applied_with_opt(&comp_rej, &f_opts, &f_accts, &f_target) {
        violations.push(Violation {
            kind: ViolationKind::RejectedTransferApplied,
            message: format!(
                "definitively rejected transfer(s) {:?} were applied on node {} (black-box balance reconciliation: actual={:?}, expected_min_committed={:?})",
                hit, snap.node_id, snap.balances, base_req
            ),
        });
        return false;
    }

    // Check if omitting 1+ required key explains the discrepancy -> LostCommittedTransfer!
    let comp_req: Vec<&LogicalTransfer> = req_keys
        .iter()
        .copied()
        .filter(|lt| {
            f_acct_set.contains(lt.from.as_str()) || f_acct_set.contains(lt.to.as_str())
        })
        .collect();
    if !comp_req.is_empty() {
        let neg_req_deltas: Vec<Vec<i128>> = comp_req
            .iter()
            .map(|lt| {
                delta_vec(&f_accts, lt)
                    .into_iter()
                    .map(|d| -d)
                    .collect()
            })
            .collect();
        let init_vec: BTreeMap<String, i128> = spec
            .initial_balances
            .iter()
            .map(|(k, &v)| (k.clone(), v as i128))
            .collect();
        if actual == init_vec
            || (comp_req.len() <= 16 && subset_sum_exists(&neg_req_deltas, &f_target))
        {
            violations.push(Violation {
                kind: ViolationKind::LostCommittedTransfer,
                message: format!(
                    "lost acknowledged transfer(s) on node {} (black-box reconciliation: actual={:?}, expected_min_committed={:?})",
                    snap.node_id, snap.balances, base_req
                ),
            });
            return false;
        }
    }

    // Fallback: impossible balance vector (could be combined lost transfer + double-charge).
    let kind = if !all_retried.is_empty() {
        ViolationKind::IdempotencyViolation
    } else {
        ViolationKind::LostCommittedTransfer
    };
    violations.push(Violation {
        kind,
        message: format!(
            "unreconcilable ledger balances on node {}: actual={:?} cannot be reached by applying all {} committed transfers 1x and any subset of {} indeterminate transfers 0..=1x",
            snap.node_id,
            snap.balances,
            req_keys.len(),
            active_opt.len()
        ),
    });
    false
}

fn apply_delta(map: &mut BTreeMap<String, i128>, lt: &LogicalTransfer, mult: i128) {
    if let Some(v) = map.get_mut(&lt.from) {
        *v -= (lt.amount as i128) * mult;
    }
    if let Some(v) = map.get_mut(&lt.to) {
        *v += (lt.amount as i128) * mult;
    }
}

fn sub_vec(a: &BTreeMap<String, i128>, b: &BTreeMap<String, i128>) -> BTreeMap<String, i128> {
    a.iter()
        .map(|(k, &v)| (k.clone(), v - b.get(k).copied().unwrap_or(0)))
        .collect()
}

fn delta_vec(accts: &[String], lt: &LogicalTransfer) -> Vec<i128> {
    accts
        .iter()
        .map(|a| {
            let mut d = 0i128;
            if a == &lt.from {
                d -= lt.amount as i128;
            }
            if a == &lt.to {
                d += lt.amount as i128;
            }
            d
        })
        .collect()
}

/// Meet-in-the-middle exact 0/1 vector subset sum (`O(2^(n/2))` -> <0.1ms for n<=24).
fn subset_sum_exists(deltas: &[Vec<i128>], target: &[i128]) -> bool {
    let n = deltas.len();
    let d = target.len();
    if n == 0 {
        return target.iter().all(|&x| x == 0);
    }

    let mid = n / 2;
    let left_len = mid;
    let right_len = n - mid;

    let mut left_sums: std::collections::HashSet<Vec<i128>> =
        std::collections::HashSet::with_capacity(1 << left_len);
    for mask in 0usize..(1usize << left_len) {
        let mut s = vec![0i128; d];
        for (i, delta) in deltas.iter().take(left_len).enumerate() {
            if (mask & (1 << i)) != 0 {
                for j in 0..d {
                    s[j] += delta[j];
                }
            }
        }
        left_sums.insert(s);
    }

    for mask in 0usize..(1usize << right_len) {
        let mut need = target.to_vec();
        for (i, delta) in deltas.iter().skip(mid).enumerate() {
            if (mask & (1 << i)) != 0 {
                for j in 0..d {
                    need[j] -= delta[j];
                }
            }
        }
        if left_sums.contains(&need) {
            return true;
        }
    }
    false
}

fn find_double_charge_explanation(
    retried: &[&LogicalTransfer],
    residual: &BTreeMap<String, i128>,
) -> Option<Vec<String>> {
    // Check 1 extra application of any single retried key, then pairs.
    let accts: Vec<String> = residual.keys().cloned().collect();
    let target: Vec<i128> = accts.iter().map(|a| residual[a]).collect();

    for lt in retried {
        let dv = delta_vec(&accts, lt);
        // Check 1x..=(attempt_count - 1) extra applications.
        for extra in 1..=(lt.attempt_count.saturating_sub(1).max(1) as i128) {
            if dv.iter().enumerate().all(|(j, &d)| d * extra == target[j]) {
                return Some(vec![lt.key.clone()]);
            }
        }
    }
    if retried.len() <= 16 {
        let deltas: Vec<Vec<i128>> = retried.iter().map(|lt| delta_vec(&accts, lt)).collect();
        for mask in 1usize..(1usize << retried.len()) {
            let mut s = vec![0i128; accts.len()];
            for (i, dv) in deltas.iter().enumerate() {
                if (mask & (1 << i)) != 0 {
                    for j in 0..accts.len() {
                        s[j] += dv[j];
                    }
                }
            }
            if s == target {
                let keys = retried
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| (mask & (1 << i)) != 0)
                    .map(|(_, lt)| lt.key.clone())
                    .collect();
                return Some(keys);
            }
        }
    }
    None
}

fn find_double_charge_with_opt(
    retried: &[&LogicalTransfer],
    opt_keys: &[&LogicalTransfer],
    accts: &[String],
    target: &[i128],
) -> Option<Vec<String>> {
    let opt_deltas: Vec<Vec<i128>> = opt_keys.iter().map(|lt| delta_vec(accts, lt)).collect();
    for lt in retried {
        let dv = delta_vec(accts, lt);
        for extra in 1..=(lt.attempt_count.saturating_sub(1).max(1) as i128) {
            let rem: Vec<i128> = target
                .iter()
                .enumerate()
                .map(|(j, &t)| t - dv[j] * extra)
                .collect();
            if subset_sum_exists(&opt_deltas, &rem) {
                return Some(vec![lt.key.clone()]);
            }
        }
    }
    None
}

fn find_rejected_applied_with_opt(
    rej_keys: &[&LogicalTransfer],
    opt_keys: &[&LogicalTransfer],
    accts: &[String],
    target: &[i128],
) -> Option<Vec<String>> {
    let opt_deltas: Vec<Vec<i128>> = opt_keys.iter().map(|lt| delta_vec(accts, lt)).collect();
    for lt in rej_keys {
        let dv = delta_vec(accts, lt);
        let rem: Vec<i128> = target
            .iter()
            .enumerate()
            .map(|(j, &t)| t - dv[j])
            .collect();
        if subset_sum_exists(&opt_deltas, &rem) {
            return Some(vec![lt.key.clone()]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec4() -> LedgerSpec {
        let mut initial_balances = BTreeMap::new();
        initial_balances.insert("alice".into(), 10_000);
        initial_balances.insert("bob".into(), 10_000);
        initial_balances.insert("carol".into(), 10_000);
        initial_balances.insert("dave".into(), 10_000);
        LedgerSpec {
            initial_balances,
            min_balance: 0,
        }
    }

    fn att(
        id: u64,
        key: &str,
        from: &str,
        to: &str,
        amount: i64,
        outcome: TransferOutcome,
    ) -> TransferAttempt {
        TransferAttempt {
            attempt_id: id,
            idempotency_key: key.into(),
            from_account: from.into(),
            to_account: to.into(),
            amount,
            client_id: 1,
            target_node: 1,
            invoke_ns: id * 10,
            return_ns: id * 10 + 5,
            outcome,
        }
    }

    #[test]
    fn clean_retried_and_indeterminate_transfers_pass_blackbox() {
        let spec = spec4();
        let attempts = vec![
            // tx1 timed out then succeeded on retry -> MustBeAppliedOnce
            att(
                1,
                "tx1",
                "alice",
                "bob",
                750,
                TransferOutcome::Indeterminate {
                    reason: "blackhole".into(),
                },
            ),
            att(2, "tx1", "alice", "bob", 750, TransferOutcome::Committed { tx_id: None }),
            // tx2 stayed Indeterminate -> may apply 0 or 1 times
            att(
                3,
                "tx2",
                "carol",
                "dave",
                313,
                TransferOutcome::Indeterminate {
                    reason: "power_cut".into(),
                },
            ),
        ];

        // Case A: tx1 applied 1x, tx2 applied 0x -> PASS
        let mut b1 = spec.initial_balances.clone();
        *b1.get_mut("alice").unwrap() -= 750;
        *b1.get_mut("bob").unwrap() += 750;
        let snap1 = BalanceSnapshot {
            snapshot_id: 1,
            taken_at_ns: 100,
            node_id: 1,
            phase: "final".into(),
            balances: b1,
            committed_keys: None,
        };
        assert!(evaluate_ledger_oracle(&spec, &attempts, &[], &[snap1]).passed);

        // Case B: tx1 applied 1x, tx2 applied 1x -> ALSO PASS
        let mut b2 = spec.initial_balances.clone();
        *b2.get_mut("alice").unwrap() -= 750;
        *b2.get_mut("bob").unwrap() += 750;
        *b2.get_mut("carol").unwrap() -= 313;
        *b2.get_mut("dave").unwrap() += 313;
        let snap2 = BalanceSnapshot {
            snapshot_id: 2,
            taken_at_ns: 100,
            node_id: 1,
            phase: "final".into(),
            balances: b2,
            committed_keys: None,
        };
        assert!(evaluate_ledger_oracle(&spec, &attempts, &[], &[snap2]).passed);
    }

    #[test]
    fn double_charge_caught_even_when_money_is_conserved() {
        let spec = spec4();
        let attempts = vec![
            att(
                1,
                "tx1",
                "alice",
                "bob",
                750,
                TransferOutcome::Indeterminate {
                    reason: "blackhole".into(),
                },
            ),
            att(2, "tx1", "alice", "bob", 750, TransferOutcome::Committed { tx_id: None }),
        ];

        // Double-charged! alice lost 1500, bob gained 1500 (sum STILL 40_000!).
        let mut b = spec.initial_balances.clone();
        *b.get_mut("alice").unwrap() -= 1500;
        *b.get_mut("bob").unwrap() += 1500;
        let snap = BalanceSnapshot {
            snapshot_id: 1,
            taken_at_ns: 100,
            node_id: 1,
            phase: "final".into(),
            balances: b,
            committed_keys: None,
        };
        let v = evaluate_ledger_oracle(&spec, &attempts, &[], &[snap]);
        assert!(!v.passed);
        assert_eq!(v.violations[0].kind, ViolationKind::IdempotencyViolation);
    }

    #[test]
    fn split_tx_conservation_and_lost_transfer_caught() {
        let spec = spec4();
        let attempts = vec![att(
            1,
            "tx1",
            "alice",
            "bob",
            750,
            TransferOutcome::Committed { tx_id: None },
        )];

        // Half-applied debit without credit -> ConservationViolation!
        let mut b_split = spec.initial_balances.clone();
        *b_split.get_mut("alice").unwrap() -= 750;
        let snap_split = BalanceSnapshot {
            snapshot_id: 1,
            taken_at_ns: 100,
            node_id: 1,
            phase: "recovery".into(),
            balances: b_split,
            committed_keys: None,
        };
        let v_split = evaluate_ledger_oracle(&spec, &attempts, &[], &[snap_split]);
        assert!(!v_split.passed);
        assert!(v_split
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ConservationViolation));

        // Silent lost transfer after power-cut -> LostCommittedTransfer!
        let snap_lost = BalanceSnapshot {
            snapshot_id: 2,
            taken_at_ns: 100,
            node_id: 1,
            phase: "recovery".into(),
            balances: spec.initial_balances.clone(),
            committed_keys: None,
        };
        let v_lost = evaluate_ledger_oracle(&spec, &attempts, &[], &[snap_lost]);
        assert!(!v_lost.passed);
        assert_eq!(v_lost.violations[0].kind, ViolationKind::LostCommittedTransfer);
    }

    #[test]
    fn negative_balance_and_cluster_divergence_caught() {
        let spec = spec4();
        let mut b1 = spec.initial_balances.clone();
        *b1.get_mut("alice").unwrap() = -100;
        *b1.get_mut("bob").unwrap() = 20_100;
        let s1 = BalanceSnapshot {
            snapshot_id: 1,
            taken_at_ns: 100,
            node_id: 1,
            phase: "final".into(),
            balances: b1,
            committed_keys: None,
        };
        let s2 = BalanceSnapshot {
            snapshot_id: 2,
            taken_at_ns: 100,
            node_id: 2,
            phase: "final".into(),
            balances: spec.initial_balances.clone(),
            committed_keys: None,
        };
        let v = evaluate_ledger_oracle(&spec, &[], &[], &[s1, s2]);
        assert!(!v.passed);
        assert!(v
            .violations
            .iter()
            .any(|x| x.kind == ViolationKind::NegativeBalance));
        assert!(v
            .violations
            .iter()
            .any(|x| x.kind == ViolationKind::DivergentClusterState));
    }

    #[test]
    fn oversized_indeterminate_component_does_not_mask_bug_on_separate_component() {
        let spec = spec4();
        let mut attempts = Vec::new();
        // Component 1 (alice <-> bob): 26 indeterminate transfers (> MAX_BLACKBOX_INDET=24)
        for i in 1..=26u64 {
            attempts.push(att(
                i,
                &format!("indet-{i}"),
                "alice",
                "bob",
                10,
                TransferOutcome::Indeterminate {
                    reason: "timeout".into(),
                },
            ));
        }
        // Component 2 (carol <-> dave): 1 committed transfer that was SILENTLY LOST!
        attempts.push(att(
            100,
            "tx-cd",
            "carol",
            "dave",
            500,
            TransferOutcome::Committed { tx_id: None },
        ));
        // Final balances unchanged (tx-cd missing!).
        let snap = BalanceSnapshot {
            snapshot_id: 1,
            taken_at_ns: 200,
            node_id: 1,
            phase: "final".into(),
            balances: spec.initial_balances.clone(),
            committed_keys: None,
        };
        let v = evaluate_ledger_oracle(&spec, &attempts, &[], &[snap]);
        assert!(!v.passed);
        assert!(v
            .violations
            .iter()
            .any(|x| x.kind == ViolationKind::LostCommittedTransfer));
    }

    #[test]
    fn black_box_rejected_transfer_applied_and_white_box_phantom_caught() {
        let spec = spec4();
        let attempts = vec![att(
            1,
            "rej-1",
            "alice",
            "bob",
            400,
            TransferOutcome::Rejected {
                reason: "rejected".into(),
            },
        )];
        let mut b = spec.initial_balances.clone();
        *b.get_mut("alice").unwrap() -= 400;
        *b.get_mut("bob").unwrap() += 400;
        let snap = BalanceSnapshot {
            snapshot_id: 1,
            taken_at_ns: 100,
            node_id: 1,
            phase: "final".into(),
            balances: b,
            committed_keys: None,
        };
        let v = evaluate_ledger_oracle(&spec, &attempts, &[], &[snap]);
        assert!(!v.passed);
        assert_eq!(v.violations[0].kind, ViolationKind::RejectedTransferApplied);

        // White-box phantom key in committed_keys
        let mut ck = BTreeMap::new();
        ck.insert("ghost-key".into(), 1);
        let snap_phantom = BalanceSnapshot {
            snapshot_id: 2,
            taken_at_ns: 100,
            node_id: 1,
            phase: "final".into(),
            balances: spec.initial_balances.clone(),
            committed_keys: Some(ck),
        };
        let vp = evaluate_ledger_oracle(&spec, &[], &[], &[snap_phantom]);
        assert!(!vp.passed);
        assert!(vp
            .violations
            .iter()
            .any(|x| x.kind == ViolationKind::IntegrityCorruption));
    }
}
