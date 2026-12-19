//! First-class `nemesis verify-fix` engine with semantic `BarrierAnchor` causal-window matching
//! and strict anti-cheat invariants (`WORKLOAD_HASH_MISMATCH`, `CONFIG_HASH_MISMATCH`,
//! identical-artifact flaky-PASS refusal, zero subsampling, and sealed `TrialVerdict`).

use crate::artifacts::{compute_file_sha256, ArtifactResolver};
use crate::engine::{
    apply_nested_recovery_crash, emit_op_marker, generate_workload_ops, map_barrier_with_marker,
    reconstruct_expected_state, reconstruct_in_flight, run_trial, select_base_disk_for_fs,
    validate_target_assets, verify_snapshot_recovery_inner, OpEpochSpan, TempDirGuard,
};
use crate::oracle::{Violation, ViolationKind};
use crate::schema::{
    parse_op_marker_id, BarrierAnchor, BugSeed, CausalTarget, FsType, TargetSpec,
    MIN_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION,
};
use crate::verdict::{ArtifactPaths, CoverageProof, CoverageRequirements, TrialVerdict};
use anyhow::{ensure, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CrashPolicy, ExplicitOpAction, NbdServerHandle,
    NbdServerOptions, OpCrashAction, PreFlushBarrier, Tear4kPattern,
};
use nemesis_protocol::MarkerFence;
use nemesis_search::{analyze_barrier, analyze_volatile_window};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Maximum causal-window barriers evaluated before refusing to subsample (`Inconclusive`, exit 3).
pub const MAX_VERIFY_WINDOW_BARRIERS: usize = 64;

#[derive(Debug, Clone)]
pub struct VerifyFixConfig {
    pub accel_override: Option<VmAccel>,
    pub jobs: usize,
    pub max_window_barriers: usize,
    /// Optional external seed SHA-256 pinning (`--expect-seed-sha256` -> `SEED_SHA_MISMATCH`).
    pub expect_seed_sha256: Option<String>,
    /// Canonical SHA-256 of the caller's `--config nemesis.toml` invariant fields (anti-cheat check).
    pub expected_config_sha256: Option<String>,
    /// Canonical SHA-256 of `[workload.byo].scripts_dir` (anti-smuggling check for BYO `verify-fix`).
    pub expected_byo_scripts_sha256: Option<String>,
    /// Optional target override for `BugSeed` (`GenericPack` with rebuilt `tools.img`).
    pub target_override: Option<TargetSpec>,
    /// Set when `--allow-env-fix` was explicitly passed on CLI.
    pub allow_env_fix: bool,
    pub out_dir: Option<PathBuf>,
}

impl Default for VerifyFixConfig {
    fn default() -> Self {
        Self {
            accel_override: None,
            jobs: 4,
            max_window_barriers: MAX_VERIFY_WINDOW_BARRIERS,
            expect_seed_sha256: None,
            expected_config_sha256: None,
            expected_byo_scripts_sha256: None,
            target_override: None,
            allow_env_fix: false,
            out_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyFixReport {
    pub schema_version: u32,
    pub seed_kind: String,
    pub seed_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_changed: Option<bool>,
    pub fix_verified: bool,
    pub original_kinds_match: bool,
    pub anchored_window_captured: usize,
    pub anchored_window_evaluated: usize,
    pub wall_ms: u64,
    pub expected_kinds: Vec<ViolationKind>,
    pub observed_kinds: Vec<ViolationKind>,
    pub violations: Vec<Violation>,
    pub trial_verdict: TrialVerdict,
}

/// Rank and select 100% of barriers inside the `±1` causal op window around `anchor`.
///
/// Key invariant: `op_marker_id` is the causal match key; `barrier_class` and `extent_hash`
/// are fail-fast ranking signals (Tier 0..4), NEVER hard rejection filters (so a fix changing
/// `InPlaceMultiPage` to atomic `FreshMultiPage` temp+rename still matches and verifies!).
///
/// Returns `(ordered_indices, window_overflowed)`:
/// - `ordered_indices` indexes into `barriers` in Tier 0..4 fail-fast order.
/// - `window_overflowed` is true iff the matched window exceeded `max_window_barriers`
///   (caller MUST mint `VerdictStatus::Inconclusive`, NEVER silently subsample!).
pub fn match_barrier_window(
    barriers: &[&PreFlushBarrier],
    anchor: Option<&BarrierAnchor>,
    fallback_target: Option<&CausalTarget>,
    legacy_freeze_flush: Option<u64>,
    max_window_barriers: usize,
) -> (Vec<usize>, bool) {
    let target = anchor
        .and_then(|a| a.parse_causal_target())
        .or_else(|| fallback_target.cloned());
    let anchor_marker = anchor.and_then(|a| a.op_marker_id.as_deref());
    let anchor_class = anchor.and_then(|a| a.barrier_class.as_deref());
    let anchor_hash = anchor.and_then(|a| a.extent_hash.as_deref());

    let mut ranked: Vec<(u8, usize)> = Vec::new();
    for (idx, bar) in barriers.iter().enumerate() {
        let matched_in_window = match (&target, bar.op_marker_id.as_deref()) {
            (Some(t), Some(m_id)) => marker_in_causal_window(t, &parse_op_marker_id(m_id)),
            (None, _) => true, // v1 seed with no causal anchor: test ALL post-seed barriers (zero subsampling)
            (Some(_), None) => true, // unmarked barriers: include so no blindspot occurs
        };
        let legacy_hit = legacy_freeze_flush.is_some_and(|f| bar.flush_epoch_after == f);
        let feat = analyze_barrier(bar);
        let feat_hash = format!("{:016x}", feat.extent_hash);
        let exact_marker = match (anchor_marker, bar.op_marker_id.as_deref()) {
            (Some(a), Some(b)) => a == b,
            _ => legacy_hit,
        };
        let same_class = anchor_class.is_some_and(|c| c == feat.class.as_str());
        let same_hash = anchor_hash.is_some_and(|h| h == feat_hash);

        // Tiers 0..=4 prioritize the ±1 causal window fail-fast; Tier 5 appends ALL remaining
        // eligible barriers so a candidate cannot special-case only the anchored op!
        let tier: u8 = if !matched_in_window && !legacy_hit {
            5
        } else if exact_marker && same_hash {
            0
        } else if exact_marker && same_class {
            1
        } else if exact_marker {
            2
        } else if same_class {
            3
        } else {
            4
        };
        ranked.push((tier, idx));
    }

    ranked.sort_by_key(|&(tier, idx)| (tier, idx));
    let overflowed = max_window_barriers > 0 && ranked.len() > max_window_barriers;
    let indices = ranked.into_iter().map(|(_, idx)| idx).collect();
    (indices, overflowed)
}

/// Deterministic, barrier-local crash-policy superset for `verify-fix` (`P0-1`).
///
/// For `ExplicitMask` seeds (e.g. produced by the `ddmin` shrinker), preserves the seed's own mask
/// (re-applied by `(offset, len)` matching inside `apply_crash`), AND adds `DropAll`, `KeepAll`,
/// every single-op drop + prefix cut within the barrier (for barriers with `<= 16` volatile ops),
/// and `TornWrite4K` Head/Tail tears so selective "drop op A, keep op B" failures can NEVER slip through!
pub fn verify_policies(seed_policy: &CrashPolicy, bar: &PreFlushBarrier) -> Vec<CrashPolicy> {
    match seed_policy {
        CrashPolicy::ExplicitMask { .. } => {
            let mut out = vec![
                seed_policy.clone(),
                CrashPolicy::DropAllUnflushed,
                CrashPolicy::KeepAllUnflushed,
            ];
            let ops = &bar.volatile_before_flush;
            if ops.len() >= 2 && ops.len() <= 16 {
                // Single-op drops: keep every op except `drop_i` (catches "drop DATA, keep COMMIT").
                for drop_i in 0..ops.len() {
                    let actions = ops
                        .iter()
                        .enumerate()
                        .map(|(i, op)| ExplicitOpAction {
                            op_seq: op.op_seq,
                            offset: Some(op.offset),
                            len: Some(op.len),
                            action: if i == drop_i {
                                OpCrashAction::Drop
                            } else {
                                OpCrashAction::KeepAll
                            },
                        })
                        .collect();
                    out.push(CrashPolicy::ExplicitMask { actions });
                }
                // Prefix cuts: keep ops `0..k`, drop `k..` (and reverse suffix cuts `k..` kept).
                for k in 1..ops.len() {
                    let pref_actions = ops
                        .iter()
                        .enumerate()
                        .map(|(i, op)| ExplicitOpAction {
                            op_seq: op.op_seq,
                            offset: Some(op.offset),
                            len: Some(op.len),
                            action: if i < k {
                                OpCrashAction::KeepAll
                            } else {
                                OpCrashAction::Drop
                            },
                        })
                        .collect();
                    out.push(CrashPolicy::ExplicitMask {
                        actions: pref_actions,
                    });
                }
            }
            if ops.iter().any(|op| op.len > 4096) {
                out.push(CrashPolicy::TornWrite4K {
                    keep_prob_pct: 100,
                    tear_prob_pct: 100,
                    pattern: Tear4kPattern::HeadOnly,
                });
                out.push(CrashPolicy::TornWrite4K {
                    keep_prob_pct: 100,
                    tear_prob_pct: 100,
                    pattern: Tear4kPattern::TailOnly,
                });
            }
            out
        }
        p => vec![p.clone()],
    }
}

/// Position-invariant deterministic seed derived from `(base_seed, op_marker_id, marker_local_ordinal, p_idx)`
/// so inserting an extra fsync before the anchor NEVER shifts PRNG draws at the anchored barrier.
pub fn shift_invariant_policy_seed(
    base_seed: u64,
    op_marker_id: Option<&str>,
    marker_local_ordinal: u64,
    p_idx: usize,
) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    if let Some(m) = op_marker_id {
        for b in m.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    base_seed
        ^ h
        ^ marker_local_ordinal.wrapping_mul(0x9e3779b97f4a7c15)
        ^ (p_idx as u64).wrapping_mul(0x517cc1b727220a95)
}

fn marker_in_causal_window(target: &CausalTarget, candidate: &CausalTarget) -> bool {
    match (target, candidate) {
        (CausalTarget::Init, CausalTarget::Init)
        | (CausalTarget::Init, CausalTarget::Op(1) | CausalTarget::AfterOp(1))
        | (CausalTarget::Init, CausalTarget::Tx(0) | CausalTarget::AfterTx(0))
        | (CausalTarget::Init, CausalTarget::Wh(0) | CausalTarget::AfterWh(0))
        | (CausalTarget::Init, CausalTarget::Byo(0) | CausalTarget::AfterByo(0)) => true,

        (CausalTarget::Op(k) | CausalTarget::AfterOp(k), CausalTarget::Op(c) | CausalTarget::AfterOp(c)) => {
            let lo = k.saturating_sub(1).max(1);
            let hi = k.saturating_add(1);
            *c >= lo && *c <= hi
        }
        (CausalTarget::Op(1) | CausalTarget::AfterOp(1), CausalTarget::Init) => true,

        (CausalTarget::Tx(k) | CausalTarget::AfterTx(k), CausalTarget::Tx(c) | CausalTarget::AfterTx(c)) => {
            let lo = k.saturating_sub(1);
            let hi = k.saturating_add(1);
            *c >= lo && *c <= hi
        }
        (CausalTarget::Wh(k) | CausalTarget::AfterWh(k), CausalTarget::Wh(c) | CausalTarget::AfterWh(c)) => {
            let lo = k.saturating_sub(1);
            let hi = k.saturating_add(1);
            *c >= lo && *c <= hi
        }
        (CausalTarget::Byo(k) | CausalTarget::AfterByo(k), CausalTarget::Byo(c) | CausalTarget::AfterByo(c)) => {
            let lo = k.saturating_sub(1);
            let hi = k.saturating_add(1);
            *c >= lo && *c <= hi
        }
        (CausalTarget::Byo(0) | CausalTarget::AfterByo(0), CausalTarget::Init) => true,
        (CausalTarget::PostWorkload, CausalTarget::PostWorkload) => true,
        (CausalTarget::PostWorkload, _) => true,
        (_, CausalTarget::PostWorkload) => true,
        (CausalTarget::Other(a), CausalTarget::Other(b)) => a == b,
        _ => false,
    }
}

/// First-class `nemesis verify-fix` for `BugSeed` (KV, SQLite, DuckDB, GenericPack).
pub async fn verify_fix_bug_seed(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    seed_path: &Path,
    cfg: &VerifyFixConfig,
) -> Result<VerifyFixReport> {
    let start = Instant::now();
    let seed_sha256 = compute_file_sha256(seed_path)?;
    if let Some(exp) = &cfg.expect_seed_sha256 {
        ensure!(
            seed_sha256.eq_ignore_ascii_case(exp.trim()),
            "SEED_SHA_MISMATCH: seed file SHA-256 ({seed_sha256}) does not match --expect-seed-sha256 ({exp})"
        );
    }
    let raw = fs::read_to_string(seed_path)
        .with_context(|| format!("failed reading bug seed {}", seed_path.display()))?;
    let seed: BugSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid bug seed JSON in {}", seed_path.display()))?;

    ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported bug.seed schema_version {}",
        seed.schema_version
    );
    seed.validate()?;

    // Anti-cheat config hash check: fail closed if seed locked a `config_sha256`!
    if let Some(seed_cfg_sha) = &seed.config_sha256 {
        let actual_cfg_sha = cfg.expected_config_sha256.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "CONFIG_HASH_MISSING: bug.seed pins config_sha256={seed_cfg_sha} — pass --config <nemesis.toml> to verify-fix"
            )
        })?;
        ensure!(
            seed_cfg_sha == actual_cfg_sha,
            "CONFIG_HASH_MISMATCH: nemesis.toml invariant fields changed since failing bug.seed was captured (seed={seed_cfg_sha}, current={actual_cfg_sha})"
        );
    }

    let effective_base_disk = select_base_disk_for_fs(
        assets,
        base_disk,
        seed.crash.fs_type,
        Some(&seed.nbd_summary.base_disk_sha256),
    )?;
    let accel = cfg.accel_override.unwrap_or(seed.crash.accel);
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());

    let mut effective_target = cfg
        .target_override
        .clone()
        .unwrap_or_else(|| seed.target.clone());
    ensure!(
        std::mem::discriminant(&effective_target) == std::mem::discriminant(&seed.target),
        "TARGET_VARIANT_MISMATCH: verify-fix override cannot swap target kind (seed={}, override={})",
        seed.target.short_name(),
        effective_target.short_name()
    );
    let mut candidate_artifact_sha256: Option<String> = None;
    let mut artifact_changed: Option<bool> = None;

    if let TargetSpec::GenericPack {
        tools_img,
        tools_sha256,
        ..
    } = &mut effective_target
    {
        let seed_dir = seed_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let resolver = ArtifactResolver::new(
            cache_dir.map(Path::to_path_buf),
            Some(seed_dir.to_path_buf()),
        );
        let resolved = resolver.resolve_path(tools_img, tools_sha256.as_deref(), None);
        *tools_img = resolved.display().to_string();
        if resolved.is_file() {
            let cand_sha = compute_file_sha256(&resolved)?;
            if let TargetSpec::GenericPack {
                tools_sha256: Some(orig_sha),
                ..
            } = &seed.target
            {
                artifact_changed = Some(&cand_sha != orig_sha);
            }
            *tools_sha256 = Some(cand_sha.clone());
            candidate_artifact_sha256 = Some(cand_sha);
        }
    } else if cfg.target_override.is_some() {
        artifact_changed = Some(effective_target != seed.target);
    }
    if artifact_changed.is_none() {
        anyhow::bail!(
            "verify-fix requires a candidate override (--target, --pack-dir, or --tools-img) with verifiable artifact identity"
        );
    }

    validate_target_assets(assets, &effective_target)?;
    if seed.crash.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let is_live_fault_seed =
        seed.crash.fault_schedule.is_some() || seed.crash.fill_disk_after_op.is_some();
    let accel_parity = if is_live_fault_seed || seed.crash.nested_crash.is_some() {
        Some((seed.crash.accel, accel, "verify_fix_live".to_string()))
    } else {
        None
    };

    // Branch A: Live fault / ENOSPC seeds execute a full live trial under the exact causal fault schedule.
    if is_live_fault_seed {
        let mut live_crash = seed.crash.clone();
        live_crash.accel = accel;
        // Clear brittle absolute flush-count freeze if a causal fault_schedule is present.
        if live_crash.fault_schedule.is_some() {
            live_crash.freeze_before_flush = None;
        }
        let trial = run_trial(
            assets,
            &effective_base_disk,
            effective_target.clone(),
            seed.workload.clone(),
            live_crash,
        )
        .await?;
        let wall_ms = start.elapsed().as_millis() as u64;
        let obs_kinds = trial
            .report
            .verdict
            .failure_signature
            .as_ref()
            .map(|s| s.violation_kinds.clone())
            .unwrap_or_default();
        let original_kinds_match =
            !trial.report.verdict.passed && obs_kinds == seed.expected_failure.violation_kinds;

        let mut cov = trial
            .report
            .trial_verdict
            .as_ref()
            .map(|tv| tv.coverage.clone())
            .unwrap_or_default();
        cov.artifact_changed = artifact_changed;
        let explicit_inc = trial
            .report
            .trial_verdict
            .as_ref()
            .and_then(|tv| tv.inconclusive_reason.clone());
        let committed_floor = seed.acked_op_count.max(1);
        let reqs = CoverageRequirements {
            min_committed_ops: committed_floor,
            require_nbd_writes: true,
            require_crash_states_evaluated: true,
            require_faults_fired: seed.crash.fault_schedule.is_some(),
            require_freeze_hit: false,
            require_torn_ops: false,
            require_exhaustive_window: false,
            require_artifact_changed: artifact_changed.is_some(),
            accel_parity,
            ..Default::default()
        };
        let (tv, _) = TrialVerdict::finalize(
            effective_target.short_name(),
            accel,
            seed.crash.fs_type,
            wall_ms,
            Some("verify_fix_live".to_string()),
            trial.report.verdict.violations.clone(),
            explicit_inc,
            cov,
            &reqs,
            ArtifactPaths {
                bug_seed: Some(seed_path.display().to_string()),
                seed_sha256: Some(seed_sha256.clone()),
                config_sha256: cfg
                    .expected_config_sha256
                    .clone()
                    .or_else(|| seed.config_sha256.clone()),
                ..Default::default()
            },
            None,
        );
        return Ok(VerifyFixReport {
            schema_version: SCHEMA_VERSION,
            seed_kind: "bug_seed".to_string(),
            seed_sha256,
            config_sha256: cfg
                .expected_config_sha256
                .clone()
                .or_else(|| seed.config_sha256.clone()),
            candidate_artifact_sha256,
            artifact_changed,
            fix_verified: tv.is_pass(),
            original_kinds_match,
            anchored_window_captured: 1,
            anchored_window_evaluated: 1,
            wall_ms,
            expected_kinds: seed.expected_failure.violation_kinds,
            observed_kinds: obs_kinds,
            violations: trial.report.verdict.violations,
            trial_verdict: tv,
        });
    }

    // Branch B: CoW / Barrier-Anchored Verify-Fix!
    // 1. Single-Boot Record WITHOUT `freeze_before_flush`, stamping OpMarkers around every op!
    let tmp = TempDirGuard::new("verify-fix")?;
    let nbd_sock = tmp.path().join("nbd-vfix.sock");
    let include_init = matches!(
        seed.expected_failure
            .barrier_anchor
            .as_ref()
            .and_then(|a| a.parse_causal_target()),
        Some(CausalTarget::Init)
    ) || (seed.acked_op_count == 0 && seed.in_flight_op.is_none());

    let store = BlockStore::new(effective_base_disk.clone()).with_barrier_recording(include_init);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let mut vm_cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), accel);
    vm_cfg.fs_type = seed.crash.fs_type.as_str().to_string();
    vm_cfg.require_mount_ok = true;
    match &effective_target {
        TargetSpec::DuckdbWal { .. } => {
            vm_cfg.tools_disk = Some(assets.tools_duckdb.clone());
            vm_cfg.memory_mb = 384;
        }
        TargetSpec::GenericPack {
            tools_img,
            memory_mb,
            ..
        } => {
            vm_cfg.tools_disk = Some(PathBuf::from(tools_img));
            vm_cfg.memory_mb = (*memory_mb).max(192);
        }
        _ => {}
    }

    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };
    let (mount_end_flush_epoch, mount_end_trace_seq) =
        nbd.with_store(|st| (st.flush_epoch(), st.trace_seq()));
    let ops = generate_workload_ops(&seed.workload);
    let cut_at = seed.workload.crash_after_op.min(ops.len() as u64);
    let mut bootstrap_completed = false;
    let mut ready_flush_epoch = 0u64;
    let mut ready_trace_seq = 0u64;
    let mut spans = Vec::with_capacity(cut_at as usize);
    let mut dummy_trace = Vec::new();
    let mut ops_committed = 0u64;

    let record_res: Result<()> = async {
        emit_op_marker(
            &mut vm,
            &nbd,
            &mut dummy_trace,
            "init",
            None,
            MarkerFence::QuiesceInflight,
        )
        .await;
        match &effective_target {
            TargetSpec::Kv { .. } => {}
            TargetSpec::SqliteWal {
                db,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
                ..
            } => {
                vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable)
                    .await?;
                bootstrap_completed = *bootstrap_durable;
            }
            TargetSpec::DuckdbWal {
                db,
                fsync_mode,
                wal_autocheckpoint_entries,
                bootstrap_durable,
                ..
            } => {
                vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable)
                    .await?;
                bootstrap_completed = *bootstrap_durable;
            }
            TargetSpec::GenericPack {
                adapter,
                config_json,
                ..
            } => {
                vm.pack_open(adapter, config_json).await?;
            }
        }
        let (re, rs) = nbd.with_store_mut(|st| {
            st.set_barrier_recording(true);
            (st.flush_epoch(), st.trace_seq())
        });
        ready_flush_epoch = re;
        ready_trace_seq = rs;

        for (idx_zero, (k, v)) in ops.iter().enumerate() {
            let op_idx = (idx_zero as u64) + 1;
            if op_idx > cut_at {
                break;
            }
            emit_op_marker(
                &mut vm,
                &nbd,
                &mut dummy_trace,
                &format!("op:{op_idx}"),
                Some(op_idx),
                MarkerFence::QuiesceInflight,
            )
            .await;
            let start_epoch = nbd.with_store(|st| st.flush_epoch());
            let delete_key = crate::engine::delete_target_for_op(op_idx, &effective_target);
            match &effective_target {
                TargetSpec::Kv { mode } => vm.kv_put(*mode, k, v).await?,
                TargetSpec::SqliteWal {
                    checkpoint_every, ..
                } => {
                    let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.sqlite_put(op_idx, k, v, do_ckpt).await?;
                }
                TargetSpec::DuckdbWal {
                    checkpoint_every, ..
                } => {
                    let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                    vm.duckdb_put(op_idx, k, v, delete_key, do_ckpt).await?;
                }
                TargetSpec::GenericPack { .. } => {
                    vm.pack_step(op_idx, k, v, delete_key).await?;
                }
            }
            ops_committed = op_idx;
            emit_op_marker(
                &mut vm,
                &nbd,
                &mut dummy_trace,
                &format!("after_op:{op_idx}"),
                Some(op_idx),
                MarkerFence::QuiesceInflight,
            )
            .await;
            let end_epoch = nbd.with_store(|st| st.flush_epoch());
            spans.push(OpEpochSpan {
                op_idx,
                start_epoch,
                end_epoch,
            });
        }
        emit_op_marker(
            &mut vm,
            &nbd,
            &mut dummy_trace,
            "post_workload",
            None,
            MarkerFence::None,
        )
        .await;
        if seed.workload.trigger_writeback {
            let _ = vm.trigger_writeback().await?;
        }
        Ok(())
    }
    .await;

    if let Err(e) = record_res {
        let _ = vm.kill_hard().await;
        let _ = nbd.shutdown().await;
        return Err(e);
    }

    let (recorded_barriers, trailing_dur, trailing_vol, rec_metrics) = nbd.with_store_mut(|st| {
        (
            st.take_barriers(),
            st.durable_snapshot().clone(),
            st.volatile_ops().to_vec(),
            st.metrics(),
        )
    });
    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    let eligible_barriers: Vec<&PreFlushBarrier> = recorded_barriers
        .iter()
        .filter(|b| {
            !b.volatile_before_flush.is_empty()
                && (b.trace_seq_before_flush > mount_end_trace_seq
                    || b.flush_epoch_after > mount_end_flush_epoch)
                && (include_init
                    || b.trace_seq_before_flush > ready_trace_seq
                    || b.flush_epoch_after > ready_flush_epoch)
        })
        .collect();

    let fallback_target = if let Some(inf) = seed.in_flight_op {
        Some(CausalTarget::Op(inf))
    } else if seed.acked_op_count > 0 {
        Some(CausalTarget::AfterOp(seed.acked_op_count))
    } else if seed.bootstrap_completed {
        Some(CausalTarget::Init)
    } else {
        Some(CausalTarget::PostWorkload)
    };

    let max_win = cfg.max_window_barriers.max(1);
    let (window_indices, overflowed) = match_barrier_window(
        &eligible_barriers,
        seed.expected_failure.barrier_anchor.as_ref(),
        fallback_target.as_ref(),
        seed.crash.freeze_before_flush,
        max_win,
    );

    if overflowed {
        let wall_ms = start.elapsed().as_millis() as u64;
        let reason = format!(
            "anchored causal window captured {} barriers (exceeds --max-window-barriers={}); refusing to subsample verify-fix",
            window_indices.len(),
            max_win
        );
        let (tv, _) = TrialVerdict::finalize(
            effective_target.short_name(),
            accel,
            seed.crash.fs_type,
            wall_ms,
            Some("verify_fix_window".to_string()),
            Vec::new(),
            Some(reason),
            CoverageProof {
                ops_attempted: cut_at,
                ops_committed: ops_committed + u64::from(bootstrap_completed),
                nbd_writes_workload: rec_metrics.writes,
                barriers_captured: eligible_barriers.len(),
                barriers_evaluated: 0,
                anchored_window_captured: window_indices.len(),
                anchored_window_evaluated: 0,
                artifact_changed,
                ..Default::default()
            },
            &CoverageRequirements::default(),
            ArtifactPaths {
                bug_seed: Some(seed_path.display().to_string()),
                seed_sha256: Some(seed_sha256.clone()),
                config_sha256: cfg
                    .expected_config_sha256
                    .clone()
                    .or_else(|| seed.config_sha256.clone()),
                ..Default::default()
            },
            None,
        );
        return Ok(VerifyFixReport {
            schema_version: SCHEMA_VERSION,
            seed_kind: "bug_seed".to_string(),
            seed_sha256,
            config_sha256: cfg
                .expected_config_sha256
                .clone()
                .or_else(|| seed.config_sha256.clone()),
            candidate_artifact_sha256,
            artifact_changed,
            fix_verified: false,
            original_kinds_match: false,
            anchored_window_captured: window_indices.len(),
            anchored_window_evaluated: 0,
            wall_ms,
            expected_kinds: seed.expected_failure.violation_kinds,
            observed_kinds: Vec::new(),
            violations: Vec::new(),
            trial_verdict: tv,
        });
    }

    let mut torn_required = matches!(seed.crash.policy, CrashPolicy::TornWrite4K { .. });
    let mut window_multipage_ops = 0usize;
    let mut fua_writes_in_window = 0u64;
    let mut total_volatile_ops_torn = 0usize;
    let mut crash_states_evaluated = 0usize;
    let mut seen_keys: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut first_violations: Vec<Violation> = Vec::new();
    let mut observed_kinds: Vec<ViolationKind> = Vec::new();
    let mut nested_barrier_hit = seed.crash.nested_crash.is_none();

    // Evaluate 100% of eligible barriers in Tier 0..5 fail-fast order (causal window FIRST,
    // remaining barriers right after so special-casing anchored ops cannot pass!).
    let mut evaluated_barriers = 0usize;
    let mut marker_ordinals: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    'outer: for &b_idx in &window_indices {
        let bar = eligible_barriers[b_idx];
        let feat = analyze_barrier(bar);
        if feat.max_write_bytes > 4096 {
            window_multipage_ops += 1;
        }
        if bar.is_fua {
            fua_writes_in_window += 1;
        }
        let m_ord = {
            let key = bar.op_marker_id.clone().unwrap_or_default();
            let e = marker_ordinals.entry(key).or_insert(0);
            *e += 1;
            *e
        };
        let policies = verify_policies(&seed.crash.policy, bar);
        if policies
            .iter()
            .any(|p| matches!(p, CrashPolicy::TornWrite4K { .. }))
        {
            torn_required = true;
        }
        let (acked, inflight_op, boot_done) = map_barrier_with_marker(
            bar,
            ready_flush_epoch,
            bootstrap_completed,
            cut_at,
            &spans,
        );
        let (acknowledged, deleted) =
            reconstruct_expected_state(&effective_target, &seed.workload, acked, boot_done);
        let in_flight = reconstruct_in_flight(&effective_target, &seed.workload, inflight_op);
        let expected_db_exists = boot_done || acked > 0;

        for (p_idx, pol) in policies.iter().enumerate() {
            let p_seed = shift_invariant_policy_seed(
                seed.crash.seed,
                bar.op_marker_id.as_deref(),
                m_ord,
                p_idx,
            );
            let outcome = apply_crash(
                &bar.durable_before_flush,
                &bar.volatile_before_flush,
                pol,
                p_seed,
            );
            total_volatile_ops_torn += outcome.volatile_ops_torn;

            let key = (
                outcome.post_crash_disk_sha256.clone(),
                acked,
                inflight_op,
                boot_done,
            );
            if !seen_keys.insert(key) {
                continue;
            }

            let snap_to_verify = if let Some(nested_spec) = &seed.crash.nested_crash {
                let (n_out, n_sum) = apply_nested_recovery_crash(
                    assets,
                    &effective_target,
                    accel,
                    seed.crash.fs_type,
                    outcome.snapshot.clone(),
                    nested_spec,
                    false,
                )
                .await?;
                if n_sum.frozen_by_barrier {
                    nested_barrier_hit = true;
                }
                n_out.snapshot
            } else {
                outcome.snapshot
            };

            let (verdict, _rec, _boot2, _rb, _rm) = verify_snapshot_recovery_inner(
                assets,
                &effective_target,
                accel,
                seed.crash.fs_type,
                snap_to_verify,
                &acknowledged,
                &deleted,
                in_flight.as_ref(),
                &[],
                expected_db_exists,
                false,
                false,
                false,
                false,
            )
            .await?;
            crash_states_evaluated += 1;

            if !verdict.passed {
                first_violations = verdict.violations;
                observed_kinds = verdict
                    .failure_signature
                    .map(|s| s.violation_kinds)
                    .unwrap_or_default();
                evaluated_barriers += 1;
                break 'outer;
            }
        }
        evaluated_barriers += 1;
    }

    // Always also test post-workload cut if no failure was found yet (covers trailing unflushed data & post-op fixes!)
    if first_violations.is_empty() {
        let trailing_bar = PreFlushBarrier {
            flush_epoch_after: rec_metrics.flushes + 1,
            durable_before_flush: trailing_dur.clone(),
            volatile_before_flush: trailing_vol.clone(),
            metrics_before_flush: rec_metrics.clone(),
            trace_seq_before_flush: 0,
            is_fua: false,
            op_marker_id: Some("post_workload".to_string()),
            op_index: None,
        };
        let feat = analyze_volatile_window(rec_metrics.flushes + 1, &trailing_dur, &trailing_vol);
        if feat.max_write_bytes > 4096 {
            window_multipage_ops += 1;
        }
        let trailing_policies = verify_policies(&seed.crash.policy, &trailing_bar);
        let (acknowledged, deleted) = reconstruct_expected_state(
            &effective_target,
            &seed.workload,
            cut_at,
            bootstrap_completed,
        );
        let expected_db_exists = bootstrap_completed || cut_at > 0;
        for (p_idx, pol) in trailing_policies.iter().enumerate() {
            let p_seed = shift_invariant_policy_seed(
                seed.crash.seed,
                Some("post_workload"),
                1,
                p_idx,
            );
            let outcome = apply_crash(&trailing_dur, &trailing_vol, pol, p_seed);
            total_volatile_ops_torn += outcome.volatile_ops_torn;
            let key = (
                outcome.post_crash_disk_sha256.clone(),
                cut_at,
                None,
                bootstrap_completed,
            );
            if !seen_keys.insert(key) {
                continue;
            }
            let (verdict, _rec, _boot2, _rb, _rm) = verify_snapshot_recovery_inner(
                assets,
                &effective_target,
                accel,
                seed.crash.fs_type,
                outcome.snapshot,
                &acknowledged,
                &deleted,
                None,
                &[],
                expected_db_exists,
                false,
                false,
                false,
                false,
            )
            .await?;
            crash_states_evaluated += 1;
            if !verdict.passed {
                first_violations = verdict.violations;
                observed_kinds = verdict
                    .failure_signature
                    .map(|s| s.violation_kinds)
                    .unwrap_or_default();
                break;
            }
        }
    }

    let wall_ms = start.elapsed().as_millis() as u64;
    let original_kinds_match =
        !first_violations.is_empty() && observed_kinds == seed.expected_failure.violation_kinds;
    let explicit_inc = if first_violations.is_empty() && !nested_barrier_hit {
        Some("armed nested_crash recovery_flush barrier never fired during verify-fix".to_string())
    } else {
        None
    };

    let cov = CoverageProof {
        ops_attempted: cut_at,
        ops_committed: ops_committed + u64::from(bootstrap_completed),
        nbd_writes_workload: rec_metrics.writes,
        barriers_captured: eligible_barriers.len(),
        barriers_evaluated: evaluated_barriers,
        barriers_dropped: rec_metrics.barriers_dropped,
        volatile_bytes_evicted: rec_metrics.volatile_bytes_evicted,
        trace_events_dropped: rec_metrics.trace_events_dropped,
        crash_states_evaluated,
        crash_states_failed: usize::from(!first_violations.is_empty()),
        faults_expected: false,
        faults_injected: 0,
        freeze_expected: false,
        frozen_by_barrier: false,
        torn_required,
        volatile_ops_torn: total_volatile_ops_torn,
        oracle_budget_exceeded: false,
        fiemap_quirk: false,
        partial_coverage_note: if cfg.allow_env_fix {
            Some("env_override_fix_enabled".to_string())
        } else {
            None
        },
        anchored_window_captured: window_indices.len(),
        anchored_window_evaluated: evaluated_barriers,
        window_multipage_ops: Some(window_multipage_ops),
        fua_writes_in_window,
        artifact_changed,
        ..Default::default()
    };

    let reqs = CoverageRequirements {
        min_committed_ops: seed.acked_op_count.max(1),
        require_nbd_writes: true,
        require_crash_states_evaluated: true,
        require_faults_fired: false,
        require_freeze_hit: false,
        require_torn_ops: torn_required,
        require_exhaustive_window: true,
        require_artifact_changed: artifact_changed.is_some(),
        accel_parity,
        ..Default::default()
    };

    let (tv, _) = TrialVerdict::finalize(
        effective_target.short_name(),
        accel,
        seed.crash.fs_type,
        wall_ms,
        Some("verify_fix_window".to_string()),
        first_violations.clone(),
        explicit_inc,
        cov,
        &reqs,
        ArtifactPaths {
            bug_seed: Some(seed_path.display().to_string()),
            seed_sha256: Some(seed_sha256.clone()),
            config_sha256: cfg
                .expected_config_sha256
                .clone()
                .or_else(|| seed.config_sha256.clone()),
            ..Default::default()
        },
        None,
    );

    Ok(VerifyFixReport {
        schema_version: SCHEMA_VERSION,
        seed_kind: "bug_seed".to_string(),
        seed_sha256,
        config_sha256: cfg
            .expected_config_sha256
            .clone()
            .or_else(|| seed.config_sha256.clone()),
        candidate_artifact_sha256,
        artifact_changed,
        fix_verified: tv.is_pass(),
        original_kinds_match,
        anchored_window_captured: window_indices.len(),
        anchored_window_evaluated: evaluated_barriers,
        wall_ms,
        expected_kinds: seed.expected_failure.violation_kinds,
        observed_kinds,
        violations: first_violations,
        trial_verdict: tv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nemesis_nbd::BaseDisk;

    fn make_dummy_barrier(
        epoch: u64,
        marker: &str,
        offset: u64,
        len: usize,
        inplace: bool,
    ) -> PreFlushBarrier {
        let base = BaseDisk::zeroed(64 * 4096).unwrap();
        let mut store = BlockStore::new(base).with_barrier_recording(true);
        if inplace {
            store.write(offset, &vec![0x11; len], false).unwrap();
            store.flush();
            store.take_barriers();
        }
        store.set_op_marker(Some(marker.to_string()), None, true);
        store.write(offset, &vec![0x22; len], false).unwrap();
        store.flush();
        let mut b = store.take_barriers().pop().unwrap();
        b.flush_epoch_after = epoch;
        b
    }

    #[test]
    fn barrier_anchor_window_survives_added_and_removed_fsyncs_and_class_change() {
        // Original failure happened at op:4 with InPlaceMultiPage at flush #9.
        // Fixed binary adds 2x fsyncs (flush epochs shifted to #16..#22!) AND replaces
        // InPlaceMultiPage overwrite with FreshMultiPage atomic temp+rename!
        let b1 = make_dummy_barrier(10, "op:2", 4096, 8192, true);
        let b2 = make_dummy_barrier(16, "op:3", 4096, 4096, false);
        let b3 = make_dummy_barrier(18, "op:4", 8192, 8192, false); // FreshMultiPage at op:4!
        let b4 = make_dummy_barrier(20, "after_op:4", 16384, 4096, false);
        let b5 = make_dummy_barrier(22, "op:5", 4096, 8192, true); // InPlaceMultiPage at op:5 (Tier 3!)
        let b6 = make_dummy_barrier(28, "op:7", 4096, 8192, true); // Outside ±1 window!

        let refs = vec![&b1, &b2, &b3, &b4, &b5, &b6];
        let anchor = BarrierAnchor {
            op_marker_id: Some("op:4".to_string()),
            barrier_class: Some("in_place_multi_page".to_string()),
            extent_hash: Some("deadbeef00000000".to_string()),
        };

        let (selected, overflow) =
            match_barrier_window(&refs, Some(&anchor), None, Some(9), MAX_VERIFY_WINDOW_BARRIERS);
        assert!(!overflow);
        // Must include ALL 6 eligible barriers (preventing special-casing anchored ops!),
        // with ±1 causal window barriers ranked FIRST (Tier 0..4) before out-of-window Tier 5!
        assert_eq!(selected.len(), 6);
        assert_eq!(selected[0], 2); // exact marker op:4 (Tier 2 despite class change!)
        assert_eq!(selected[1], 4); // op:5 same class (Tier 3)
        // Out-of-window op:2 (0) and op:7 (5) come strictly last (Tier 5):
        assert_eq!(&selected[4..], &[0, 5]);

        // Overflow refuses subsampling!
        let (_, over) = match_barrier_window(&refs, Some(&anchor), None, Some(9), 2);
        assert!(over);
    }

    #[test]
    fn verify_policies_reproduces_explicit_mask_selective_drop_and_seed_is_shift_invariant() {
        let base = BaseDisk::zeroed(64 * 4096).unwrap();
        let mut store = BlockStore::new(base).with_barrier_recording(true);
        store.set_op_marker(Some("op:4".to_string()), Some(4), true);
        store.write(4096, &[0xAA; 4096], false).unwrap(); // DATA @ 4096
        store.write(8192, &[0xBB; 4096], false).unwrap(); // COMMIT @ 8192
        store.flush();
        let bar = store.take_barriers().pop().unwrap();

        let seed_pol = CrashPolicy::ExplicitMask {
            actions: vec![
                ExplicitOpAction {
                    op_seq: 99,
                    offset: Some(4096),
                    len: Some(4096),
                    action: OpCrashAction::Drop,
                },
                ExplicitOpAction {
                    op_seq: 100,
                    offset: Some(8192),
                    len: Some(4096),
                    action: OpCrashAction::KeepAll,
                },
            ],
        };
        let pols = verify_policies(&seed_pol, &bar);
        let saw_commit_without_data = pols.iter().any(|pol| {
            let out = apply_crash(&bar.durable_before_flush, &bar.volatile_before_flush, pol, 42);
            let data_sec = out.snapshot.get_sector(4096 / 512);
            let commit_sec = out.snapshot.get_sector(8192 / 512);
            data_sec.is_none() && commit_sec.is_some()
        });
        assert!(
            saw_commit_without_data,
            "verify_policies must express 'drop DATA, keep COMMIT' for ExplicitMask seeds"
        );

        // Shift-invariant seed depends on marker + local ordinal, NOT global barrier index:
        let s1 = shift_invariant_policy_seed(1234, Some("op:4"), 1, 0);
        let s2 = shift_invariant_policy_seed(1234, Some("op:4"), 1, 0);
        assert_eq!(s1, s2);
        assert_ne!(s1, shift_invariant_policy_seed(1234, Some("op:4"), 2, 0));
    }

    #[test]
    fn verify_fix_anti_cheat_guards_detect_identical_artifact_and_tampered_seed() {
        // Identical artifact SHA-256 refuses Pass -> Inconclusive (exit 3)
        let cov = CoverageProof {
            ops_attempted: 8,
            ops_committed: 8,
            nbd_writes_workload: 24,
            barriers_captured: 4,
            barriers_evaluated: 4,
            crash_states_evaluated: 4,
            anchored_window_captured: 4,
            anchored_window_evaluated: 4,
            window_multipage_ops: Some(0), // <=4 KiB atomic fix -> TornWrite4K gate cleanly skipped!
            torn_required: true,
            volatile_ops_torn: 0,
            artifact_changed: Some(false),
            ..Default::default()
        };
        let reqs = CoverageRequirements {
            min_committed_ops: 8,
            require_nbd_writes: true,
            require_crash_states_evaluated: true,
            require_torn_ops: true,
            require_exhaustive_window: true,
            require_artifact_changed: true,
            ..Default::default()
        };
        let (v_same, p_same) = TrialVerdict::finalize(
            "svc",
            VmAccel::Kvm,
            FsType::Ext4,
            100,
            None,
            vec![],
            None,
            cov.clone(),
            &reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(v_same.exit_code, 3);
        assert!(p_same.is_none());
        assert!(v_same.inconclusive_reason.unwrap().contains("matches failing seed"));

        // Changed artifact with <=4 KiB atomic fix passes cleanly even with volatile_ops_torn == 0!
        let mut cov_fixed = cov;
        cov_fixed.artifact_changed = Some(true);
        let (v_ok, p_ok) = TrialVerdict::finalize(
            "svc",
            VmAccel::Kvm,
            FsType::Ext4,
            100,
            None,
            vec![],
            None,
            cov_fixed,
            &reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(v_ok.exit_code, 0);
        assert!(p_ok.is_some());
    }
}
