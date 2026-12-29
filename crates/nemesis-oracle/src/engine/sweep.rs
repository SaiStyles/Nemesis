use super::*;

#[derive(Debug, Clone)]
pub struct SweepConfig {
    pub target: TargetSpec,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub workload: WorkloadSpec,
    pub base_seed: u64,
    /// Number of crash policies branched per captured NBD_CMD_FLUSH barrier (default 3).
    pub branches_per_barrier: usize,
    /// Also test flush barriers during init/bootstrap (before workload op #1).
    pub include_init_barriers: bool,
    /// Enable recursive NBD-Barrier CoW branching for Nested Crashes During Recovery (Crash #2).
    pub nested_crash: bool,
    /// Maximum recovery barriers branched per single-crash snapshot when `nested_crash` is true.
    pub max_nested_barriers_per_cut: usize,
    /// Run CHECKPOINT inside Recovery VM #1 (DuckDB) so nested crashes torture post-recovery checkpointing too.
    pub nested_recovery_checkpoint: bool,
    /// When true, restrict torn-write policies to strictly 4 KiB-page-atomic `TornWrite4K` (zero 512B sector tearing).
    pub torn_4k_only: bool,
    /// Bounded parallel KVM recovery worker pool size (1 = sequential; 4..=6 recommended on 12-thread hosts).
    pub jobs: usize,
    pub stop_on_first_failure: bool,
    pub output_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpEpochSpan {
    pub(crate) op_idx: u64,
    pub(crate) start_epoch: u64,
    pub(crate) end_epoch: u64,
}

/// Marker-first barrier attribution (fixes FUA multi-page barriers that do not increment `flush_epoch`),
/// falling back cleanly to `map_barrier_to_workload_state` for legacy unmarked traces.
pub(crate) fn map_barrier_with_marker(
    barrier: &PreFlushBarrier,
    ready_flush_epoch: u64,
    has_bootstrap_durable: bool,
    cut_at: u64,
    spans: &[OpEpochSpan],
) -> (u64, Option<u64>, bool) {
    if let Some(marker) = &barrier.op_marker_id {
        match parse_op_marker_id(marker) {
            CausalTarget::Init => return (0, None, false),
            CausalTarget::Op(k) => return (k.saturating_sub(1), Some(k), has_bootstrap_durable),
            CausalTarget::AfterOp(k) => return (k, None, has_bootstrap_durable),
            CausalTarget::PostWorkload => return (cut_at, None, has_bootstrap_durable),
            _ => {}
        }
    }
    map_barrier_to_workload_state(
        barrier.flush_epoch_after,
        ready_flush_epoch,
        has_bootstrap_durable,
        spans,
    )
}

/// Pure, provably-sound mapping from a captured `PreFlushBarrier` (`flush_epoch_after = E`)
/// to `(acked_op_count, in_flight_op, bootstrap_completed)`.
pub(super) fn map_barrier_to_workload_state(
    flush_epoch_after: u64,
    ready_flush_epoch: u64,
    has_bootstrap_durable: bool,
    spans: &[OpEpochSpan],
) -> (u64, Option<u64>, bool) {
    if flush_epoch_after <= ready_flush_epoch {
        return (0, None, false);
    }
    let acked = spans
        .iter()
        .filter(|s| s.end_epoch < flush_epoch_after)
        .map(|s| s.op_idx)
        .max()
        .unwrap_or(0);
    let in_flight = spans
        .iter()
        .find(|s| s.start_epoch < flush_epoch_after && flush_epoch_after <= s.end_epoch)
        .map(|s| s.op_idx);
    (acked, in_flight, has_bootstrap_durable)
}

pub(super) fn select_evenly_spaced_indices(len: usize, max_count: usize) -> Vec<usize> {
    if max_count == 0 || len == 0 {
        return Vec::new();
    }
    if len <= max_count {
        return (0..len).collect();
    }
    if max_count == 1 {
        return vec![len - 1];
    }
    let mut out = Vec::with_capacity(max_count);
    for i in 0..max_count {
        let idx = i * (len - 1) / (max_count - 1);
        if out.last().copied() != Some(idx) {
            out.push(idx);
        }
    }
    out
}

pub(super) fn pick_sweep_policy(
    rng: &mut ChaCha8Rng,
    branch_idx: usize,
    torn_4k_only: bool,
) -> (String, CrashPolicy) {
    if torn_4k_only {
        match branch_idx % 4 {
            0 => ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed),
            1 => {
                let kp = rng.gen_range(50..=100);
                let tp = rng.gen_range(50..=100);
                (
                    "torn_write_4k".to_string(),
                    CrashPolicy::TornWrite4K {
                        keep_prob_pct: kp,
                        tear_prob_pct: tp,
                        pattern: Tear4kPattern::Random,
                    },
                )
            }
            2 => {
                let p = rng.gen_range(20..=80);
                (
                    "reorder_subset".to_string(),
                    CrashPolicy::ReorderSubset { keep_prob_pct: p },
                )
            }
            _ => {
                let frac = rng.gen_range(15..=85);
                (
                    "prefix_cut".to_string(),
                    CrashPolicy::PrefixCut {
                        keep_fraction_pct: frac,
                    },
                )
            }
        }
    } else {
        match branch_idx % 5 {
            0 => ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed),
            1 => {
                let kp = rng.gen_range(50..=100);
                let tp = rng.gen_range(50..=100);
                (
                    "torn_write_4k".to_string(),
                    CrashPolicy::TornWrite4K {
                        keep_prob_pct: kp,
                        tear_prob_pct: tp,
                        pattern: Tear4kPattern::Random,
                    },
                )
            }
            2 => {
                let kp = rng.gen_range(35..=85);
                let tp = rng.gen_range(35..=85);
                (
                    "torn_write".to_string(),
                    CrashPolicy::TornWrite {
                        keep_prob_pct: kp,
                        tear_prob_pct: tp,
                    },
                )
            }
            3 => {
                let p = rng.gen_range(20..=80);
                (
                    "reorder_subset".to_string(),
                    CrashPolicy::ReorderSubset { keep_prob_pct: p },
                )
            }
            _ => {
                let frac = rng.gen_range(15..=85);
                (
                    "prefix_cut".to_string(),
                    CrashPolicy::PrefixCut {
                        keep_fraction_pct: frac,
                    },
                )
            }
        }
    }
}

pub(super) struct BarrierCutPoint {
    pub(super) freeze_before_flush: Option<u64>,
    pub(super) frozen_by_barrier: bool,
    pub(super) durable: DurableSnapshot,
    pub(super) volatile: Vec<VolatileOp>,
    pub(super) metrics: StoreMetrics,
    pub(super) trace_seq_cut: u64,
    pub(super) acked_op_count: u64,
    pub(super) in_flight_op: Option<u64>,
    pub(super) bootstrap_completed: bool,
    pub(super) op_marker_id: Option<String>,
}

pub(super) fn truncate_trace_at_seq(base_trace: &[TraceRecord], max_seq: u64) -> Vec<TraceRecord> {
    base_trace
        .iter()
        .filter(|rec| match rec {
            TraceRecord::Header { .. }
            | TraceRecord::OpMarker { .. }
            | TraceRecord::FiemapForensics { .. } => true,
            TraceRecord::TargetReady { nbd_trace_seq, .. }
            | TraceRecord::WorkloadAck { nbd_trace_seq, .. }
            | TraceRecord::Writeback { nbd_trace_seq, .. }
            | TraceRecord::FillDisk { nbd_trace_seq, .. }
            | TraceRecord::ReleaseDisk { nbd_trace_seq, .. } => *nbd_trace_seq <= max_seq,
            TraceRecord::NbdEvent { event } => event.seq <= max_seq,
            TraceRecord::PowerCut { .. }
            | TraceRecord::NestedPowerCut { .. }
            | TraceRecord::OracleResult { .. } => false,
        })
        .cloned()
        .collect()
}

/// Week-2 Flagship Engine: **NBD-Barrier CoW Branching + Recursive Nested Recovery Crash Sweep**.
///
/// 1. Executes ONE clean live workload VM with `BlockStore::with_barrier_recording(true)`,
///    capturing exact pre-flush durable+volatile snapshots right before EVERY `NBD_CMD_FLUSH`
///    (plus any trailing unflushed writes right after workload + writeback).
/// 2. Branches multiple crash-amnesia policies (`DropAllUnflushed`, `TornWrite`, `ReorderSubset`,
///    `PrefixCut`) in 0 ms via in-memory CoW, deduplicating by `post_crash_disk_sha256`.
/// 3. When `cfg.nested_crash` is enabled, records EVERY `NBD_CMD_FLUSH` emitted during Recovery VM #1
///    (ext4 journal replay, WAL replay, post-recovery CHECKPOINT) and CoW-branches Crash #2 right
///    before those recovery barriers, verifying Final VM #2 against the original invariant!
pub async fn run_barrier_sweep(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    cfg: SweepConfig,
) -> Result<(SweepSummary, Option<TrialArtifacts>)> {
    validate_target_assets(assets, &cfg.target)?;
    validate_workload_spec(&cfg.workload)?;
    if cfg.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let sweep_start = Instant::now();
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.base_seed);
    let tmp = TempDirGuard::new("sweep")?;
    let nbd_sock = tmp.path().join("nbd-sweep.sock");

    let mut base_trace = Vec::new();
    base_trace.push(TraceRecord::Header {
        schema_version: SCHEMA_VERSION,
        target: cfg.target.clone(),
        workload: cfg.workload.clone(),
        crash: CrashSpec {
            seed: cfg.base_seed,
            policy: CrashPolicy::DropAllUnflushed,
            accel: cfg.accel,
            freeze_before_flush: None,
            fault_schedule: None,
            nested_crash: None,
            fill_disk_after_op: None,
            fill_disk_leave_bytes: None,
            release_disk_before_crash: false,
            fs_type: cfg.fs_type,
            continue_after_fault: false,
            clock_step_ms: None,
            vm_pause_ms: None,
        },
        base_disk_sha256: base_disk.sha256().to_string(),
    });

    // Stage 1: Single recording run with NBD pre-flush barrier recording enabled
    // Defer barrier snapshot cloning until after TargetReady unless init barriers are requested
    // (avoids cloning multi-MB durable snapshots during initdb/bootstrap flushes).
    let store = BlockStore::new(base_disk.clone()).with_barrier_recording(cfg.include_init_barriers);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;
    let mut last_trace_len = 0usize;

    let vm_cfg = make_vm_config(
        assets,
        &cfg.target,
        nbd_sock,
        tmp.path(),
        cfg.accel,
        cfg.fs_type,
        true,
    );
    let mut vm = match RunningVm::boot(vm_cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };
    let recording_boot_ms = vm.boot_wall_ms();
    let guest_wc = vm.ready_info().write_cache.clone();
    let guest_sv = vm.ready_info().sqlite_version.clone();
    let guest_dv = vm.ready_info().duckdb_version.clone();

    let (mount_end_flush_epoch, mount_end_trace_seq) =
        nbd.with_store(|st| (st.flush_epoch(), st.trace_seq()));
    let ops = generate_workload_ops(&cfg.workload);
    let cut_at = cfg.workload.crash_after_op.min(ops.len() as u64);
    let mut bootstrap_completed = false;
    let mut ready_flush_epoch = 0u64;
    let mut ready_trace_seq = 0u64;
    let mut spans = Vec::with_capacity(cut_at as usize);

    let record_res: Result<()> = async {
        emit_op_marker(
            &mut vm,
            &nbd,
            &mut base_trace,
            "init",
            None,
            MarkerFence::QuiesceInflight,
        )
        .await;
        match &cfg.target {
            TargetSpec::Kv { .. } => {
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::SqliteWal {
                db,
                synchronous,
                wal_autocheckpoint,
                bootstrap_durable,
                ..
            } => {
                vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable)
                    .await
                    .context("sweep sqlite_open failed")?;
                bootstrap_completed = *bootstrap_durable;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::DuckdbWal {
                db,
                fsync_mode,
                wal_autocheckpoint_entries,
                bootstrap_durable,
                ..
            } => {
                vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable)
                    .await
                    .context("sweep duckdb_open failed")?;
                bootstrap_completed = *bootstrap_durable;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
            TargetSpec::GenericPack {
                adapter,
                config_json,
                ..
            } => {
                vm.pack_open(adapter, config_json)
                    .await
                    .context("sweep pack_open failed")?;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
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
                &mut base_trace,
                &format!("op:{op_idx}"),
                Some(op_idx),
                MarkerFence::QuiesceInflight,
            )
            .await;
            let start_epoch = nbd.with_store(|st| st.flush_epoch());
            let delete_key = delete_target_for_op(op_idx, &cfg.target);

            match &cfg.target {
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
                    vm.duckdb_put(op_idx, k, v, delete_key, do_ckpt)
                        .await?;
                }
                TargetSpec::GenericPack { .. } => {
                    vm.pack_step(op_idx, k, v, delete_key).await?;
                }
            }

            emit_op_marker(
                &mut vm,
                &nbd,
                &mut base_trace,
                &format!("after_op:{op_idx}"),
                Some(op_idx),
                MarkerFence::QuiesceInflight,
            )
            .await;
            let (nbd_trace_seq, nbd_op_seq, end_epoch, nbd_pending_volatile) =
                drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
            spans.push(OpEpochSpan {
                op_idx,
                start_epoch,
                end_epoch,
            });
            base_trace.push(TraceRecord::WorkloadAck {
                op_index: op_idx,
                key: k.clone(),
                value_len: v.len(),
                nbd_trace_seq,
                nbd_op_seq,
                nbd_flush_epoch: end_epoch,
                nbd_pending_volatile,
            });
        }

        emit_op_marker(
            &mut vm,
            &nbd,
            &mut base_trace,
            "post_workload",
            None,
            MarkerFence::None,
        )
        .await;
        if cfg.workload.trigger_writeback {
            let (files_flushed, errors) = vm.trigger_writeback().await?;
            let (nbd_trace_seq, _, _, nbd_pending_volatile) =
                drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
            base_trace.push(TraceRecord::Writeback {
                files_flushed,
                errors,
                nbd_trace_seq,
                nbd_pending_volatile,
            });
        }
        Ok(())
    }
    .await;

    if let Err(e) = record_res {
        let _ = vm.kill_hard().await;
        let _ = nbd.shutdown().await;
        return Err(e);
    }

    // Snapshot barriers & trailing unflushed writes BEFORE clean shutdown/umount!
    let (
        recorded_barriers,
        trailing_durable,
        trailing_volatile,
        recording_metrics,
        trailing_trace_seq,
    ) = nbd.with_store_mut(|st| {
        (
            st.take_barriers(),
            st.durable_snapshot().clone(),
            st.volatile_ops().to_vec(),
            st.metrics(),
            st.trace_seq(),
        )
    });
    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    let barriers_captured = recorded_barriers.len();
    let recording_flushes = recording_metrics.flushes;

    // Stage 2: Assemble deterministic barrier cut points + trailing volatile cut
    let mut cuts: Vec<BarrierCutPoint> = Vec::new();
    for b in recorded_barriers {
        if b.volatile_before_flush.is_empty() {
            continue;
        }
        if b.trace_seq_before_flush <= mount_end_trace_seq
            && b.flush_epoch_after <= mount_end_flush_epoch
        {
            continue;
        }
        if !cfg.include_init_barriers
            && b.trace_seq_before_flush <= ready_trace_seq
            && b.flush_epoch_after <= ready_flush_epoch
        {
            continue;
        }
        let (acked_op_count, in_flight_op, boot_done) =
            map_barrier_with_marker(&b, ready_flush_epoch, bootstrap_completed, cut_at, &spans);
        cuts.push(BarrierCutPoint {
            freeze_before_flush: Some(b.flush_epoch_after),
            frozen_by_barrier: true,
            durable: b.durable_before_flush,
            volatile: b.volatile_before_flush,
            metrics: b.metrics_before_flush,
            trace_seq_cut: b.trace_seq_before_flush,
            acked_op_count,
            in_flight_op,
            bootstrap_completed: boot_done,
            op_marker_id: b.op_marker_id,
        });
    }

    // ALWAYS include the post-workload cut whenever any ops were acknowledged (or bootstrap ran),
    // even if `trailing_volatile` is empty (e.g., `--no-writeback` or target wrote to `:memory:`/`/tmp`!),
    // preventing silent 0/0 false-negative sweeps!
    let trailing_volatile_tested = !trailing_volatile.is_empty() || cut_at > 0 || bootstrap_completed;
    if trailing_volatile_tested {
        cuts.push(BarrierCutPoint {
            freeze_before_flush: None,
            frozen_by_barrier: false,
            durable: trailing_durable,
            volatile: trailing_volatile,
            metrics: recording_metrics.clone(),
            trace_seq_cut: trailing_trace_seq,
            acked_op_count: cut_at,
            in_flight_op: None,
            bootstrap_completed,
            op_marker_id: Some("post_workload".to_string()),
        });
    }

    let barriers_tested = cuts.iter().filter(|c| c.frozen_by_barrier).count();
    let branches = cfg.branches_per_barrier.max(1);
    let max_jobs = cfg.jobs.clamp(1, 16);

    // Key dedup on (post_crash_disk_sha256, acked_op_count, in_flight_op, bootstrap_completed)
    // so an earlier cut with a weaker durability oracle NEVER skips a later stricter cut!
    let mut seen_single_shas: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut seen_nested_shas: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut unique_crashed_disks_tested = 0usize;
    let mut nested_recovery_barriers_captured = 0usize;
    let mut nested_crashes_tested = 0usize;
    let mut passed_states = 0usize;
    let mut failed_states = 0usize;
    let mut deduped_snapshots_skipped = 0usize;
    let mut policy_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_failure: Option<TrialArtifacts> = None;
    let mut first_bug_seed_path: Option<String> = None;
    let mut seed_seq = 0u64;
    let effective_nested_ckpt = cfg.nested_recovery_checkpoint
        || matches!(
            cfg.target,
            TargetSpec::DuckdbWal {
                verify_checkpoint: true,
                ..
            }
        );

    struct PlannedSingleTask {
        task_idx: usize,
        cut_idx: usize,
        pname: String,
        policy: CrashPolicy,
        crash_seed: u64,
        outcome: CrashOutcome,
        acknowledged: BTreeMap<String, String>,
        deleted: BTreeSet<String>,
        in_flight: Option<InFlightTx>,
        expected_db_exists: bool,
    }

    // Stage 3a: Pre-plan ALL unique single-crash recovery tasks sequentially so RNG & dedup are
    // 100% deterministic regardless of `--jobs` concurrency!
    let mut single_tasks: Vec<PlannedSingleTask> = Vec::new();
    for (cut_idx, cut) in cuts.iter().enumerate() {
        let (acknowledged, deleted) = reconstruct_expected_state(
            &cfg.target,
            &cfg.workload,
            cut.acked_op_count,
            cut.bootstrap_completed,
        );
        let in_flight = reconstruct_in_flight(&cfg.target, &cfg.workload, cut.in_flight_op);
        let expected_db_exists = cut.bootstrap_completed || cut.acked_op_count > 0;

        let cut_branches = if cut.volatile.is_empty() { 1 } else { branches };
        for b_idx in 0..cut_branches {
            seed_seq += 1;
            let (pname, policy) = if cut.volatile.is_empty() {
                ("drop_all_unflushed".to_string(), CrashPolicy::DropAllUnflushed)
            } else {
                pick_sweep_policy(&mut rng, b_idx, cfg.torn_4k_only)
            };
            let crash_seed = cfg.base_seed.wrapping_add(seed_seq * 104729 + 17);
            let outcome = apply_crash(&cut.durable, &cut.volatile, &policy, crash_seed);

            let single_key = (
                outcome.post_crash_disk_sha256.clone(),
                cut.acked_op_count,
                cut.in_flight_op,
                cut.bootstrap_completed,
            );
            if !seen_single_shas.insert(single_key) {
                deduped_snapshots_skipped += 1;
                continue;
            }
            let task_idx = single_tasks.len();
            single_tasks.push(PlannedSingleTask {
                task_idx,
                cut_idx,
                pname,
                policy,
                crash_seed,
                outcome,
                acknowledged: acknowledged.clone(),
                deleted: deleted.clone(),
                in_flight: in_flight.clone(),
                expected_db_exists,
            });
        }
    }

    // Stage 3b: Execute single-crash recovery VMs via bounded parallel KVM pool (Semaphore(max_jobs))
    struct SingleOutcome {
        task_idx: usize,
        verdict: OracleVerdict,
        recovered: BTreeMap<String, String>,
        boot2_ms: u64,
        wall_ms: u64,
        rec_barriers: Vec<PreFlushBarrier>,
    }

    let sem = Arc::new(Semaphore::new(max_jobs));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut single_results: Vec<SingleOutcome> = Vec::with_capacity(single_tasks.len());

    if max_jobs == 1 {
        for task in &single_tasks {
            if cfg.stop_on_first_failure && stop_flag.load(Ordering::Relaxed) {
                break;
            }
            let v_start = Instant::now();
            let (verdict, recovered, boot2_ms, rec_barriers, _rec_metrics) =
                verify_snapshot_recovery_inner(
                    assets,
                    &cfg.target,
                    cfg.accel,
                    cfg.fs_type,
                    task.outcome.snapshot.clone(),
                    &task.acknowledged,
                    &task.deleted,
                    task.in_flight.as_ref(),
                    &[],
                    task.expected_db_exists,
                    cfg.nested_crash,
                    false,
                    cfg.nested_crash && cfg.nested_recovery_checkpoint,
                    false,
                )
                .await?;
            if !verdict.passed && cfg.stop_on_first_failure {
                stop_flag.store(true, Ordering::Relaxed);
            }
            single_results.push(SingleOutcome {
                task_idx: task.task_idx,
                verdict,
                recovered,
                boot2_ms,
                wall_ms: v_start.elapsed().as_millis() as u64,
                rec_barriers,
            });
        }
    } else {
        // Deterministic gap-free parallel pool: check `stop_flag` ONLY before spawning so
        // indices `0..m-1` always finish without gaps (`first_failure` and counts are bit-identical
        // to `--jobs 1`!), and always `join_set.shutdown().await` on error so zero VMs/tempdirs leak!
        let mut join_set: JoinSet<Result<SingleOutcome>> = JoinSet::new();
        let mut first_err: Option<anyhow::Error> = None;
        for task in &single_tasks {
            while let Some(res) = join_set.try_join_next() {
                match res {
                    Ok(Ok(out)) => single_results.push(out),
                    Ok(Err(e)) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(je) => {
                        if first_err.is_none() {
                            first_err = Some(anyhow::anyhow!("recovery worker panicked: {je}"));
                        }
                    }
                }
            }
            if first_err.is_some()
                || (cfg.stop_on_first_failure && stop_flag.load(Ordering::Relaxed))
            {
                break;
            }
            let permit = Arc::clone(&sem).acquire_owned().await?;
            if first_err.is_some()
                || (cfg.stop_on_first_failure && stop_flag.load(Ordering::Relaxed))
            {
                drop(permit);
                break;
            }
            let assets_c = assets.clone();
            let target_c = cfg.target.clone();
            let accel = cfg.accel;
            let snap_c = task.outcome.snapshot.clone();
            let ack_c = task.acknowledged.clone();
            let del_c = task.deleted.clone();
            let inf_c = task.in_flight.clone();
            let exp_db = task.expected_db_exists;
            let record_b = cfg.nested_crash;
            let force_ckpt = cfg.nested_crash && cfg.nested_recovery_checkpoint;
            let stop_on_fail = cfg.stop_on_first_failure;
            let stop_c = Arc::clone(&stop_flag);
            let task_idx = task.task_idx;

                let fs_type = cfg.fs_type;
                join_set.spawn(async move {
                    let _permit = permit;
                    let v_start = Instant::now();
                    let (verdict, recovered, boot2_ms, rec_barriers, _rec_metrics) =
                        verify_snapshot_recovery_inner(
                            &assets_c,
                            &target_c,
                            accel,
                            fs_type,
                            snap_c,
                            &ack_c,
                            &del_c,
                            inf_c.as_ref(),
                            &[],
                            exp_db,
                            record_b,
                            false,
                            force_ckpt,
                            false,
                        )
                        .await?;
                if !verdict.passed && stop_on_fail {
                    stop_c.store(true, Ordering::Relaxed);
                }
                Ok(SingleOutcome {
                    task_idx,
                    verdict,
                    recovered,
                    boot2_ms,
                    wall_ms: v_start.elapsed().as_millis() as u64,
                    rec_barriers,
                })
            });
        }
        if let Some(err) = first_err {
            join_set.shutdown().await;
            return Err(err);
        }
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(out)) => single_results.push(out),
                Ok(Err(e)) => {
                    join_set.shutdown().await;
                    return Err(e);
                }
                Err(je) => {
                    join_set.shutdown().await;
                    return Err(anyhow::anyhow!("recovery worker panicked: {je}"));
                }
            }
        }
        single_results.sort_by_key(|r| r.task_idx);
    }

    // Process single-crash results in exact deterministic `task_idx` order and plan nested crash tasks
    struct PlannedNestedTask {
        nested_idx: usize,
        task_idx: usize,
        boot2_ms: u64,
        rb: PreFlushBarrier,
        n_pname: String,
        n_policy: CrashPolicy,
        n_seed: u64,
        n_outcome: CrashOutcome,
    }
    let mut nested_tasks: Vec<PlannedNestedTask> = Vec::new();

    for res in single_results {
        let task = &single_tasks[res.task_idx];
        let cut = &cuts[task.cut_idx];
        unique_crashed_disks_tested += 1;
        *policy_counts.entry(task.pname.clone()).or_default() += 1;

        if !res.verdict.passed {
            failed_states += 1;
            if first_failure.is_none() {
                let crash_spec = CrashSpec {
                    seed: task.crash_seed,
                    policy: task.policy.clone(),
                    accel: cfg.accel,
                    freeze_before_flush: cut.freeze_before_flush,
                    fault_schedule: None,
                    nested_crash: None,
                    fill_disk_after_op: None,
                    fill_disk_leave_bytes: None,
                    release_disk_before_crash: false,
                    fs_type: cfg.fs_type,
                    continue_after_fault: false,
                    clock_step_ms: None,
                    vm_pause_ms: None,
                };
                let cut_trace = truncate_trace_at_seq(&base_trace, cut.trace_seq_cut);
                let art = TrialArtifacts::assemble_from_outcome(
                    cfg.target.clone(),
                    cfg.workload.clone(),
                    crash_spec,
                    recording_boot_ms,
                    res.boot2_ms,
                    res.wall_ms,
                    guest_wc.clone(),
                    guest_sv.clone(),
                    guest_dv.clone(),
                    cut.metrics.clone(),
                    cut.durable.clone(),
                    cut.volatile.clone(),
                    task.outcome.clone(),
                    None,
                    task.acknowledged.clone(),
                    task.deleted.clone(),
                    task.in_flight.clone(),
                    cut.in_flight_op,
                    cut.acked_op_count,
                    cut.bootstrap_completed,
                    cut.frozen_by_barrier,
                    res.verdict,
                    res.recovered,
                    cut_trace,
                    None,
                    None,
                    cut.op_marker_id.clone(),
                )?;
                if let Some(out_dir) = &cfg.output_dir {
                    fs::create_dir_all(out_dir)?;
                    let sp = out_dir.join("bug.seed");
                    art.write_bug_seed(&sp, true)?;
                    art.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                    first_bug_seed_path = Some(sp.display().to_string());
                }
                first_failure = Some(art);
                if cfg.stop_on_first_failure {
                    break;
                }
            }
            continue;
        }

        passed_states += 1;

        if cfg.nested_crash {
            let non_empty_rec: Vec<&PreFlushBarrier> = res
                .rec_barriers
                .iter()
                .filter(|rb| !rb.volatile_before_flush.is_empty())
                .collect();
            nested_recovery_barriers_captured += non_empty_rec.len();

            let chosen_idxs =
                select_evenly_spaced_indices(non_empty_rec.len(), cfg.max_nested_barriers_per_cut);
            for (n_i, r_idx) in chosen_idxs.into_iter().enumerate() {
                let rb = non_empty_rec[r_idx].clone();
                seed_seq += 1;
                let (n_pname, n_policy) = pick_sweep_policy(&mut rng, n_i, cfg.torn_4k_only);
                let n_seed = cfg.base_seed.wrapping_add(seed_seq * 224737 + 31);
                let n_outcome = apply_crash(
                    &rb.durable_before_flush,
                    &rb.volatile_before_flush,
                    &n_policy,
                    n_seed,
                );
                let nested_key = (
                    n_outcome.post_crash_disk_sha256.clone(),
                    cut.acked_op_count,
                    cut.in_flight_op,
                    cut.bootstrap_completed,
                );
                if !seen_nested_shas.insert(nested_key) {
                    deduped_snapshots_skipped += 1;
                    continue;
                }
                let nested_idx = nested_tasks.len();
                nested_tasks.push(PlannedNestedTask {
                    nested_idx,
                    task_idx: res.task_idx,
                    boot2_ms: res.boot2_ms,
                    rb,
                    n_pname,
                    n_policy,
                    n_seed,
                    n_outcome,
                });
            }
        }
    }

    // Stage 3c: Execute Recursive Nested Recovery Verification VMs via the SAME bounded KVM pool!
    if !(cfg.stop_on_first_failure && first_failure.is_some()) && !nested_tasks.is_empty() {
        struct NestedOutcome {
            nested_idx: usize,
            verdict: OracleVerdict,
            recovered: BTreeMap<String, String>,
            boot3_ms: u64,
            wall_ms: u64,
        }

        let stop_nested = Arc::new(AtomicBool::new(false));
        let mut nested_results: Vec<NestedOutcome> = Vec::with_capacity(nested_tasks.len());

        if max_jobs == 1 {
            for nt in &nested_tasks {
                if cfg.stop_on_first_failure && stop_nested.load(Ordering::Relaxed) {
                    break;
                }
                let task = &single_tasks[nt.task_idx];
                let nv_start = Instant::now();
                let (verdict, recovered, boot3_ms) = verify_snapshot_recovery(
                    assets,
                    &cfg.target,
                    cfg.accel,
                    cfg.fs_type,
                    nt.n_outcome.snapshot.clone(),
                    &task.acknowledged,
                    &task.deleted,
                    task.in_flight.as_ref(),
                    task.expected_db_exists,
                )
                .await?;
                if !verdict.passed && cfg.stop_on_first_failure {
                    stop_nested.store(true, Ordering::Relaxed);
                }
                nested_results.push(NestedOutcome {
                    nested_idx: nt.nested_idx,
                    verdict,
                    recovered,
                    boot3_ms,
                    wall_ms: nv_start.elapsed().as_millis() as u64,
                });
            }
        } else {
            let mut join_set: JoinSet<Result<NestedOutcome>> = JoinSet::new();
            let mut first_err: Option<anyhow::Error> = None;
            for nt in &nested_tasks {
                while let Some(res) = join_set.try_join_next() {
                    match res {
                        Ok(Ok(out)) => nested_results.push(out),
                        Ok(Err(e)) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                        Err(je) => {
                            if first_err.is_none() {
                                first_err =
                                    Some(anyhow::anyhow!("nested recovery worker panicked: {je}"));
                            }
                        }
                    }
                }
                if first_err.is_some()
                    || (cfg.stop_on_first_failure && stop_nested.load(Ordering::Relaxed))
                {
                    break;
                }
                let permit = Arc::clone(&sem).acquire_owned().await?;
                if first_err.is_some()
                    || (cfg.stop_on_first_failure && stop_nested.load(Ordering::Relaxed))
                {
                    drop(permit);
                    break;
                }
                let task = &single_tasks[nt.task_idx];
                let assets_c = assets.clone();
                let target_c = cfg.target.clone();
                let accel = cfg.accel;
                let snap_c = nt.n_outcome.snapshot.clone();
                let ack_c = task.acknowledged.clone();
                let del_c = task.deleted.clone();
                let inf_c = task.in_flight.clone();
                let exp_db = task.expected_db_exists;
                let stop_on_fail = cfg.stop_on_first_failure;
                let stop_c = Arc::clone(&stop_nested);
                let nested_idx = nt.nested_idx;

                let fs_type = cfg.fs_type;
                join_set.spawn(async move {
                    let _permit = permit;
                    let nv_start = Instant::now();
                    let (verdict, recovered, boot3_ms) = verify_snapshot_recovery(
                        &assets_c,
                        &target_c,
                        accel,
                        fs_type,
                        snap_c,
                        &ack_c,
                        &del_c,
                        inf_c.as_ref(),
                        exp_db,
                    )
                    .await?;
                    if !verdict.passed && stop_on_fail {
                        stop_c.store(true, Ordering::Relaxed);
                    }
                    Ok(NestedOutcome {
                        nested_idx,
                        verdict,
                        recovered,
                        boot3_ms,
                        wall_ms: nv_start.elapsed().as_millis() as u64,
                    })
                });
            }
            if let Some(err) = first_err {
                join_set.shutdown().await;
                return Err(err);
            }
            while let Some(res) = join_set.join_next().await {
                match res {
                    Ok(Ok(out)) => nested_results.push(out),
                    Ok(Err(e)) => {
                        join_set.shutdown().await;
                        return Err(e);
                    }
                    Err(je) => {
                        join_set.shutdown().await;
                        return Err(anyhow::anyhow!("nested recovery worker panicked: {je}"));
                    }
                }
            }
            nested_results.sort_by_key(|r| r.nested_idx);
        }

        for nres in nested_results {
            let nt = &nested_tasks[nres.nested_idx];
            let task = &single_tasks[nt.task_idx];
            let cut = &cuts[task.cut_idx];
            nested_crashes_tested += 1;
            *policy_counts
                .entry(format!("nested:{}", nt.n_pname))
                .or_default() += 1;

            if nres.verdict.passed {
                passed_states += 1;
            } else {
                failed_states += 1;
                if first_failure.is_none() {
                    let nested_spec = NestedCrashSpec {
                        recovery_flush: nt.rb.flush_epoch_after,
                        policy: nt.n_policy.clone(),
                        seed: nt.n_seed,
                        run_recovery_checkpoint: effective_nested_ckpt,
                    };
                    let nested_sum = NestedCrashSummary {
                        recovery_flush_target: nt.rb.flush_epoch_after,
                        frozen_by_barrier: true,
                        recovery_boot_ms: nt.boot2_ms,
                        flushes_observed: nt.rb.metrics_before_flush.flushes,
                        volatile_ops_total: nt.n_outcome.volatile_ops_total,
                        volatile_ops_kept: nt.n_outcome.volatile_ops_kept,
                        volatile_ops_dropped: nt.n_outcome.volatile_ops_dropped,
                        volatile_ops_torn: nt.n_outcome.volatile_ops_torn,
                        post_nested_disk_sha256: nt.n_outcome.post_crash_disk_sha256.clone(),
                    };
                    let crash_spec = CrashSpec {
                        seed: task.crash_seed,
                        policy: task.policy.clone(),
                        accel: cfg.accel,
                        freeze_before_flush: cut.freeze_before_flush,
                        fault_schedule: None,
                        nested_crash: Some(nested_spec),
                        fill_disk_after_op: None,
                        fill_disk_leave_bytes: None,
                        release_disk_before_crash: false,
                        fs_type: cfg.fs_type,
                        continue_after_fault: false,
                        clock_step_ms: None,
                        vm_pause_ms: None,
                    };
                    let cut_trace = truncate_trace_at_seq(&base_trace, cut.trace_seq_cut);
                    let art = TrialArtifacts::assemble_from_outcome(
                        cfg.target.clone(),
                        cfg.workload.clone(),
                        crash_spec,
                        recording_boot_ms,
                        nres.boot3_ms,
                        nres.wall_ms,
                        guest_wc.clone(),
                        guest_sv.clone(),
                        guest_dv.clone(),
                        cut.metrics.clone(),
                        cut.durable.clone(),
                        cut.volatile.clone(),
                        task.outcome.clone(),
                        Some((nt.n_outcome.clone(), nested_sum)),
                        task.acknowledged.clone(),
                        task.deleted.clone(),
                        task.in_flight.clone(),
                        cut.in_flight_op,
                        cut.acked_op_count,
                        cut.bootstrap_completed,
                        cut.frozen_by_barrier,
                        nres.verdict,
                        nres.recovered,
                        cut_trace,
                        None,
                        None,
                        cut.op_marker_id.clone(),
                    )?;
                    if let Some(out_dir) = &cfg.output_dir {
                        fs::create_dir_all(out_dir)?;
                        let sp = out_dir.join("bug.seed");
                        art.write_bug_seed(&sp, true)?;
                        art.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                        first_bug_seed_path = Some(sp.display().to_string());
                    }
                    first_failure = Some(art);
                    if cfg.stop_on_first_failure {
                        break;
                    }
                }
            }
        }
    }

    if (cut_at > 0 || bootstrap_completed) && (passed_states + failed_states == 0) {
        bail!("barrier sweep evaluated 0 recovery states for a non-empty workload (cut_at={cut_at}, bootstrap_completed={bootstrap_completed})");
    }

    let sweep_wall_ms = sweep_start.elapsed().as_millis() as u64;
    let first_viols = first_failure
        .as_ref()
        .map(|a| a.report.verdict.violations.clone())
        .unwrap_or_default();
    let (sweep_verdict, _) = TrialVerdict::finalize(
        cfg.target.short_name(),
        cfg.accel,
        cfg.fs_type,
        sweep_wall_ms,
        Some("sweep".to_string()),
        first_viols,
        None,
        CoverageProof {
            ops_attempted: cfg.workload.crash_after_op,
            ops_committed: cut_at + u64::from(bootstrap_completed),
            nbd_writes_workload: recording_metrics.writes,
            barriers_captured,
            barriers_evaluated: barriers_tested,
            barriers_dropped: recording_metrics.barriers_dropped,
            volatile_bytes_evicted: recording_metrics.volatile_bytes_evicted,
            trace_events_dropped: recording_metrics.trace_events_dropped,
            crash_states_evaluated: passed_states + failed_states,
            crash_states_failed: failed_states,
            ..Default::default()
        },
        &CoverageRequirements {
            min_committed_ops: 1,
            require_nbd_writes: false,
            require_crash_states_evaluated: true,
            ..Default::default()
        },
        ArtifactPaths {
            bug_seed: first_bug_seed_path.clone(),
            ..Default::default()
        },
        None,
    );

    let summary = SweepSummary {
        schema_version: SCHEMA_VERSION,
        target: cfg.target,
        workload: cfg.workload,
        recording_boot_ms,
        recording_flushes,
        barriers_captured,
        barriers_tested,
        trailing_volatile_tested,
        unique_crashed_disks_tested,
        nested_recovery_barriers_captured,
        nested_crashes_tested,
        passed_states,
        failed_states,
        deduped_snapshots_skipped,
        policy_counts,
        total_wall_ms: sweep_wall_ms,
        first_bug_seed_path,
        trial_verdict: Some(sweep_verdict),
    };

    Ok((summary, first_failure))
}

