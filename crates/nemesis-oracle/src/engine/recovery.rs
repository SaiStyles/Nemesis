use super::*;

/// Boot a fresh recovery microVM on an arbitrary post-crash `DurableSnapshot` and evaluate oracles.
/// Snapshot sectors are normalized to `seq = 0` so rebooted ext4 journal replay writes always supersede crashed blocks.
#[allow(clippy::too_many_arguments)]
pub async fn verify_snapshot_recovery(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    fs_type: FsType,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    expected_db_exists: bool,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    verify_snapshot_recovery_with_fault_mode(
        assets,
        target,
        accel,
        fs_type,
        crashed_snapshot,
        acknowledged,
        deleted,
        in_flight,
        expected_db_exists,
        false,
    )
    .await
}

/// Same as `verify_snapshot_recovery`, but allows pre-existing filesystem superblock errors
/// persisted during a live NBD `EIO`/`ENOSPC` trial (while still failing on `remounted_ro`,
/// `shutdown`, or ANY *new* error count increase during recovery!).
#[allow(clippy::too_many_arguments)]
pub async fn verify_snapshot_recovery_with_ambiguous(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    fs_type: FsType,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    ambiguous_ops: &[InFlightTx],
    expected_db_exists: bool,
    allow_preexisting_fs_errors: bool,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    let (verdict, recovered, boot_ms, _barriers, _metrics) = verify_snapshot_recovery_inner(
        assets,
        target,
        accel,
        fs_type,
        crashed_snapshot,
        acknowledged,
        deleted,
        in_flight,
        ambiguous_ops,
        expected_db_exists,
        false,
        false,
        false,
        allow_preexisting_fs_errors,
    )
    .await?;
    Ok((verdict, recovered, boot_ms))
}

#[allow(clippy::too_many_arguments)]
pub async fn verify_snapshot_recovery_with_fault_mode(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    fs_type: FsType,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    expected_db_exists: bool,
    allow_preexisting_fs_errors: bool,
) -> Result<(OracleVerdict, BTreeMap<String, String>, u64)> {
    verify_snapshot_recovery_with_ambiguous(
        assets,
        target,
        accel,
        fs_type,
        crashed_snapshot,
        acknowledged,
        deleted,
        in_flight,
        &[],
        expected_db_exists,
        allow_preexisting_fs_errors,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_snapshot_recovery_inner(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    fs_type: FsType,
    crashed_snapshot: DurableSnapshot,
    acknowledged: &BTreeMap<String, String>,
    deleted: &BTreeSet<String>,
    in_flight: Option<&InFlightTx>,
    ambiguous_ops: &[InFlightTx],
    expected_db_exists: bool,
    record_barriers: bool,
    include_mount_barriers: bool,
    force_recovery_checkpoint: bool,
    allow_preexisting_fs_errors: bool,
) -> Result<(
    OracleVerdict,
    BTreeMap<String, String>,
    u64,
    Vec<PreFlushBarrier>,
    StoreMetrics,
)> {
    let tmp = TempDirGuard::new("recover")?;
    let nbd_sock = tmp.path().join("nbd-recover.sock");

    // Read superblock health directly from crashed disk BEFORE Recovery VM-2 mounts,
    // catching mount/journal-replay corruption even on live-EIO trials!
    let pre_mount_fs_errors = crashed_snapshot
        .read_fs_superblock_health()
        .map(|h| u64::from(h.error_count))
        .unwrap_or(0);

    let store = BlockStore::from_durable_snapshot(crashed_snapshot.normalize_for_reboot())
        .with_barrier_recording(record_barriers);
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default()).await?;

    let cfg = make_vm_config(assets, target, nbd_sock, tmp.path(), accel, fs_type, false);

    let mut vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };
    let boot_ms = vm.boot_wall_ms();
    let rec_mount_end_epoch = nbd.with_store(|st| st.flush_epoch());
    let ready = vm.ready_info().clone();
    let mount_ok = ready.mount_ok;
    let mount_err = ready.mount_err.clone();
    let boot_fs_health = ready.fs_health.clone();

    let allowed_baseline = if allow_preexisting_fs_errors {
        pre_mount_fs_errors
    } else {
        0
    };
    let boot_fs_degraded = check_post_fs_health(&boot_fs_health, allowed_baseline);

    let verify_res: Result<(bool, String, BTreeMap<String, String>)> = if !mount_ok {
        Ok((false, "mount_failed".to_string(), BTreeMap::new()))
    } else if let Some(msg) = boot_fs_degraded {
        Ok((false, format!("data fs degraded on boot: {msg}"), BTreeMap::new()))
    } else {
        async {
            match target {
                TargetSpec::Kv { .. } => {
                    let state = vm.kv_read_all().await?;
                    let mut diag = Vec::new();
                    if let Some(e) = &state.error {
                        diag.push(e.clone());
                    }
                    for cf in &state.corrupt_files {
                        diag.push(format!("{}: {}", cf.name, cf.reason));
                    }
                    if let Some(fs_msg) = check_post_fs_health(&state.fs_health, allowed_baseline) {
                        diag.push(fs_msg);
                    }
                    let ok = state.integrity_ok && diag.is_empty();
                    let out = if ok {
                        "ok".to_string()
                    } else {
                        diag.join("; ")
                    };
                    Ok((ok, out, state.entries))
                }
                TargetSpec::SqliteWal { db, .. } => {
                    let res = vm.sqlite_verify(db).await?;
                    let mut ok = res.integrity_ok && res.error.is_none();
                    let mut out = if let Some(err) = res.error {
                        err
                    } else {
                        res.integrity_output
                    };
                    if let Some(fs_msg) = check_post_fs_health(&res.fs_health, allowed_baseline) {
                        ok = false;
                        out = if out == "ok" || out.is_empty() {
                            fs_msg
                        } else {
                            format!("{out}; {fs_msg}")
                        };
                    }
                    if !res.db_exists && expected_db_exists {
                        ok = false;
                        out = format!("durable database `{db}` disappeared after power cut ({out})");
                    }
                    Ok((ok, out, res.entries))
                }
                TargetSpec::DuckdbWal {
                    db,
                    fsync_mode,
                    verify_checkpoint,
                    ..
                } => {
                    let run_ckpt = *verify_checkpoint || force_recovery_checkpoint;
                    let res = vm.duckdb_verify(db, run_ckpt, Some(fsync_mode)).await?;
                    let mut ok = res.integrity_ok && res.error.is_none();
                    let mut out = if let Some(err) = res.error {
                        err
                    } else {
                        res.integrity_output
                    };
                    if let Some(fs_msg) = check_post_fs_health(&res.fs_health, allowed_baseline) {
                        ok = false;
                        out = if out == "ok" || out.is_empty() {
                            fs_msg
                        } else {
                            format!("{out}; {fs_msg}")
                        };
                    }
                    if !res.db_exists && expected_db_exists {
                        ok = false;
                        out = format!(
                            "durable DuckDB database `{db}` disappeared after power cut ({out})"
                        );
                    }
                    Ok((ok, out, res.entries))
                }
                TargetSpec::GenericPack {
                    adapter,
                    config_json,
                    ..
                } => {
                    let res = vm.pack_verify(adapter, config_json).await?;
                    let mut ok = res.integrity_ok && res.error.is_none();
                    let mut out = if let Some(err) = res.error {
                        err
                    } else {
                        res.integrity_output
                    };
                    if let Some(fs_msg) = check_post_fs_health(&res.fs_health, allowed_baseline) {
                        ok = false;
                        out = if out == "ok" || out.is_empty() {
                            fs_msg
                        } else {
                            format!("{out}; {fs_msg}")
                        };
                    }
                    Ok((ok, out, res.entries))
                }
            }
        }
        .await
    };

    let (integrity_ok, integrity_output, recovered) = match verify_res {
        Ok(v) => v,
        Err(e) => {
            let _ = vm.kill_hard().await;
            let _ = nbd.shutdown().await;
            return Err(e);
        }
    };

    let (recorded_barriers, metrics) = nbd.with_store(|st| {
        let b = if record_barriers {
            st.barriers()
                .iter()
                .filter(|b| include_mount_barriers || b.flush_epoch_after > rec_mount_end_epoch)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        (b, st.metrics())
    });

    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    let verdict = evaluate_oracles_with_ambiguous(
        mount_ok,
        mount_err,
        integrity_ok,
        integrity_output,
        acknowledged,
        deleted,
        in_flight,
        ambiguous_ops,
        &recovered,
    );
    Ok((verdict, recovered, boot_ms, recorded_barriers, metrics))
}

/// Boot Recovery VM #1 on `snap1`, yank power (SIGKILL #2) right before `nested.recovery_flush`
/// (mid-fs-replay, mid-WAL-replay, or mid-recovery-CHECKPOINT), and apply Crash #2 amnesia -> `snap2`.
pub(crate) async fn apply_nested_recovery_crash(
    assets: &GuestAssets,
    target: &TargetSpec,
    accel: VmAccel,
    fs_type: FsType,
    snap1: DurableSnapshot,
    nested: &NestedCrashSpec,
    allow_preexisting_fs_errors: bool,
) -> Result<(CrashOutcome, NestedCrashSummary)> {
    let tmp = TempDirGuard::new("nested")?;
    let nbd_sock = tmp.path().join("nbd-nested.sock");

    let store = BlockStore::from_durable_snapshot(snap1.normalize_for_reboot());
    let nbd_opts = NbdServerOptions {
        export_name: "main".to_string(),
        freeze_before_flush: Some(nested.recovery_flush),
        fault_schedule: None,
    };
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, nbd_opts).await?;

    let cfg = make_vm_config(assets, target, nbd_sock, tmp.path(), accel, fs_type, false);
    let boot_start = Instant::now();
    let mut vm_opt = RunningVm::boot_cancellable(cfg, nbd.wait_until_frozen()).await?;
    let recovery_boot_ms = boot_start.elapsed().as_millis() as u64;

    if let Some(mut vm) = vm_opt.take() {
        let ready = vm.ready_info().clone();
        if ready.mount_ok
            && !ready.fs_health.remounted_ro
            && !ready.fs_health.fs_shutdown
            && (allow_preexisting_fs_errors || ready.fs_health.fs_errors_count == 0)
            && !nbd.is_frozen()
        {
            let rec_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = async {
                    match target {
                        TargetSpec::Kv { .. } => vm.kv_read_all().await.map(|_| ()),
                        TargetSpec::SqliteWal { db, .. } => vm.sqlite_verify(db).await.map(|_| ()),
                        TargetSpec::DuckdbWal {
                            db,
                            fsync_mode,
                            verify_checkpoint,
                            ..
                        } => {
                            let run_ckpt = *verify_checkpoint || nested.run_recovery_checkpoint;
                            vm.duckdb_verify(db, run_ckpt, Some(fsync_mode))
                                .await
                                .map(|_| ())
                        }
                        TargetSpec::GenericPack {
                            adapter,
                            config_json,
                            ..
                        } => vm.pack_verify(adapter, config_json).await.map(|_| ()),
                    }
                } => Some(r),
            };
            if let Some(Err(e)) = rec_res {
                if !nbd.is_frozen() {
                    nbd.freeze();
                    let _ = vm.kill_hard().await;
                    let _ = nbd.shutdown().await;
                    return Err(e).context("nested recovery RPC failed unexpectedly");
                }
            }
        }
        vm_opt = Some(vm);
    }

    // Freeze NBD & capture barrier flag BEFORE SIGKILL so no trailing I/O races into the store!
    let frozen_by_barrier = nbd.was_frozen_by_barrier();
    nbd.freeze();
    if let Some(vm) = vm_opt {
        let _ = vm.kill_hard().await;
    }
    let final_store = nbd.shutdown().await?;
    let metrics = final_store.metrics();

    let nested_outcome = apply_crash(
        final_store.durable_snapshot(),
        final_store.volatile_ops(),
        &nested.policy,
        nested.seed,
    );

    let summary = NestedCrashSummary {
        recovery_flush_target: nested.recovery_flush,
        frozen_by_barrier,
        recovery_boot_ms,
        flushes_observed: metrics.flushes,
        volatile_ops_total: nested_outcome.volatile_ops_total,
        volatile_ops_kept: nested_outcome.volatile_ops_kept,
        volatile_ops_dropped: nested_outcome.volatile_ops_dropped,
        volatile_ops_torn: nested_outcome.volatile_ops_torn,
        post_nested_disk_sha256: nested_outcome.post_crash_disk_sha256.clone(),
    };

    Ok((nested_outcome, summary))
}

