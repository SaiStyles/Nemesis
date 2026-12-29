use super::*;

/// Run a complete end-to-end live crash-consistency trial:
/// boot -> workload -> freeze NBD + SIGKILL -> apply crash-amnesia -> [optional nested crash] -> reboot -> oracle check.
pub async fn run_trial(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    target: TargetSpec,
    workload: WorkloadSpec,
    crash: CrashSpec,
) -> Result<TrialArtifacts> {
    validate_target_assets(assets, &target)?;
    validate_workload_spec(&workload)?;
    crash.validate(&workload)?;
    if crash.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let total_start = Instant::now();
    let tmp = TempDirGuard::new("trial")?;
    let nbd_sock = tmp.path().join("nbd.sock");

    let mut trace_records = Vec::new();
    trace_records.push(TraceRecord::Header {
        schema_version: SCHEMA_VERSION,
        target: target.clone(),
        workload: workload.clone(),
        crash: crash.clone(),
        base_disk_sha256: base_disk.sha256().to_string(),
    });

    // 1. Start NBD server on clean base disk
    let store = BlockStore::new(base_disk.clone());
    let nbd_opts = NbdServerOptions {
        export_name: "main".to_string(),
        freeze_before_flush: crash.freeze_before_flush,
        fault_schedule: crash.fault_schedule.clone(),
    };
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, nbd_opts).await?;
    let mut last_trace_len = 0usize;

    // 2. Boot microVM (cancellable if freeze_before_flush fires during mount;
    //    if live fault_schedule is active, allow mount error ONLY if an NBD fault actually fired!)
    let require_clean_mount = crash.fault_schedule.is_none();
    let mut cfg = make_vm_config(
        assets,
        &target,
        nbd_sock,
        tmp.path(),
        crash.accel,
        crash.fs_type,
        require_clean_mount,
    );
    if crash.vm_pause_ms.is_some() {
        cfg = cfg.enable_qmp(tmp.path());
    }
    let boot_start = Instant::now();
    let mut vm_opt = RunningVm::boot_cancellable(cfg, nbd.wait_until_frozen()).await?;
    let boot1_ms = boot_start.elapsed().as_millis() as u64;

    let mut guest_write_cache = "unknown".to_string();
    let mut guest_sqlite_version = None;
    let mut guest_duckdb_version = None;
    let mut bootstrap_completed = false;
    let mut acknowledged = BTreeMap::new();
    let mut deleted = BTreeSet::new();
    let mut acked_op_count = 0u64;
    let mut in_flight: Option<InFlightTx> = None;
    let mut in_flight_op: Option<u64> = None;
    let mut ambiguous_ops: Vec<InFlightTx> = Vec::new();
    let mut ambiguous_op_indices: Vec<u64> = Vec::new();
    let mut vm_boots: u32 = 1; // Boot 1 already started
    let mount_end_op_seq = nbd.with_store(|st| st.op_seq());

    if let Some(mut vm) = vm_opt.take() {
        let ready = vm.ready_info().clone();
        guest_write_cache = ready.write_cache.clone();
        guest_sqlite_version = ready.sqlite_version.clone();
        guest_duckdb_version = ready.duckdb_version.clone();

        let mut fault_aborted = false;
        if !ready.mount_ok || ready.fs_health.remounted_ro || ready.fs_health.fs_shutdown {
            if nbd.faults_injected() > 0 || nbd.is_frozen() {
                // Live NBD fault injected during mount! Proceed cleanly to power-cut + recovery check.
                fault_aborted = true;
            } else {
                let _ = vm.kill_hard().await;
                let _ = nbd.shutdown().await;
                bail!(
                    "guest failed clean rw mount of /dev/vda before any NBD fault: mount_ok={} fs={} ro={} shutdown={} err={:?}",
                    ready.mount_ok,
                    ready.fs_health.fs_type,
                    ready.fs_health.remounted_ro,
                    ready.fs_health.fs_shutdown,
                    ready.mount_err
                );
            }
        }

        // 3. Initialize target inside guest (abort cleanly if freeze_before_flush or live NBD fault fires)
        if !fault_aborted {
            emit_op_marker(
                &mut vm,
                &nbd,
                &mut trace_records,
                "init",
                None,
                MarkerFence::QuiesceInflight,
            )
            .await;
            let faults_before_open = nbd.faults_injected();
            match &target {
                TargetSpec::Kv { .. } => {
                    let (trace_seq, _, flush_epoch, _) =
                        drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                    trace_records.push(TraceRecord::TargetReady {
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
                    let open_res = tokio::select! {
                        biased;
                        _ = nbd.wait_until_frozen() => None,
                        r = vm.sqlite_open(db, "WAL", synchronous, *wal_autocheckpoint, *bootstrap_durable) => Some(r),
                    };
                    match open_res {
                        None => {}
                        Some(Ok(())) => {
                            if *bootstrap_durable {
                                bootstrap_completed = true;
                                acknowledged = bootstrap_durable_rows();
                            }
                            let (trace_seq, _, flush_epoch, _) =
                                drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                            trace_records.push(TraceRecord::TargetReady {
                                bootstrap_completed,
                                nbd_trace_seq: trace_seq,
                                nbd_flush_epoch: flush_epoch,
                            });
                        }
                        Some(Err(e)) => {
                            let faults_now = nbd.faults_injected();
                            if nbd.is_frozen()
                                || faults_now > faults_before_open
                                || (faults_now > 0 && is_eio_or_ro_error(&e))
                            {
                                fault_aborted = true;
                            } else {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("sqlite_open failed unexpectedly");
                            }
                        }
                    }
                }
                TargetSpec::DuckdbWal {
                    db,
                    fsync_mode,
                    wal_autocheckpoint_entries,
                    bootstrap_durable,
                    ..
                } => {
                    let open_res = tokio::select! {
                        biased;
                        _ = nbd.wait_until_frozen() => None,
                        r = vm.duckdb_open(db, fsync_mode, *wal_autocheckpoint_entries, *bootstrap_durable) => Some(r),
                    };
                    match open_res {
                        None => {}
                        Some(Ok(())) => {
                            if *bootstrap_durable {
                                bootstrap_completed = true;
                                acknowledged = bootstrap_durable_rows();
                            }
                            let (trace_seq, _, flush_epoch, _) =
                                drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                            trace_records.push(TraceRecord::TargetReady {
                                bootstrap_completed,
                                nbd_trace_seq: trace_seq,
                                nbd_flush_epoch: flush_epoch,
                            });
                        }
                        Some(Err(e)) => {
                            let faults_now = nbd.faults_injected();
                            if nbd.is_frozen()
                                || faults_now > faults_before_open
                                || (faults_now > 0 && is_eio_or_ro_error(&e))
                            {
                                fault_aborted = true;
                            } else {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("duckdb_open failed unexpectedly");
                            }
                        }
                    }
                }
                TargetSpec::GenericPack {
                    adapter,
                    config_json,
                    ..
                } => {
                    let open_res = tokio::select! {
                        biased;
                        _ = nbd.wait_until_frozen() => None,
                        r = vm.pack_open(adapter, config_json) => Some(r),
                    };
                    match open_res {
                        None => {}
                        Some(Ok(_info)) => {
                            let (trace_seq, _, flush_epoch, _) =
                                drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                            trace_records.push(TraceRecord::TargetReady {
                                bootstrap_completed: false,
                                nbd_trace_seq: trace_seq,
                                nbd_flush_epoch: flush_epoch,
                            });
                        }
                        Some(Err(e)) => {
                            let faults_now = nbd.faults_injected();
                            if nbd.is_frozen()
                                || faults_now > faults_before_open
                                || (faults_now > 0 && is_eio_or_ro_error(&e))
                            {
                                fault_aborted = true;
                            } else {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("pack_open failed unexpectedly");
                            }
                        }
                    }
                }
            }
        }

        // 4. Execute deterministic workload up to crash_after_op
        let ops = generate_workload_ops(&workload);
        let cut_at = workload.crash_after_op.min(ops.len() as u64);
        let fill_leave_bytes = crash.fill_disk_leave_bytes.unwrap_or(4096);
        let mut disk_filled = false;

        if !fault_aborted && !nbd.is_frozen() && crash.fill_disk_after_op == Some(0) {
            let faults_before_fill = nbd.faults_injected();
            let fill_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = vm.fill_disk(fill_leave_bytes) => Some(r),
            };
            match fill_res {
                None => {}
                Some(Ok((allocated_bytes, avail_bytes))) => {
                    disk_filled = true;
                    let (nbd_trace_seq, _, _, _) =
                        drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                    trace_records.push(TraceRecord::FillDisk {
                        after_op: 0,
                        leave_bytes: fill_leave_bytes,
                        allocated_bytes,
                        avail_bytes,
                        nbd_trace_seq,
                    });
                }
                Some(Err(e)) => {
                    let faults_now = nbd.faults_injected();
                    if nbd.is_frozen()
                        || faults_now > faults_before_fill
                        || (faults_now > 0 && is_eio_or_ro_error(&e))
                    {
                        fault_aborted = true;
                    } else {
                        let _ = vm.kill_hard().await;
                        let _ = nbd.shutdown().await;
                        return Err(e).context("fill_disk(after_op=0) failed");
                    }
                }
            }
        }

        if !fault_aborted {
            let chaos_op = (cut_at / 2).max(1);
            for (idx_zero, (k, v)) in ops.iter().enumerate() {
                let op_idx = (idx_zero as u64) + 1;
                if op_idx > cut_at || nbd.is_frozen() {
                    break;
                }
                if op_idx == chaos_op {
                    if let Some(delta_ms) = crash.clock_step_ms {
                        let clk_res = tokio::select! {
                            biased;
                            _ = nbd.wait_until_frozen() => None,
                            r = vm.clock_step(delta_ms) => Some(r),
                        };
                        if let Some(Err(e)) = clk_res {
                            if !nbd.is_frozen() {
                                let _ = vm.kill_hard().await;
                                let _ = nbd.shutdown().await;
                                return Err(e).context("Boot-1 clock_step failed");
                            }
                        }
                        if nbd.is_frozen() {
                            break;
                        }
                    }
                    if let Some(pause_ms) = crash.vm_pause_ms.filter(|&m| m > 0) {
                        let dur = pause_ms.min(3_000);
                        if !nbd.is_frozen() {
                            vm.qmp_stop().await.context("Boot-1 qmp_stop failed")?;
                            tokio::time::sleep(std::time::Duration::from_millis(dur)).await;
                            vm.qmp_cont().await.context("Boot-1 qmp_cont failed")?;
                        }
                    }
                }
                emit_op_marker(
                    &mut vm,
                    &nbd,
                    &mut trace_records,
                    &format!("op:{op_idx}"),
                    Some(op_idx),
                    MarkerFence::QuiesceInflight,
                )
                .await;
                if nbd.is_frozen() {
                    break;
                }
                let delete_key = delete_target_for_op(op_idx, &target);
                let faults_before_op = nbd.faults_injected();

                let op_res = tokio::select! {
                    biased;
                    _ = nbd.wait_until_frozen() => None,
                    res = async {
                        match &target {
                            TargetSpec::Kv { mode } => vm.kv_put(*mode, k, v).await,
                            TargetSpec::SqliteWal {
                                checkpoint_every, ..
                            } => {
                                let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                                vm.sqlite_put(op_idx, k, v, do_ckpt).await
                            }
                            TargetSpec::DuckdbWal {
                                checkpoint_every, ..
                            } => {
                                let do_ckpt = *checkpoint_every > 0 && op_idx.is_multiple_of(*checkpoint_every);
                                vm.duckdb_put(op_idx, k, v, delete_key.clone(), do_ckpt).await
                            }
                            TargetSpec::GenericPack { .. } => {
                                vm.pack_step(op_idx, k, v, delete_key.clone()).await
                            }
                        }
                    } => Some(res),
                };

                match op_res {
                    None => {
                        // NBD froze RIGHT BEFORE target NBD_CMD_FLUSH — this op was dispatched in-flight!
                        in_flight = Some(InFlightTx {
                            put: (k.clone(), v.clone()),
                            delete_key,
                        });
                        in_flight_op = Some(op_idx);
                        break;
                    }
                    Some(Ok(())) => {
                        acked_op_count = op_idx;
                        ambiguous_ops.retain(|tx| {
                            tx.put.0 != *k && tx.delete_key.as_deref() != Some(k.as_str())
                        });
                        deleted.remove(k);
                        acknowledged.insert(k.clone(), v.clone());
                        if let Some(dk) = delete_key {
                            ambiguous_ops.retain(|tx| {
                                tx.put.0 != dk && tx.delete_key.as_deref() != Some(dk.as_str())
                            });
                            acknowledged.remove(&dk);
                            deleted.insert(dk);
                        }
                        emit_op_marker(
                            &mut vm,
                            &nbd,
                            &mut trace_records,
                            &format!("after_op:{op_idx}"),
                            Some(op_idx),
                            MarkerFence::QuiesceInflight,
                        )
                        .await;
                        let (nbd_trace_seq, nbd_op_seq, nbd_flush_epoch, nbd_pending_volatile) =
                            drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                        trace_records.push(TraceRecord::WorkloadAck {
                            op_index: op_idx,
                            key: k.clone(),
                            value_len: v.len(),
                            nbd_trace_seq,
                            nbd_op_seq,
                            nbd_flush_epoch,
                            nbd_pending_volatile,
                        });
                        if crash.fill_disk_after_op == Some(op_idx) && !nbd.is_frozen() {
                            let faults_before_fill = nbd.faults_injected();
                            let fill_res = tokio::select! {
                                biased;
                                _ = nbd.wait_until_frozen() => None,
                                r = vm.fill_disk(fill_leave_bytes) => Some(r),
                            };
                            match fill_res {
                                None => break,
                                Some(Ok((allocated_bytes, avail_bytes))) => {
                                    disk_filled = true;
                                    let (nbd_trace_seq, _, _, _) = drain_nbd_trace(
                                        &nbd,
                                        &mut last_trace_len,
                                        &mut trace_records,
                                    );
                                    trace_records.push(TraceRecord::FillDisk {
                                        after_op: op_idx,
                                        leave_bytes: fill_leave_bytes,
                                        allocated_bytes,
                                        avail_bytes,
                                        nbd_trace_seq,
                                    });
                                }
                                Some(Err(e)) => {
                                    let faults_now = nbd.faults_injected();
                                    if nbd.is_frozen()
                                        || faults_now > faults_before_fill
                                        || (faults_now > 0 && is_eio_or_ro_error(&e))
                                    {
                                        fault_aborted = true;
                                        break;
                                    }
                                    let _ = vm.kill_hard().await;
                                    let _ = nbd.shutdown().await;
                                    return Err(e)
                                        .with_context(|| format!("fill_disk(after_op={op_idx}) failed"));
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        let faults_now = nbd.faults_injected();
                        if nbd.is_frozen()
                            || faults_now > faults_before_op
                            || is_expected_fault_error(&e, faults_now, disk_filled)
                        {
                            let tx = InFlightTx {
                                put: (k.clone(), v.clone()),
                                delete_key,
                            };
                            if crash.continue_after_fault && !nbd.is_frozen() {
                                ambiguous_ops.push(tx);
                                ambiguous_op_indices.push(op_idx);
                                let msg_l = format!("{e:#}").to_ascii_lowercase();
                                let adapter_exited = msg_l.contains("exited")
                                    || msg_l.contains("broken pipe")
                                    || msg_l.contains("unexpected eof");
                                if adapter_exited {
                                    fault_aborted = true;
                                    break;
                                }
                                continue;
                            }
                            in_flight = Some(tx);
                            in_flight_op = Some(op_idx);
                            fault_aborted = true;
                            break;
                        }
                        let _ = vm.kill_hard().await;
                        let _ = nbd.shutdown().await;
                        return Err(e)
                            .with_context(|| format!("workload op #{op_idx} failed unexpectedly"));
                    }
                }
            }
        }

        if !nbd.is_frozen() {
            emit_op_marker(
                &mut vm,
                &nbd,
                &mut trace_records,
                "post_workload",
                None,
                MarkerFence::None,
            )
            .await;
        }

        // Optional release of ENOSPC filler before power-cut (uses RunningVm's accel-scaled rpc_timeout
        // without outer cancellation so virtio-serial cannot be poisoned, and never calls fsync).
        if disk_filled && crash.release_disk_before_crash && !nbd.is_frozen() {
            let rel_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = vm.release_disk() => Some(r),
            };
            if let Some(Ok(avail_bytes)) = rel_res {
                let (nbd_trace_seq, _, _, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                trace_records.push(TraceRecord::ReleaseDisk {
                    avail_bytes,
                    nbd_trace_seq,
                });
            }
        }

        // Optional background writeback simulation (sync_file_range without fsync/FLUSH) before post-ACK power cut
        if workload.trigger_writeback
            && (!fault_aborted || crash.continue_after_fault)
            && !nbd.is_frozen()
            && !nbd.is_sticky_write_fault_active()
        {
            let faults_before_wb = nbd.faults_injected();
            let wb_res = tokio::select! {
                biased;
                _ = nbd.wait_until_frozen() => None,
                r = vm.trigger_writeback() => Some(r),
            };
            if let Some(Ok((files_flushed, errors))) = wb_res {
                let (nbd_trace_seq, _, _, nbd_pending_volatile) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut trace_records);
                trace_records.push(TraceRecord::Writeback {
                    files_flushed,
                    errors,
                    nbd_trace_seq,
                    nbd_pending_volatile,
                });
            } else if let Some(Err(e)) = wb_res {
                let faults_now = nbd.faults_injected();
                if !nbd.is_frozen()
                    && faults_now == faults_before_wb
                    && !is_expected_fault_error(&e, faults_now, disk_filled)
                {
                    let _ = vm.kill_hard().await;
                    let _ = nbd.shutdown().await;
                    return Err(e).context("trigger_writeback failed unexpectedly");
                }
            }
        }
        vm_opt = Some(vm);
    }

    // 5. Simulated sudden AC power loss: freeze NBD FIRST, then SIGKILL QEMU immediately!
    let frozen_by_barrier = nbd.was_frozen_by_barrier();
    nbd.freeze();
    if let Some(vm) = vm_opt {
        vm.kill_hard().await?;
    }
    let final_store = nbd.shutdown().await?;

    // Drain any final trailing NBD events chronologically
    let final_trace = final_store.trace();
    if final_trace.len() > last_trace_len {
        for ev in &final_trace[last_trace_len..] {
            trace_records.push(TraceRecord::NbdEvent { event: ev.clone() });
        }
    }

    let nbd_metrics = final_store.metrics();
    let first_fault_op_seq = final_store.first_fault_op_seq();
    let final_marker_id = final_store.current_marker().map(str::to_string);
    let allow_preexisting_fs_errors = nbd_metrics.faults_injected > 0;
    let pre_crash_durable = final_store.durable_snapshot().clone();
    let volatile_ops = final_store.volatile_ops().to_vec();

    // 6. Apply deterministic crash-amnesia policy to volatile write buffer (Crash #1)
    let crash_outcome = apply_crash(
        &pre_crash_durable,
        &volatile_ops,
        &crash.policy,
        crash.seed,
    );

    // 6b. Optional Nested Crash During Recovery (Crash #2)
    let nested = if let Some(nested_spec) = &crash.nested_crash {
        vm_boots += 1;
        Some(
            apply_nested_recovery_crash(
                assets,
                &target,
                crash.accel,
                crash.fs_type,
                crash_outcome.snapshot.clone(),
                nested_spec,
                allow_preexisting_fs_errors,
            )
            .await?,
        )
    } else {
        None
    };

    let snap_to_verify = nested
        .as_ref()
        .map(|(n_out, _)| n_out.snapshot.clone())
        .unwrap_or_else(|| crash_outcome.snapshot.clone());

    // 7. Boot fresh final verification microVM on the crashed disk snapshot & verify invariants
    let expected_db_exists = bootstrap_completed || acked_op_count > 0;
    vm_boots += 1;
    let (verdict, recovered, boot2_ms, _rec_barriers, _rec_metrics) =
        verify_snapshot_recovery_inner(
            assets,
            &target,
            crash.accel,
            crash.fs_type,
            snap_to_verify.clone(),
            &acknowledged,
            &deleted,
            in_flight.as_ref(),
            &ambiguous_ops,
            expected_db_exists,
            false,
            false,
            false,
            allow_preexisting_fs_errors,
        )
        .await?;

    // 7b. Lazy post-failure read-only FIEMAP attribution (only on failed non-nested ext4 runs where mount succeeded;
    // skipped for nested crashes to avoid cross-epoch sector sequence collisions!).
    let fiemap_attr =
        if !verdict.passed && verdict.mount_ok && crash.fs_type == FsType::Ext4 && nested.is_none()
        {
            vm_boots += 1;
            run_forensic_fiemap_attribution(
                assets,
                crash.accel,
                crash.fs_type,
                &snap_to_verify,
                &pre_crash_durable,
                nbd_metrics.faults_injected,
                first_fault_op_seq,
                mount_end_op_seq,
            )
            .await
        } else {
            None
        };

    let total_wall_ms = total_start.elapsed().as_millis() as u64;

    let mut out = TrialArtifacts::assemble_from_outcome(
        target,
        workload,
        crash,
        boot1_ms,
        boot2_ms,
        total_wall_ms,
        guest_write_cache,
        guest_sqlite_version,
        guest_duckdb_version,
        nbd_metrics,
        pre_crash_durable,
        volatile_ops,
        crash_outcome,
        nested,
        acknowledged,
        deleted,
        in_flight,
        in_flight_op,
        acked_op_count,
        bootstrap_completed,
        frozen_by_barrier,
        verdict,
        recovered,
        trace_records,
        None,
        fiemap_attr,
        final_marker_id,
    )?;
    out.set_ambiguous_and_boots(ambiguous_ops, ambiguous_op_indices, vm_boots)?;
    Ok(out)
}

