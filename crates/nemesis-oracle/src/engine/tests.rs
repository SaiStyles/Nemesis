use super::*;

#[test]
fn barrier_to_workload_mapping_is_exact_across_all_edge_cases() {
    // ready_flush_epoch = 4; op1=(4,5), op2=(5,5) [no flush], op3=(5,7) [2 flushes], bg flush #8, op4=(8,9)
    let spans = vec![
        OpEpochSpan { op_idx: 1, start_epoch: 4, end_epoch: 5 },
        OpEpochSpan { op_idx: 2, start_epoch: 5, end_epoch: 5 },
        OpEpochSpan { op_idx: 3, start_epoch: 5, end_epoch: 7 },
        OpEpochSpan { op_idx: 4, start_epoch: 8, end_epoch: 9 },
    ];

    // During init/bootstrap (E <= 4): 0 acked, no inflight, bootstrap not completed
    assert_eq!(map_barrier_to_workload_state(3, 4, true, &spans), (0, None, false));
    assert_eq!(map_barrier_to_workload_state(4, 4, true, &spans), (0, None, false));

    // E = 5: op1 in-flight (4 < 5 <= 5), 0 acked, bootstrap completed
    assert_eq!(map_barrier_to_workload_state(5, 4, true, &spans), (0, Some(1), true));

    // E = 6: op1 & op2 acked (end_epoch=5 < 6), op3 in-flight (5 < 6 <= 7)
    assert_eq!(map_barrier_to_workload_state(6, 4, true, &spans), (2, Some(3), true));

    // E = 7: op1 & op2 acked, op3 STILL in-flight (second flush of op3!)
    assert_eq!(map_barrier_to_workload_state(7, 4, true, &spans), (2, Some(3), true));

    // E = 8: background flush between op3 and op4 -> op1..3 acked, NO op in-flight!
    assert_eq!(map_barrier_to_workload_state(8, 4, true, &spans), (3, None, true));

    // E = 9: op4 in-flight
    assert_eq!(map_barrier_to_workload_state(9, 4, true, &spans), (3, Some(4), true));

    // E = 10: post-workload flush -> all 4 acked, no op in-flight
    assert_eq!(map_barrier_to_workload_state(10, 4, true, &spans), (4, None, true));
}

#[test]
fn evenly_spaced_index_selection_hits_both_endpoints() {
    assert_eq!(select_evenly_spaced_indices(0, 3), Vec::<usize>::new());
    assert_eq!(select_evenly_spaced_indices(2, 3), vec![0, 1]);
    assert_eq!(select_evenly_spaced_indices(5, 1), vec![4]);
    assert_eq!(select_evenly_spaced_indices(5, 2), vec![0, 4]);
    assert_eq!(select_evenly_spaced_indices(5, 3), vec![0, 2, 4]);
    assert_eq!(select_evenly_spaced_indices(10, 4), vec![0, 3, 6, 9]);
}

#[test]
fn reconstruct_expected_state_tracks_mixed_deletes_deterministically() {
    let target = TargetSpec::DuckdbWal {
        db: "test.duckdb".into(),
        fsync_mode: "STANDARD".into(),
        wal_autocheckpoint_entries: 0,
        checkpoint_every: 0,
        bootstrap_durable: false,
        mix_deletes: true,
        verify_checkpoint: false,
    };
    let wl = WorkloadSpec {
        workload_seed: 1,
        total_ops: 6,
        crash_after_op: 6,
        value_bytes: 32,
        trigger_writeback: true,
    };
    // op3 deletes k0001; op6 deletes k0004
    let (ack, del) = reconstruct_expected_state(&target, &wl, 6, false);
    assert_eq!(ack.len(), 4);
    assert!(!ack.contains_key("k0001"));
    assert!(!ack.contains_key("k0004"));
    assert!(ack.contains_key("k0002"));
    assert!(ack.contains_key("k0003"));
    assert!(ack.contains_key("k0005"));
    assert!(ack.contains_key("k0006"));
    assert!(del.contains("k0001"));
    assert!(del.contains("k0004"));
}

#[test]
fn fault_error_classification_separates_enospc_eio_and_corruption() {
    let corrupt = anyhow::anyhow!("IO Error: Checksum mismatch in WAL block");
    assert!(!is_enospc_error(&corrupt));
    assert!(!is_eio_or_ro_error(&corrupt));
    assert!(!is_expected_fault_error(&corrupt, 1, true));

    let fileio = anyhow::anyhow!("fileio subsystem invariant violated");
    assert!(!is_eio_or_ro_error(&fileio));

    let sqlite_full = anyhow::anyhow!("SQLITE_FULL: database or disk is full");
    assert!(is_enospc_error(&sqlite_full));
    assert!(is_expected_fault_error(&sqlite_full, 0, true));
    assert!(!is_expected_fault_error(&sqlite_full, 0, false));

    let lmdb_full = anyhow::anyhow!("MDB_MAP_FULL (os error 28)");
    assert!(is_enospc_error(&lmdb_full));

    let eio = anyhow::anyhow!("fsync failed: EIO (Input/output error)");
    assert!(is_eio_or_ro_error(&eio));
    assert!(!is_enospc_error(&eio));
    assert!(!is_expected_fault_error(&eio, 0, true));
    assert!(is_expected_fault_error(&eio, 1, false));
}

#[test]
fn bug_seed_denies_unknown_fields_and_validates_invariants() {
    let bad_typo = r#"{
        "schema_version": 1,
        "nemesis_version": "0.1.0",
        "target": {"kind": "kv", "mode": "full_fsync"},
        "workload": {"workload_seed": 1, "total_ops": 4, "crash_after_op": 4, "value_bytes": 32},
        "crash": {"seed": 1, "policy": {"mode": "drop_all_unflushed"}, "accel": "kvm", "fill_disk_at_op": 2},
        "acknowledged_count": 4,
        "expected_failure": {"violation_kinds": [], "missing_key_count": 0, "mismatched_key_count": 0, "integrity_ok": true, "mount_ok": true, "digest_sha256": "00"},
        "nbd_summary": {"base_disk_sha256": "00", "pre_crash_durable_sha256": "00", "post_crash_disk_sha256": "00", "writes": 0, "fua_writes": 0, "flushes": 0, "volatile_ops_total": 0, "volatile_ops_kept": 0, "volatile_ops_dropped": 0, "volatile_ops_torn": 0, "dirty_sectors_post_crash": 0}
    }"#;
    assert!(serde_json::from_str::<BugSeed>(bad_typo).is_err());

    let wl = WorkloadSpec {
        workload_seed: 1,
        total_ops: 4,
        crash_after_op: 4,
        value_bytes: 32,
        trigger_writeback: true,
    };
    let orphan_release = CrashSpec {
        seed: 1,
        policy: CrashPolicy::DropAllUnflushed,
        accel: VmAccel::Kvm,
        freeze_before_flush: None,
        fault_schedule: None,
        nested_crash: None,
        fill_disk_after_op: None,
        fill_disk_leave_bytes: None,
        release_disk_before_crash: true,
        fs_type: FsType::Ext4,
        continue_after_fault: false,
        clock_step_ms: None,
        vm_pause_ms: None,
    };
    assert!(orphan_release.validate(&wl).is_err());

    let oob_fill = CrashSpec {
        fill_disk_after_op: Some(4),
        release_disk_before_crash: false,
        fs_type: FsType::Ext4,
        ..orphan_release
    };
    assert!(oob_fill.validate(&wl).is_err());
}
