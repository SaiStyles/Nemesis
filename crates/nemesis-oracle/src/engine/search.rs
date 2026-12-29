use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    Cow,
    WriteEio,
    FlushEio,
    ReadEio,
    Enospc,
}

impl SearchMode {
    pub fn all() -> Vec<Self> {
        vec![
            Self::Cow,
            Self::WriteEio,
            Self::FlushEio,
            Self::ReadEio,
            Self::Enospc,
        ]
    }
}

#[derive(Debug, Clone)]
pub struct GuidedSearchConfig {
    pub target: TargetSpec,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub workload: WorkloadSpec,
    pub base_seed: u64,
    pub budget: usize,
    pub torn_4k_only: bool,
    pub enabled_modes: Vec<SearchMode>,
    pub live_budget_pct: u8,
    pub continue_after_fault: bool,
    pub stop_on_first_failure: bool,
    pub output_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuidedSearchReport {
    pub schema_version: u32,
    pub target: TargetSpec,
    pub barriers_analyzed: usize,
    pub inplace_multipage_barriers: usize,
    pub candidates_evaluated: usize,
    pub passed_states: usize,
    pub failed_states: usize,
    pub boots_to_first_bug: Option<usize>,
    pub total_wall_ms: u64,
    pub search_summary: nemesis_search::SearchSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multimodal_summary: Option<nemesis_search::MultiModalSearchSummary>,
    pub first_bug_seed_path: Option<String>,
    /// Canonical sealed v2 verdict (`RC-B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

pub(super) enum SearchCandidate {
    Cow {
        cut_idx: usize,
        family: nemesis_search::FaultFamily,
    },
    LiveFault {
        schedule: NbdFaultSchedule,
    },
    Enospc {
        after_op: u64,
        release_before_crash: bool,
    },
}

pub(super) fn classify_sectors_via_fiemap(
    extents: &[nemesis_search::FiemapExtentHint],
    start_sec: u64,
    len_secs: u64,
) -> Option<nemesis_search::TargetSurface> {
    let end_sec = start_sec.saturating_add(len_secs.max(1));
    let mut best: Option<nemesis_search::TargetSurface> = None;
    for e in extents {
        let e_end = e.physical_start_sector.saturating_add(e.physical_len_sectors);
        if start_sec < e_end && end_sec > e.physical_start_sector {
            // Prioritize WAL > Manifest > Data
            best = match (best, e.surface) {
                (Some(nemesis_search::TargetSurface::FiemapWal), _) => {
                    Some(nemesis_search::TargetSurface::FiemapWal)
                }
                (_, nemesis_search::TargetSurface::FiemapWal) => {
                    Some(nemesis_search::TargetSurface::FiemapWal)
                }
                (Some(nemesis_search::TargetSurface::FiemapManifest), _) => {
                    Some(nemesis_search::TargetSurface::FiemapManifest)
                }
                (_, nemesis_search::TargetSurface::FiemapManifest) => {
                    Some(nemesis_search::TargetSurface::FiemapManifest)
                }
                _ => Some(e.surface),
            };
        }
    }
    best
}

/// Wave 2 Multi-Modal Boot-Cost-Aware Bounded-Prior UCB1 Guided Fault Optimizer (`nemesis search`):
/// Stage 1 records ONE clean workload trace with `OpMarker` stamping + read-only `FS_IOC_FIEMAP`
/// file-extent classification + 4 KiB read-block tracking, synthesizes deduplicated candidate queues
/// across CoW Amnesia, Live `WriteEio`/`FlushEio`/`ReadEio`, and `Enospc` (filtering out
/// unmapped/fs-metadata writes), and schedules probes via `CostAwareUcb1Scheduler`.
pub async fn run_guided_search(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    cfg: GuidedSearchConfig,
) -> Result<(GuidedSearchReport, Option<TrialArtifacts>)> {
    use nemesis_nbd::NbdEventKind;
    use nemesis_protocol::FIEMAP_EXTENT_UNWRITTEN;
    use nemesis_search::{
        analyze_barrier, classify_file_role, prior_for_multimodal_arm, BarrierClass,
        CostAwareUcb1Scheduler, FiemapExtentHint, MultiModalArm, MultiModalFaultKind,
        ProbeOutcome, SearchSummary, TargetSurface,
    };

    validate_target_assets(assets, &cfg.target)?;
    validate_workload_spec(&cfg.workload)?;
    if cfg.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let enabled_modes: BTreeSet<SearchMode> = if cfg.enabled_modes.is_empty() {
        SearchMode::all().into_iter().collect()
    } else {
        cfg.enabled_modes.iter().copied().collect()
    };

    let start = Instant::now();
    let tmp = TempDirGuard::new("search")?;
    let nbd_sock = tmp.path().join("nbd-search.sock");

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
            continue_after_fault: cfg.continue_after_fault,
            clock_step_ms: None,
            vm_pause_ms: None,
        },
        base_disk_sha256: base_disk.sha256().to_string(),
    });

    // Stage 1: Single clean Boot-1 recording with OpMarker + FIEMAP + read-extent capture
    let store = BlockStore::new(base_disk.clone()).with_barrier_recording(false);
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
    let mut op_bytes_written: BTreeMap<u64, u64> = BTreeMap::new();
    let mut fiemap_hints: Vec<FiemapExtentHint> = Vec::new();
    let mut fiemap_truncated = false;
    let mut fiemap_scan_errors = 0usize;

    let ingest_fiemap = |files: Vec<nemesis_protocol::FileExtentMap>,
                         out: &mut Vec<FiemapExtentHint>| {
        for f in files {
            let surface = classify_file_role(&f.rel_path, f.size_bytes);
            for ext in f.extents {
                // Single source of truth: skip unmapped (`DELALLOC|UNKNOWN|DATA_INLINE|NOT_ALIGNED|ENCODED`)
                // and unwritten extents so physical_offset=0 never poisons sectors 0..N (superblock/GDT)!
                if !ext.is_physically_mapped() || (ext.flags & FIEMAP_EXTENT_UNWRITTEN) != 0 {
                    continue;
                }
                out.push(FiemapExtentHint {
                    rel_path: f.rel_path.clone(),
                    surface,
                    logical_offset: ext.logical_offset,
                    physical_start_sector: ext.physical_offset / 512,
                    physical_len_sectors: ext.length.div_ceil(512),
                });
            }
        }
    };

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
                    .await?;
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
                    .await?;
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
                vm.pack_open(adapter, config_json).await?;
                let (trace_seq, _, flush_epoch, _) =
                    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
                base_trace.push(TraceRecord::TargetReady {
                    bootstrap_completed: false,
                    nbd_trace_seq: trace_seq,
                    nbd_flush_epoch: flush_epoch,
                });
            }
        }

        match vm.fiemap_scan(None, 512, false).await {
            Ok((files, trunc)) => {
                fiemap_truncated |= trunc;
                ingest_fiemap(files, &mut fiemap_hints);
            }
            Err(_) => {
                fiemap_scan_errors += 1;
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
            let (start_epoch, bytes_before) =
                nbd.with_store(|st| (st.flush_epoch(), st.metrics().bytes_written));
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
                    vm.duckdb_put(op_idx, k, v, delete_key, do_ckpt).await?;
                }
                TargetSpec::GenericPack { .. } => vm.pack_step(op_idx, k, v, delete_key).await?,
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
            let bytes_after = nbd.with_store(|st| st.metrics().bytes_written);
            op_bytes_written.insert(op_idx, bytes_after.saturating_sub(bytes_before));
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

        match vm.fiemap_scan(None, 512, false).await {
            Ok((files, trunc)) => {
                fiemap_truncated |= trunc;
                ingest_fiemap(files, &mut fiemap_hints);
            }
            Err(_) => {
                fiemap_scan_errors += 1;
            }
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
            // Re-scan FIEMAP after writeback so previously DELALLOC extents now have real physical offsets!
            match vm.fiemap_scan(None, 512, false).await {
                Ok((files, trunc)) => {
                    fiemap_truncated |= trunc;
                    ingest_fiemap(files, &mut fiemap_hints);
                }
                Err(_) => {
                    fiemap_scan_errors += 1;
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(e) = record_res {
        let _ = vm.kill_hard().await;
        let _ = nbd.shutdown().await;
        return Err(e);
    }

    let (
        recorded_barriers,
        trailing_dur,
        trailing_vol,
        trailing_metrics,
        trailing_seq,
        read_blocks_by_marker,
        full_nbd_trace,
    ) = nbd.with_store_mut(|st| {
        (
            st.take_barriers(),
            st.durable_snapshot().clone(),
            st.volatile_ops().to_vec(),
            st.metrics(),
            st.trace_seq(),
            st.read_4k_blocks_by_marker().clone(),
            st.trace().to_vec(),
        )
    });
    drain_nbd_trace(&nbd, &mut last_trace_len, &mut base_trace);
    let _ = vm.shutdown_graceful().await;
    let _ = nbd.shutdown().await;

    // Stage 2: Extract structural CoW barrier cuts + synthesize FIEMAP-guided live fault queues
    let mut cuts: Vec<(BarrierCutPoint, nemesis_search::BarrierFeatures)> = Vec::new();
    let mut barrier_is_fua: Vec<bool> = Vec::new();
    for b in recorded_barriers {
        if b.volatile_before_flush.is_empty()
            || (b.trace_seq_before_flush <= mount_end_trace_seq
                && b.flush_epoch_after <= mount_end_flush_epoch)
            || (b.trace_seq_before_flush <= ready_trace_seq
                && b.flush_epoch_after <= ready_flush_epoch)
        {
            continue;
        }
        let feat = analyze_barrier(&b);
        let (acked, inflight, boot_done) =
            map_barrier_with_marker(&b, ready_flush_epoch, bootstrap_completed, cut_at, &spans);
        barrier_is_fua.push(b.is_fua);
        cuts.push((
            BarrierCutPoint {
                freeze_before_flush: Some(b.flush_epoch_after),
                frozen_by_barrier: true,
                durable: b.durable_before_flush,
                volatile: b.volatile_before_flush,
                metrics: b.metrics_before_flush,
                trace_seq_cut: b.trace_seq_before_flush,
                acked_op_count: acked,
                in_flight_op: inflight,
                bootstrap_completed: boot_done,
                op_marker_id: b.op_marker_id,
            },
            feat,
        ));
    }
    if !trailing_vol.is_empty() || cut_at > 0 || bootstrap_completed {
        let synth = PreFlushBarrier {
            flush_epoch_after: trailing_metrics.flushes + 1,
            durable_before_flush: trailing_dur.clone(),
            volatile_before_flush: trailing_vol.clone(),
            metrics_before_flush: trailing_metrics.clone(),
            trace_seq_before_flush: trailing_seq,
            is_fua: false,
            op_marker_id: Some("post_workload".to_string()),
            op_index: None,
        };
        let feat = analyze_barrier(&synth);
        barrier_is_fua.push(false);
        cuts.push((
            BarrierCutPoint {
                freeze_before_flush: None,
                frozen_by_barrier: false,
                durable: trailing_dur,
                volatile: trailing_vol,
                metrics: trailing_metrics.clone(),
                trace_seq_cut: trailing_seq,
                acked_op_count: cut_at,
                in_flight_op: None,
                bootstrap_completed,
                op_marker_id: Some("post_workload".to_string()),
            },
            feat,
        ));
    }

    let mut arm_queues: BTreeMap<MultiModalArm, Vec<SearchCandidate>> = BTreeMap::new();

    // 2a. CoW Amnesia candidates
    if enabled_modes.contains(&SearchMode::Cow) {
        let mut class_queues: BTreeMap<BarrierClass, Vec<usize>> = BTreeMap::new();
        for (idx, (_, feat)) in cuts.iter().enumerate() {
            class_queues.entry(feat.class).or_default().push(idx);
        }
        for idxs in class_queues.values_mut() {
            idxs.sort_by(|&a, &b| {
                cuts[b]
                    .1
                    .prior_score
                    .total_cmp(&cuts[a].1.prior_score)
                    .then_with(|| cuts[b].1.max_write_bytes.cmp(&cuts[a].1.max_write_bytes))
                    .then_with(|| a.cmp(&b))
            });
        }
        let cow_faults: Vec<MultiModalFaultKind> = if cfg.torn_4k_only {
            vec![
                MultiModalFaultKind::Torn4kHead,
                MultiModalFaultKind::Torn4kTail,
                MultiModalFaultKind::Torn4kPrefix,
                MultiModalFaultKind::DropAll,
                MultiModalFaultKind::KeepAll,
                MultiModalFaultKind::Reorder,
            ]
        } else {
            vec![
                MultiModalFaultKind::Torn4kHead,
                MultiModalFaultKind::Torn4kTail,
                MultiModalFaultKind::Torn4kPrefix,
                MultiModalFaultKind::DropAll,
                MultiModalFaultKind::KeepAll,
                MultiModalFaultKind::Reorder,
                MultiModalFaultKind::Torn512,
            ]
        };
        for (&class, q) in &class_queues {
            let surface = TargetSurface::from(class);
            for &fault in &cow_faults {
                if !fault.is_applicable_to(surface) {
                    continue;
                }
                let Some(fam) = fault.to_cow_family() else {
                    continue;
                };
                let arm = MultiModalArm { surface, fault };
                let entry = arm_queues.entry(arm).or_default();
                for &cut_idx in q {
                    entry.push(SearchCandidate::Cow {
                        cut_idx,
                        family: fam,
                    });
                }
            }
        }
    }

    // 2b. Live WriteEio candidates (causal OffsetRange from Boot-1 physical extent + before_marker disarm!)
    let mut seen_live_schedules: BTreeSet<String> = BTreeSet::new();
    let canonical_schedule_key = |sched: &NbdFaultSchedule| -> String {
        let mut stripped = sched.clone();
        for r in &mut stripped.rules {
            r.label = None;
        }
        serde_json::to_string(&stripped).unwrap_or_default()
    };
    let next_disarm_marker = |marker: &str| -> Option<String> {
        if let Some(rest) = marker.strip_prefix("op:") {
            Some(format!("after_op:{rest}"))
        } else if let Some(rest) = marker.strip_prefix("after_op:") {
            rest.parse::<u64>()
                .ok()
                .map(|n| format!("op:{}", n + 1))
        } else {
            None
        }
    };

    if enabled_modes.contains(&SearchMode::WriteEio) {
        let mut active_marker: Option<String> = None;
        let has_fiemap = !fiemap_hints.is_empty();
        for ev in &full_nbd_trace {
            if let NbdEventKind::OpMarker { marker_id, .. } = &ev.kind {
                active_marker = Some(marker_id.clone());
                continue;
            }
            if ev.seq <= ready_trace_seq {
                continue;
            }
            if let NbdEventKind::Write {
                offset, len, ..
            } = &ev.kind
            {
                let start_sec = offset / 512;
                let len_secs = u64::from(*len).div_ceil(512);
                let surface = if has_fiemap {
                    match classify_sectors_via_fiemap(&fiemap_hints, start_sec, len_secs) {
                        Some(s) => s,
                        None => continue, // Drop UnmappedOrFsMeta (jbd2/xfs log/superblock)
                    }
                } else if *len > 4096 {
                    TargetSurface::InPlaceMultiPage
                } else {
                    TargetSurface::InPlaceSmall
                };
                let marker = active_marker.clone().filter(|m| {
                    m.starts_with("op:") || m.starts_with("after_op:") || m == "post_workload"
                });
                let Some(marker_str) = marker else {
                    continue;
                };
                let before_marker = next_disarm_marker(&marker_str);
                let end_byte = offset.saturating_add(u64::from(*len));
                if *offset >= end_byte {
                    continue;
                }
                let label = format!("write_eio:{surface:?}:{marker_str}:@{offset}..{end_byte}");
                let schedule = NbdFaultSchedule {
                    fail_write_at: None,
                    fail_flush_at: None,
                    fail_read_at: None,
                    error: NbdErrKind::Eio,
                    sticky: false,
                    rules: vec![NbdFaultRule {
                        matcher: NbdFaultMatcher::OffsetRange {
                            cmd: NbdFaultCmd::Write,
                            after_marker: Some(marker_str),
                            before_marker,
                            start_byte: *offset,
                            end_byte,
                            nth: 1,
                        },
                        action: Default::default(),
                        error: NbdErrKind::Eio,
                        count: 1,
                        sticky: false,
                        label: Some(label.clone()),
                    }],
                };
                if !seen_live_schedules.insert(canonical_schedule_key(&schedule)) {
                    continue;
                }
                arm_queues
                    .entry(MultiModalArm {
                        surface,
                        fault: MultiModalFaultKind::WriteEio,
                    })
                    .or_default()
                    .push(SearchCandidate::LiveFault { schedule });
            }
        }
    }

    // 2c. Live FlushEio (fsyncgate) candidates — preserve per-marker flush ordinal `nth` (1, 2, ...)
    // so checkpoint DB fsyncs after WAL fsyncs in the same op are independently targeted!
    if enabled_modes.contains(&SearchMode::FlushEio) {
        let mut flush_nth_by_marker: BTreeMap<String, u64> = BTreeMap::new();
        for (idx, (cut, feat)) in cuts.iter().enumerate() {
            if !cut.frozen_by_barrier || barrier_is_fua.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let Some(marker_str) = cut.op_marker_id.clone() else {
                continue;
            };
            let nth_for_marker = {
                let c = flush_nth_by_marker.entry(marker_str.clone()).or_insert(0);
                *c += 1;
                *c
            };
            let mut dominant: Option<TargetSurface> = None;
            if !fiemap_hints.is_empty() {
                for op in &cut.volatile {
                    let s = classify_sectors_via_fiemap(
                        &fiemap_hints,
                        op.offset / 512,
                        u64::from(op.len).div_ceil(512),
                    );
                    if let Some(cand) = s {
                        dominant = match (dominant, cand) {
                            (Some(TargetSurface::FiemapWal), _) | (_, TargetSurface::FiemapWal) => {
                                Some(TargetSurface::FiemapWal)
                            }
                            (Some(TargetSurface::FiemapManifest), _)
                            | (_, TargetSurface::FiemapManifest) => {
                                Some(TargetSurface::FiemapManifest)
                            }
                            _ => Some(cand),
                        };
                    }
                }
            }
            let surface = dominant.unwrap_or(match feat.class {
                BarrierClass::InPlaceMultiPage => TargetSurface::InPlaceMultiPage,
                BarrierClass::InPlaceSmall => TargetSurface::InPlaceSmall,
                BarrierClass::FreshMultiPage | BarrierClass::FreshSmall => {
                    TargetSurface::FreshMultiPage
                }
            });
            let before_marker = next_disarm_marker(&marker_str);
            for sticky in [false, true] {
                let label =
                    format!("flush_eio:{surface:?}:{marker_str}:nth={nth_for_marker}:sticky={sticky}");
                let schedule = NbdFaultSchedule {
                    fail_write_at: None,
                    fail_flush_at: None,
                    fail_read_at: None,
                    error: NbdErrKind::Eio,
                    sticky,
                    rules: vec![NbdFaultRule {
                        matcher: NbdFaultMatcher::FlushAfterMarker {
                            after_marker: marker_str.clone(),
                            before_marker: before_marker.clone(),
                            nth: nth_for_marker,
                        },
                        action: Default::default(),
                        error: NbdErrKind::Eio,
                        count: 1,
                        sticky,
                        label: Some(label.clone()),
                    }],
                };
                if !seen_live_schedules.insert(canonical_schedule_key(&schedule)) {
                    continue;
                }
                arm_queues
                    .entry(MultiModalArm {
                        surface,
                        fault: MultiModalFaultKind::FlushEio,
                    })
                    .or_default()
                    .push(SearchCandidate::LiveFault { schedule });
            }
        }
    }

    // 2d. Live ReadEio candidates (ONLY when Boot-1 reads overlapped FIEMAPWal/FIEMAPData!)
    if enabled_modes.contains(&SearchMode::ReadEio) && !fiemap_hints.is_empty() {
        for (marker, blocks) in &read_blocks_by_marker {
            if !marker.starts_with("op:") && !marker.starts_with("after_op:") {
                continue;
            }
            let before_marker = next_disarm_marker(marker);
            for &blk in blocks {
                let start_sec = blk * 8;
                let Some(surface) = classify_sectors_via_fiemap(&fiemap_hints, start_sec, 8) else {
                    continue;
                };
                if !MultiModalFaultKind::ReadEio.is_applicable_to(surface) {
                    continue;
                }
                let start_off = blk * 4096;
                let label = format!("read_eio:{surface:?}:{marker}:@{start_off}");
                let schedule = NbdFaultSchedule {
                    fail_write_at: None,
                    fail_flush_at: None,
                    fail_read_at: None,
                    error: NbdErrKind::Eio,
                    sticky: false,
                    rules: vec![NbdFaultRule {
                        matcher: NbdFaultMatcher::OffsetRange {
                            cmd: NbdFaultCmd::Read,
                            after_marker: Some(marker.clone()),
                            before_marker: before_marker.clone(),
                            start_byte: start_off,
                            end_byte: start_off + 4096,
                            nth: 1,
                        },
                        action: Default::default(),
                        error: NbdErrKind::Eio,
                        count: 1,
                        sticky: false,
                        label: Some(label.clone()),
                    }],
                };
                if !seen_live_schedules.insert(canonical_schedule_key(&schedule)) {
                    continue;
                }
                arm_queues
                    .entry(MultiModalArm {
                        surface,
                        fault: MultiModalFaultKind::ReadEio,
                    })
                    .or_default()
                    .push(SearchCandidate::LiveFault { schedule });
            }
        }
    }

    // 2e. Live ENOSPC candidates (ranked by bytes written by the immediately following op!)
    if enabled_modes.contains(&SearchMode::Enospc) && cut_at >= 1 {
        let mut boundaries: Vec<(u64, u64)> = (0..cut_at)
            .map(|after_op| {
                let next_bytes = op_bytes_written.get(&(after_op + 1)).copied().unwrap_or(0);
                (after_op, next_bytes)
            })
            .collect();
        boundaries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let arm = MultiModalArm {
            surface: TargetSurface::WorkloadOp,
            fault: MultiModalFaultKind::Enospc,
        };
        let entry = arm_queues.entry(arm).or_default();
        for (i, (after_op, _)) in boundaries.into_iter().enumerate() {
            entry.push(SearchCandidate::Enospc {
                after_op,
                release_before_crash: i % 2 == 0,
            });
        }
    }

    let mut arm_priors = Vec::new();
    let mut arm_cursor: BTreeMap<MultiModalArm, usize> = BTreeMap::new();
    for (&arm, q) in &arm_queues {
        if q.is_empty() {
            continue;
        }
        arm_priors.push((arm, prior_for_multimodal_arm(arm.surface, arm.fault)));
        arm_cursor.insert(arm, 0);
    }

    let live_worst_cost = if cfg.fs_type == FsType::Ext4 { 3 } else { 2 };
    let mut sched = CostAwareUcb1Scheduler::new(
        arm_priors,
        cfg.budget as u64,
        cfg.live_budget_pct,
        1.414,
    )
    .with_live_worst_case_boot_cost(live_worst_cost);
    let mut seen_keys: BTreeSet<(String, u64, Option<u64>, bool)> = BTreeSet::new();
    let mut passed_states = 0usize;
    let mut failed_states = 0usize;
    let mut inconclusive_states = 0usize;
    let mut probe_harness_errors = 0usize;
    let mut consecutive_harness_errors = 0usize;
    let mut boots_to_first_bug: Option<usize> = None;
    let mut first_failure: Option<TrialArtifacts> = None;
    let mut first_bug_seed_path: Option<String> = None;
    let mut step_seq = 0u64;

    let hash_observed_outcome =
        |post_sha: &str, recovered_len: usize, mount_ok: bool, faults_inj: u64, viols: usize, amb: usize| -> u64 {
            let mut h: u64 = 0xcbf29ce484222325;
            for b in post_sha.as_bytes() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x100000001b3);
            }
            for v in [
                recovered_len as u64,
                u64::from(mount_ok),
                faults_inj,
                viols as u64,
                amb as u64,
            ] {
                h ^= v;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        };

    // Stage 3: Multi-modal Cost-Aware UCB1 probe loop up to `cfg.budget` boots
    while sched.remaining_boots() > 0 && consecutive_harness_errors < 3 {
        let available: Vec<MultiModalArm> = arm_cursor
            .iter()
            .filter_map(|(&arm, &cur)| {
                let qlen = arm_queues.get(&arm).map(|v| v.len()).unwrap_or(0);
                if cur < qlen {
                    Some(arm)
                } else {
                    None
                }
            })
            .collect();
        let Some(arm) = sched.select(Some(&available)) else {
            break;
        };
        let cur = arm_cursor.get_mut(&arm).unwrap();
        let cand_idx = *cur;
        *cur += 1;
        step_seq += 1;
        let crash_seed = cfg.base_seed.wrapping_add(step_seq * 104729 + 19);

        match &arm_queues[&arm][cand_idx] {
            SearchCandidate::Cow { cut_idx, family } => {
                let (cut, _feat) = &cuts[*cut_idx];
                let policy = family.to_policy(crash_seed);
                let outcome = apply_crash(&cut.durable, &cut.volatile, &policy, crash_seed);

                let key = (
                    outcome.post_crash_disk_sha256.clone(),
                    cut.acked_op_count,
                    cut.in_flight_op,
                    cut.bootstrap_completed,
                );
                if !seen_keys.insert(key) {
                    sched.observe(&arm, ProbeOutcome::Deduped);
                    continue;
                }

                let (acknowledged, deleted) = reconstruct_expected_state(
                    &cfg.target,
                    &cfg.workload,
                    cut.acked_op_count,
                    cut.bootstrap_completed,
                );
                let in_flight = reconstruct_in_flight(&cfg.target, &cfg.workload, cut.in_flight_op);
                let expected_db_exists = cut.bootstrap_completed || cut.acked_op_count > 0;

                let v_start = Instant::now();
                let (verdict, recovered, boot2_ms, _rec_b, _rec_metrics) =
                    match verify_snapshot_recovery_inner(
                        assets,
                        &cfg.target,
                        cfg.accel,
                        cfg.fs_type,
                        outcome.snapshot.clone(),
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
                    .await
                    {
                        Ok(r) => {
                            consecutive_harness_errors = 0;
                            r
                        }
                        Err(_) => {
                            probe_harness_errors += 1;
                            consecutive_harness_errors += 1;
                            inconclusive_states += 1;
                            sched.observe(
                                &arm,
                                ProbeOutcome::Inconclusive {
                                    boot_cost: 1,
                                    is_kernel_quirk: false,
                                },
                            );
                            continue;
                        }
                    };

                let faulted_ops = (outcome.volatile_ops_dropped + outcome.volatile_ops_torn) as u64;
                let novelty_hash = hash_observed_outcome(
                    &outcome.post_crash_disk_sha256,
                    recovered.len(),
                    verdict.mount_ok,
                    0,
                    verdict.violations.len(),
                    0,
                );
                let bug = !verdict.passed;
                sched.observe(
                    &arm,
                    ProbeOutcome::Evaluated {
                        novelty_hash,
                        structural_signal: faulted_ops,
                        bug_found: bug,
                        boot_cost: 1,
                    },
                );

                if bug {
                    failed_states += 1;
                    if first_failure.is_none() {
                        boots_to_first_bug = Some(sched.boots_spent() as usize);
                        let crash_spec = CrashSpec {
                            seed: crash_seed,
                            policy,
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
                            boot2_ms,
                            v_start.elapsed().as_millis() as u64,
                            guest_wc.clone(),
                            guest_sv.clone(),
                            guest_dv.clone(),
                            cut.metrics.clone(),
                            cut.durable.clone(),
                            cut.volatile.clone(),
                            outcome,
                            None,
                            acknowledged,
                            deleted,
                            in_flight,
                            cut.in_flight_op,
                            cut.acked_op_count,
                            cut.bootstrap_completed,
                            cut.frozen_by_barrier,
                            verdict,
                            recovered,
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
                } else {
                    passed_states += 1;
                }
            }
            SearchCandidate::LiveFault { schedule } => {
                let crash_spec = CrashSpec {
                    seed: crash_seed,
                    policy: CrashPolicy::DropAllUnflushed,
                    accel: cfg.accel,
                    freeze_before_flush: None,
                    fault_schedule: Some(schedule.clone()),
                    nested_crash: None,
                    fill_disk_after_op: None,
                    fill_disk_leave_bytes: None,
                    release_disk_before_crash: false,
                    fs_type: cfg.fs_type,
                    continue_after_fault: cfg.continue_after_fault,
                    clock_step_ms: None,
                    vm_pause_ms: None,
                };
                let trial = match run_trial(
                    assets,
                    base_disk,
                    cfg.target.clone(),
                    cfg.workload.clone(),
                    crash_spec,
                )
                .await
                {
                    Ok(t) => {
                        consecutive_harness_errors = 0;
                        t
                    }
                    Err(_) => {
                        probe_harness_errors += 1;
                        consecutive_harness_errors += 1;
                        inconclusive_states += 1;
                        sched.observe(
                            &arm,
                            ProbeOutcome::Inconclusive {
                                boot_cost: live_worst_cost,
                                is_kernel_quirk: false,
                            },
                        );
                        continue;
                    }
                };
                let real_boots = u64::from(trial.vm_boots.max(2));
                let tv_ref = trial.report.trial_verdict.as_ref();
                let is_quirk = tv_ref.is_some_and(|tv| tv.coverage.fiemap_quirk);
                let is_inc = tv_ref.is_some_and(|tv| tv.is_inconclusive());
                if is_inc {
                    inconclusive_states += 1;
                    sched.observe(
                        &arm,
                        ProbeOutcome::Inconclusive {
                            boot_cost: real_boots,
                            is_kernel_quirk: is_quirk,
                        },
                    );
                    continue;
                }
                let bug = !trial.report.verdict.passed;
                let novelty_hash = hash_observed_outcome(
                    &trial.report.nbd_summary.post_crash_disk_sha256,
                    trial.recovered.len(),
                    trial.report.verdict.mount_ok,
                    trial.report.nbd_summary.faults_injected,
                    trial.report.verdict.violations.len(),
                    trial.ambiguous_op_indices.len(),
                );
                sched.observe(
                    &arm,
                    ProbeOutcome::Evaluated {
                        novelty_hash,
                        structural_signal: trial.report.nbd_summary.faults_injected,
                        bug_found: bug,
                        boot_cost: real_boots,
                    },
                );
                if bug {
                    failed_states += 1;
                    if first_failure.is_none() {
                        boots_to_first_bug = Some(sched.boots_spent() as usize);
                        if let Some(out_dir) = &cfg.output_dir {
                            fs::create_dir_all(out_dir)?;
                            let sp = out_dir.join("bug.seed");
                            trial.write_bug_seed(&sp, true)?;
                            trial.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                            first_bug_seed_path = Some(sp.display().to_string());
                        }
                        first_failure = Some(trial);
                        if cfg.stop_on_first_failure {
                            break;
                        }
                    }
                } else {
                    passed_states += 1;
                }
            }
            SearchCandidate::Enospc {
                after_op,
                release_before_crash,
            } => {
                let crash_spec = CrashSpec {
                    seed: crash_seed,
                    policy: CrashPolicy::DropAllUnflushed,
                    accel: cfg.accel,
                    freeze_before_flush: None,
                    fault_schedule: None,
                    nested_crash: None,
                    fill_disk_after_op: Some(*after_op),
                    fill_disk_leave_bytes: Some(4096),
                    release_disk_before_crash: *release_before_crash,
                    fs_type: cfg.fs_type,
                    continue_after_fault: cfg.continue_after_fault,
                    clock_step_ms: None,
                    vm_pause_ms: None,
                };
                let trial = match run_trial(
                    assets,
                    base_disk,
                    cfg.target.clone(),
                    cfg.workload.clone(),
                    crash_spec,
                )
                .await
                {
                    Ok(t) => {
                        consecutive_harness_errors = 0;
                        t
                    }
                    Err(_) => {
                        probe_harness_errors += 1;
                        consecutive_harness_errors += 1;
                        inconclusive_states += 1;
                        sched.observe(
                            &arm,
                            ProbeOutcome::Inconclusive {
                                boot_cost: live_worst_cost,
                                is_kernel_quirk: false,
                            },
                        );
                        continue;
                    }
                };
                let real_boots = u64::from(trial.vm_boots.max(2));
                let tv_ref = trial.report.trial_verdict.as_ref();
                let is_quirk = tv_ref.is_some_and(|tv| tv.coverage.fiemap_quirk);
                let is_inc = tv_ref.is_some_and(|tv| tv.is_inconclusive());
                if is_inc {
                    inconclusive_states += 1;
                    sched.observe(
                        &arm,
                        ProbeOutcome::Inconclusive {
                            boot_cost: real_boots,
                            is_kernel_quirk: is_quirk,
                        },
                    );
                    continue;
                }
                let bug = !trial.report.verdict.passed;
                let novelty_hash = hash_observed_outcome(
                    &trial.report.nbd_summary.post_crash_disk_sha256,
                    trial.recovered.len(),
                    trial.report.verdict.mount_ok,
                    1,
                    trial.report.verdict.violations.len(),
                    trial.ambiguous_op_indices.len(),
                );
                sched.observe(
                    &arm,
                    ProbeOutcome::Evaluated {
                        novelty_hash,
                        structural_signal: 1,
                        bug_found: bug,
                        boot_cost: real_boots,
                    },
                );
                if bug {
                    failed_states += 1;
                    if first_failure.is_none() {
                        boots_to_first_bug = Some(sched.boots_spent() as usize);
                        if let Some(out_dir) = &cfg.output_dir {
                            fs::create_dir_all(out_dir)?;
                            let sp = out_dir.join("bug.seed");
                            trial.write_bug_seed(&sp, true)?;
                            trial.write_trace_jsonl(&out_dir.join("trace.jsonl"))?;
                            first_bug_seed_path = Some(sp.display().to_string());
                        }
                        first_failure = Some(trial);
                        if cfg.stop_on_first_failure {
                            break;
                        }
                    }
                } else {
                    passed_states += 1;
                }
            }
        }
    }

    let evaluated = passed_states + failed_states;
    let explicit_search_inc = if evaluated == 0 {
        if inconclusive_states > 0 {
            Some(format!(
                "guided search judged 0 conclusive states ({inconclusive_states} inconclusive, {probe_harness_errors} probe errors); refusing false PASS"
            ))
        } else if enabled_modes.len() == 1
            && enabled_modes.contains(&SearchMode::ReadEio)
            && fiemap_hints.is_empty()
        {
            Some(format!(
                "read-eio requested but FIEMAP captured 0 physically mapped extents (scan_errors={fiemap_scan_errors}, truncated={fiemap_truncated})"
            ))
        } else {
            Some(format!(
                "guided search evaluated 0 conclusive recovery states for budget={} (cut_at={cut_at}, bootstrap_completed={bootstrap_completed})",
                cfg.budget
            ))
        }
    } else {
        None
    };

    let inplace_multipage_barriers = cuts
        .iter()
        .filter(|(_, f)| f.class == BarrierClass::InPlaceMultiPage)
        .count();

    let mut search_notes = Vec::new();
    if fiemap_truncated {
        search_notes.push("fiemap_scan_truncated".to_string());
    }
    if fiemap_scan_errors > 0 {
        search_notes.push(format!("fiemap_scan_errors={fiemap_scan_errors}"));
    }
    if probe_harness_errors > 0 {
        search_notes.push(format!("probe_harness_errors={probe_harness_errors}"));
    }
    let partial_note = if search_notes.is_empty() {
        None
    } else {
        Some(search_notes.join("; "))
    };

    let search_wall_ms = start.elapsed().as_millis() as u64;
    let first_viols = first_failure
        .as_ref()
        .map(|a| a.report.verdict.violations.clone())
        .unwrap_or_default();
    let (search_verdict, _) = TrialVerdict::finalize(
        cfg.target.short_name(),
        cfg.accel,
        cfg.fs_type,
        search_wall_ms,
        Some("guided_search".to_string()),
        first_viols,
        explicit_search_inc,
        CoverageProof {
            ops_attempted: cfg.workload.crash_after_op,
            ops_committed: cut_at + u64::from(bootstrap_completed),
            nbd_writes_workload: trailing_metrics.writes,
            barriers_captured: cuts.len(),
            barriers_evaluated: evaluated,
            barriers_dropped: trailing_metrics.barriers_dropped,
            volatile_bytes_evicted: trailing_metrics.volatile_bytes_evicted,
            trace_events_dropped: trailing_metrics.trace_events_dropped,
            crash_states_evaluated: evaluated,
            crash_states_failed: failed_states,
            partial_coverage_note: partial_note,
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

    let mm_sum = sched.summary();
    let legacy_summary = SearchSummary {
        total_pulls: mm_sum.total_pulls,
        unique_novelties: mm_sum.unique_novelties,
        bugs_found: mm_sum.bugs_found,
        arm_pulls: mm_sum.arm_pulls.clone(),
    };
    let report = GuidedSearchReport {
        schema_version: SCHEMA_VERSION,
        target: cfg.target,
        barriers_analyzed: cuts.len(),
        inplace_multipage_barriers,
        candidates_evaluated: evaluated,
        passed_states,
        failed_states,
        boots_to_first_bug,
        total_wall_ms: search_wall_ms,
        search_summary: legacy_summary,
        multimodal_summary: Some(mm_sum),
        first_bug_seed_path,
        trial_verdict: Some(search_verdict),
    };

    Ok((report, first_failure))
}

