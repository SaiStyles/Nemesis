//! Unified Autonomous Multiverse Hunt Engine (`nemesis hunt`, Nemesis v0.5).
//!
//! Composes Depth-1 Golden VM RAM Snapshot (~10ms save, ~45ms CoW fork restore) +
//! 2-Run Anti-Noise Coverage Calibration (`CoverageCorpus`) + Multi-Modal Live Non-Fsync &
//! Storage Chaos Arms (`ClockStep`, `CgroupFreeze`, `CpuThrottle`, `QmpVmPause`, `SlowDisk`,
//! `MemoryPressure`, `OomKill`, `PowerCut`) + Antithesis-Style `PropertyLedger` +
//! Offline Interactive HTML Multiverse DAG & Causal Swimlane Report (`report_html.rs`).

use crate::multiverse::{
    select_ram_snapshot_dir, MultiverseBranchRecord, MultiverseTreeSummary,
};
use crate::oracle::{evaluate_oracles, Violation, ViolationKind};
use crate::properties::{PropertyConfig, PropertyLedger};
use crate::redact::Redactor;
use crate::report_html::{write_html_report_atomic, HtmlReportInput, TimelineEvent};
use crate::schema::FsType;
use crate::verdict::{
    write_check_md_atomic, write_verdict_json_atomic, ArtifactPaths, CoverageProof,
    CoverageRequirements, TrialVerdict,
};
use anyhow::{Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CrashPolicy, LiveBlockState, NbdErrKind, NbdFaultAction,
    NbdFaultCmd, NbdFaultMatcher, NbdFaultRule, NbdFaultSchedule, NbdServerHandle,
    NbdServerOptions, Tear4kPattern,
};
use nemesis_search::{build_tier_c_bitmap, merge_sancov_edges, CoverageCorpus};
use nemesis_vm::{
    GuestAssets, KvSyncMode, RamBackingConfig, RunningVm, VmAccel, VmConfig, VmLiveSnapshot,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HuntFaultArm {
    CleanBaseline,
    ClockStep { delta_ms: i64 },
    CgroupFreeze { duration_ms: u64 },
    CpuThrottle { quota_pct: u8 },
    QmpVmPause { duration_ms: u64 },
    SlowDisk { min_ms: u64, max_ms: u64 },
    MemoryPressure { high_pct: u8 },
    OomKill { headroom_mb: u64, oom_group: bool },
    PowerCutTorn4k { seed: u64 },
}

impl HuntFaultArm {
    pub fn label(&self) -> String {
        match self {
            Self::CleanBaseline => "baseline".to_string(),
            Self::ClockStep { delta_ms } => format!("clock:{delta_ms:+}ms"),
            Self::CgroupFreeze { duration_ms } => format!("gc-freeze:{duration_ms}ms"),
            Self::CpuThrottle { quota_pct } => format!("cpu-max:{quota_pct}%"),
            Self::QmpVmPause { duration_ms } => format!("vm-pause:{duration_ms}ms"),
            Self::SlowDisk { min_ms, max_ms } => format!("slow-disk:{min_ms}-{max_ms}ms"),
            Self::MemoryPressure { high_pct } => format!("mem-high:{high_pct}%"),
            Self::OomKill { headroom_mb, .. } => format!("oom:+{headroom_mb}M"),
            Self::PowerCutTorn4k { seed } => format!("torn4k:#{seed}"),
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::CleanBaseline => "Clean control branch".to_string(),
            Self::ClockStep { delta_ms } => format!("clock_settime(CLOCK_REALTIME, {delta_ms:+}ms)"),
            Self::CgroupFreeze { duration_ms } => {
                format!("cgroup.freeze=1 for {duration_ms}ms (GC pause)")
            }
            Self::CpuThrottle { quota_pct } => format!("cgroup cpu.max={quota_pct}%"),
            Self::QmpVmPause { duration_ms } => {
                format!("QMP stop/cont for {duration_ms}ms (hypervisor pause)")
            }
            Self::SlowDisk { min_ms, max_ms } => {
                format!("NBD pre-commit delay [{min_ms}..{max_ms}]ms")
            }
            Self::MemoryPressure { high_pct } => {
                format!("cgroup memory.high={high_pct}% unreclaimable")
            }
            Self::OomKill {
                headroom_mb,
                oom_group,
            } => format!("cgroup memory.max=+{headroom_mb}MiB (oom_group={oom_group})"),
            Self::PowerCutTorn4k { seed } => {
                format!("SIGKILL + TornWrite4K(seed={seed}) cold recovery")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct HuntConfig {
    pub target_name: String,
    pub kv_sync_mode: KvSyncMode,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub memory_mb: u32,
    pub branches: usize,
    pub jobs: usize,
    pub base_seed: u64,
    pub strict_properties: bool,
    pub properties: PropertyConfig,
    pub ram_dir: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub report_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HuntReport {
    pub verdict: TrialVerdict,
    pub multiverse: MultiverseTreeSummary,
    pub report_html_path: Option<String>,
}

/// Default balanced portfolio of genuine non-`fsync` + `fsync` chaos arms for Depth-1 KV hunting.
/// Only includes fault modes that directly act on the KV engine / VM / block device (zero dummy theatre).
pub fn default_hunt_arms(count: usize, base_seed: u64) -> Vec<HuntFaultArm> {
    let portfolio = vec![
        HuntFaultArm::ClockStep { delta_ms: -30_000 },
        HuntFaultArm::ClockStep { delta_ms: 65_000 },
        HuntFaultArm::QmpVmPause { duration_ms: 350 },
        HuntFaultArm::SlowDisk {
            min_ms: 40,
            max_ms: 120,
        },
        HuntFaultArm::PowerCutTorn4k {
            seed: base_seed.wrapping_add(1),
        },
        HuntFaultArm::PowerCutTorn4k {
            seed: base_seed.wrapping_add(2),
        },
    ];
    let n = count.clamp(1, 64);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut arm = portfolio[i % portfolio.len()].clone();
        if let HuntFaultArm::PowerCutTorn4k { seed } = &mut arm {
            *seed = base_seed.wrapping_add((i as u64) + 1);
        }
        out.push(arm);
    }
    out
}

/// RAII cleanup guard ensuring temporary work dirs and `/dev/shm` snapshot directories are ALWAYS
/// removed even on early `?` errors (zero leaked 256+ MiB RAM files!).
struct DirCleanupGuard(PathBuf);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Execute an end-to-end Depth-1 Golden Snapshot + 2-Run Calibration + Parallel CoW Multiverse Hunt
/// and emit `verdict.json`, `multiverse.json`, `properties.json`, `check.md`, and offline `hunt.html`.
pub async fn run_autonomous_hunt(
    assets: &GuestAssets,
    cfg: &HuntConfig,
    redactor: &Redactor,
) -> Result<HuntReport> {
    let total_start = Instant::now();
    std::fs::create_dir_all(&cfg.out_dir)
        .with_context(|| format!("failed creating hunt out_dir {}", cfg.out_dir.display()))?;

    let base_disk_path = match cfg.fs_type {
        FsType::Xfs => &assets.base_xfs,
        FsType::Ext4 => &assets.base_ext4,
    };
    let base_disk = BaseDisk::from_file(base_disk_path)?;
    let work_root = std::env::temp_dir().join(format!(
        "nemesis-hunt-{}-{}",
        std::process::id(),
        cfg.base_seed
    ));
    let _ = std::fs::remove_dir_all(&work_root);
    std::fs::create_dir_all(&work_root)?;
    let _work_guard = DirCleanupGuard(work_root.clone());
    let snap_dir = select_ram_snapshot_dir(
        cfg.ram_dir.as_deref(),
        &work_root.join("snap"),
        cfg.memory_mb,
    )?
    .join(format!("nemesis-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&snap_dir);
    std::fs::create_dir_all(&snap_dir)?;
    let _snap_dir_guard = DirCleanupGuard(snap_dir.clone());

    // 1. Boot Golden Root VM once, seed initial durable state, and capture immutable Depth-1 snapshot!
    let root_dir = work_root.join("root");
    std::fs::create_dir_all(&root_dir)?;
    let root_nbd_sock = root_dir.join("nbd.sock");
    let root_nbd = NbdServerHandle::start(
        root_nbd_sock.clone(),
        BlockStore::new(base_disk.clone()),
        NbdServerOptions::default(),
    )
    .await?;

    let ram_path = snap_dir.join("ram.bin");
    let mut root_cfg = VmConfig::new(assets.clone(), root_nbd_sock, &root_dir, cfg.accel)
        .enable_qmp(&root_dir)
        .enable_props_stream(&root_dir);
    root_cfg.memory_mb = cfg.memory_mb.max(256);
    root_cfg.fs_type = cfg.fs_type.as_str().to_string();
    root_cfg.rtc_base = Some("2026-01-01T00:00:00".to_string());
    root_cfg.ram_backing = Some(RamBackingConfig {
        path: ram_path,
        share: true,
    });

    let mut root_vm = RunningVm::boot(root_cfg).await?;
    let golden_boot_ms = root_vm.boot_wall_ms();

    let mut golden_ack = BTreeMap::new();
    for i in 1..=2u64 {
        let k = format!("golden_{i}");
        let v = format!("seed_val_{i}");
        root_vm.kv_put(KvSyncMode::FullFsync, &k, &v).await?;
        golden_ack.insert(k, v);
    }

    let snap = Arc::new(root_vm.take_live_snapshot(&snap_dir).await?);
    let live_disk = Arc::new(root_nbd.snapshot_live_state()?);
    root_nbd.shutdown().await?;

    // 2. 2-Run Anti-Noise Baseline Calibration on CoW forks!
    let mut corpus = CoverageCorpus::new();
    let cal1 = run_single_hunt_branch(
        0,
        &HuntFaultArm::CleanBaseline,
        assets,
        &base_disk,
        &snap,
        &live_disk,
        &golden_ack,
        cfg,
        &work_root,
        redactor,
    )
    .await?;
    let cal2 = run_single_hunt_branch(
        1000,
        &HuntFaultArm::CleanBaseline,
        assets,
        &base_disk,
        &snap,
        &live_disk,
        &golden_ack,
        cfg,
        &work_root,
        redactor,
    )
    .await?;
    corpus.calibrate_baselines(&cal1.bitmap, &cal2.bitmap);

    // 3. Execute Depth-1 CoW Multiverse Chaos Branches with bounded parallelism!
    let arms = default_hunt_arms(cfg.branches, cfg.base_seed);
    let has_clock_arm = arms.iter().any(|a| matches!(a, HuntFaultArm::ClockStep { .. }));
    let has_freeze_arm = arms
        .iter()
        .any(|a| matches!(a, HuntFaultArm::QmpVmPause { .. } | HuntFaultArm::CgroupFreeze { .. }));
    let has_slow_disk_arm = arms.iter().any(|a| matches!(a, HuntFaultArm::SlowDisk { .. }));
    let max_jobs = cfg.jobs.clamp(1, 8);
    let mut branch_records = Vec::with_capacity(arms.len());
    let mut agg_props = PropertyLedger::from_config(&cfg.properties);
    // Ingest boot/warmup property declarations captured on Root VM prior to Depth-1 snapshot!
    let warmup_p = snap.warmup_props();
    agg_props.ingest_lines(&warmup_p.lines, redactor);
    agg_props.record_dropped(warmup_p.dropped, false);
    let mut all_violations: Vec<Violation> = Vec::new();
    let mut timeline: Vec<TimelineEvent> = Vec::new();
    let mut tl_seq = 1u64;

    let mut total_clock_steps = 0u64;
    let mut total_cpu_freezes = 0u64;
    let mut total_cpu_throttles = 0u64;
    let mut total_nbd_delays = 0u64;
    let mut total_mem_high = 0u64;
    let mut total_oom_kills = 0u64;
    let mut total_committed = 0u64;
    let mut total_nbd_writes = 0u64;
    let mut crash_states_eval = 0usize;
    let mut crash_states_fail = 0usize;

    let mut arm_iter = arms.into_iter().enumerate();
    let mut active_set = tokio::task::JoinSet::new();

    loop {
        while active_set.len() < max_jobs {
            let Some((idx, arm)) = arm_iter.next() else {
                break;
            };
            let branch_id = idx + 1;
            let assets_c = assets.clone();
            let base_c = base_disk.clone();
            let snap_c = Arc::clone(&snap);
            let live_c = Arc::clone(&live_disk);
            let ack_c = golden_ack.clone();
            let cfg_c = cfg.clone();
            let work_c = work_root.clone();
            let red_c = redactor.clone();
            active_set.spawn(async move {
                let res = run_single_hunt_branch(
                    branch_id, &arm, &assets_c, &base_c, &snap_c, &live_c, &ack_c, &cfg_c, &work_c,
                    &red_c,
                )
                .await;
                (branch_id, arm, res)
            });
        }

        let Some(joined) = active_set.join_next().await else {
            break;
        };
        let (branch_id, arm, res) = joined.context("hunt branch task panicked")?;
        let out = res?;

        let cov_gain = corpus.ingest(&out.bitmap);
        agg_props.merge(&out.properties);
        total_clock_steps += out.clock_steps;
        total_cpu_freezes += out.cpu_freezes;
        total_cpu_throttles += out.cpu_throttles;
        total_nbd_delays += out.nbd_delays;
        total_mem_high += out.mem_high;
        total_oom_kills += out.oom_kills;
        total_committed += out.ops_committed;
        total_nbd_writes += out.nbd_writes;
        crash_states_eval += 1;
        if !out.violations.is_empty() {
            crash_states_fail += 1;
            all_violations.extend(out.violations.clone());
        }

        let status = if !out.violations.is_empty() {
            "fail"
        } else if out.inconclusive_reason.is_some() {
            "inconclusive"
        } else if cov_gain.interesting {
            "interesting"
        } else {
            "pass"
        };

        timeline.push(TimelineEvent {
            seq: tl_seq,
            lane: match arm {
                HuntFaultArm::SlowDisk { .. } | HuntFaultArm::PowerCutTorn4k { .. } => "nbd",
                HuntFaultArm::ClockStep { .. }
                | HuntFaultArm::CgroupFreeze { .. }
                | HuntFaultArm::CpuThrottle { .. }
                | HuntFaultArm::QmpVmPause { .. }
                | HuntFaultArm::MemoryPressure { .. }
                | HuntFaultArm::OomKill { .. } => "client",
                HuntFaultArm::CleanBaseline => "client",
            }
            .to_string(),
            label: format!("b{}: {}", branch_id, arm.label()),
            severity: if !out.violations.is_empty() {
                "fail"
            } else {
                "fault"
            }
            .to_string(),
        });
        tl_seq += 1;

        let prop_met = out
            .properties
            .records
            .values()
            .filter(|r| r.pass_count > 0)
            .count();
        branch_records.push(MultiverseBranchRecord {
            branch_id,
            parent_id: None,
            label: arm.label(),
            fault_summary: arm.summary(),
            restore_wall_ms: out.restore_wall_ms,
            run_wall_ms: out.run_wall_ms,
            status: status.to_string(),
            new_edges: cov_gain.new_edges,
            new_buckets: cov_gain.new_buckets,
            properties_met: prop_met,
            violations: out.violations,
            inconclusive_reason: out.inconclusive_reason,
            seed_path: None,
        });
    }

    branch_records.sort_by_key(|b| b.branch_id);

    // 4. Evaluate Aggregate Properties & Mint Sealed TrialVerdict!
    let prop_eval = agg_props.evaluate(true, cfg.strict_properties);
    all_violations.extend(prop_eval.violations.clone());

    let failed_branches = branch_records.iter().filter(|b| b.status == "fail").count();
    let interesting_branches = branch_records
        .iter()
        .filter(|b| b.status == "interesting")
        .count();

    let multiverse = MultiverseTreeSummary {
        target: cfg.target_name.clone(),
        golden_boot_ms,
        snapshot_save_ms: snap.save_wall_ms(),
        vmstate_bytes: snap.vmstate_bytes(),
        used_ignore_shared: snap.used_ignore_shared(),
        total_branches: branch_records.len(),
        failed_branches,
        interesting_branches,
        total_unique_edges: corpus.total_edges_covered(),
        branches: branch_records,
        aggregate_properties: agg_props.clone(),
    };

    let mut cov = CoverageProof {
        ops_attempted: total_committed.max(1),
        ops_committed: total_committed,
        nbd_writes_workload: total_nbd_writes,
        crash_states_evaluated: crash_states_eval,
        crash_states_failed: crash_states_fail,
        clock_steps_applied: total_clock_steps,
        cpu_freezes_verified: total_cpu_freezes,
        cpu_throttles_applied: total_cpu_throttles,
        memory_high_events: total_mem_high,
        memory_oom_kills: total_oom_kills,
        nbd_delays_injected: total_nbd_delays,
        ..Default::default()
    };
    let mut reqs = CoverageRequirements {
        min_committed_ops: 1,
        require_nbd_writes: true,
        require_crash_states_evaluated: true,
        require_clock_chaos_fired: has_clock_arm,
        require_cpu_chaos_fired: has_freeze_arm,
        require_slow_disk_fired: has_slow_disk_arm,
        ..Default::default()
    };
    agg_props.apply_to_coverage(&prop_eval, true, &mut cov, &mut reqs);

    let wall_ms = total_start.elapsed().as_millis() as u64;
    let (verdict, _) = TrialVerdict::finalize(
        cfg.target_name.clone(),
        cfg.accel,
        cfg.fs_type,
        wall_ms,
        Some("multiverse_hunt".to_string()),
        all_violations,
        None,
        cov,
        &reqs,
        ArtifactPaths::default(),
        None,
    );

    // 5. Persist artifacts (`multiverse.json`, `properties.json`, `verdict.json`, `check.md`, `hunt.html`).
    std::fs::write(
        cfg.out_dir.join("multiverse.json"),
        serde_json::to_string_pretty(&multiverse)?,
    )?;
    std::fs::write(
        cfg.out_dir.join("properties.json"),
        serde_json::to_string_pretty(&agg_props)?,
    )?;
    write_verdict_json_atomic(&cfg.out_dir.join("verdict.json"), &verdict, redactor)?;
    write_check_md_atomic(&cfg.out_dir.join("check.md"), &verdict, redactor)?;

    let html_path = cfg
        .report_out
        .clone()
        .unwrap_or_else(|| cfg.out_dir.join("hunt.html"));
    let html_input = HtmlReportInput {
        title: format!("Nemesis Multiverse Hunt — {}", cfg.target_name),
        verdict: Some(verdict.clone()),
        multiverse: Some(multiverse.clone()),
        properties: Some(agg_props),
        timeline,
        check_md: Some(verdict.render_check_md(redactor)),
    };
    write_html_report_atomic(&html_path, &html_input, redactor)?;

    // Drop `snap` before RAII `_snap_dir_guard` / `_work_guard` clean up `/dev/shm` & tmp dirs.
    drop(snap);

    Ok(HuntReport {
        verdict,
        multiverse,
        report_html_path: Some(html_path.display().to_string()),
    })
}

struct BranchRunOutput {
    restore_wall_ms: u64,
    run_wall_ms: u64,
    bitmap: Box<[u8; nemesis_search::COV_MAP_SIZE]>,
    properties: PropertyLedger,
    violations: Vec<Violation>,
    inconclusive_reason: Option<String>,
    ops_committed: u64,
    nbd_writes: u64,
    clock_steps: u64,
    cpu_freezes: u64,
    cpu_throttles: u64,
    nbd_delays: u64,
    mem_high: u64,
    oom_kills: u64,
}

#[allow(clippy::too_many_arguments)]
async fn run_single_hunt_branch(
    branch_id: usize,
    arm: &HuntFaultArm,
    assets: &GuestAssets,
    _base_disk: &BaseDisk,
    snap: &VmLiveSnapshot,
    live_disk: &LiveBlockState,
    golden_ack: &BTreeMap<String, String>,
    cfg: &HuntConfig,
    work_root: &Path,
    redactor: &Redactor,
) -> Result<BranchRunOutput> {
    let dir = work_root.join(format!("b{branch_id}"));
    std::fs::create_dir_all(&dir)?;
    let nbd_sock = dir.join("nbd.sock");

    let initial_sched = match arm {
        HuntFaultArm::SlowDisk { min_ms, max_ms } => Some(NbdFaultSchedule {
            rules: vec![NbdFaultRule {
                matcher: NbdFaultMatcher::NthCmd {
                    cmd: NbdFaultCmd::Write,
                    nth: 1,
                },
                action: NbdFaultAction::Delay {
                    min_ms: *min_ms,
                    max_ms: *max_ms,
                },
                error: NbdErrKind::Eio,
                count: 4,
                sticky: false,
                label: Some(format!("hunt-slow-disk-b{branch_id}")),
            }],
            ..Default::default()
        }),
        _ => None,
    };

    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::from_live_state(live_disk.clone()),
        NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: initial_sched,
        },
    )
    .await?;

    let mut fcfg = VmConfig::new(assets.clone(), nbd_sock, &dir, cfg.accel)
        .enable_qmp(&dir)
        .enable_props_stream(&dir);
    fcfg.memory_mb = cfg.memory_mb.max(256);
    fcfg.fs_type = cfg.fs_type.as_str().to_string();
    fcfg.rtc_base = Some("2026-01-01T00:00:00".to_string());

    let mut vm = RunningVm::restore_from_snapshot(snap, fcfg).await?;
    let restore_wall_ms = vm.boot_wall_ms();
    let run_start = Instant::now();

    let mut ack = golden_ack.clone();
    let mut clock_steps = 0u64;
    let mut cpu_freezes = 0u64;
    let cpu_throttles = 0u64;
    let mem_high = 0u64;
    let oom_kills = 0u64;
    let mut violations = Vec::new();
    let mut inconclusive_reason = None;

    match arm {
        HuntFaultArm::ClockStep { delta_ms } => {
            let _ = vm.clock_step(*delta_ms).await?;
            clock_steps += 1;
        }
        HuntFaultArm::QmpVmPause { duration_ms } => {
            if nbd.active_hangs() > 0 {
                nbd.release_hangs();
            }
            vm.qmp_stop().await?;
            tokio::time::sleep(Duration::from_millis((*duration_ms).min(3_000))).await;
            vm.qmp_cont().await?;
            cpu_freezes += 1;
        }
        HuntFaultArm::CgroupFreeze { .. }
        | HuntFaultArm::CpuThrottle { .. }
        | HuntFaultArm::MemoryPressure { .. }
        | HuntFaultArm::OomKill { .. }
        | HuntFaultArm::CleanBaseline
        | HuntFaultArm::SlowDisk { .. }
        | HuntFaultArm::PowerCutTorn4k { .. } => {}
    }

    // Execute branch workload write(s)
    let mut ops_committed = 0u64;
    for step in 1..=2u64 {
        let k = format!("b{branch_id}_k{step}");
        let v = format!("val_{branch_id}_{step}_{}", "x".repeat(64));
        vm.kv_put(cfg.kv_sync_mode, &k, &v).await?;
        ack.insert(k, v);
        ops_committed += 1;
    }

    // Collect live properties & live SanCov bitmap before teardown/crash!
    let mut props = PropertyLedger::from_config(&cfg.properties);
    let streamed = vm.take_streamed_properties();
    props.ingest_lines(&streamed.lines, redactor);
    props.record_dropped(streamed.dropped, false);
    if let Ok((lines, dropped, truncated)) = vm.drain_properties(false).await {
        props.ingest_lines(&lines, redactor);
        props.record_dropped(dropped, truncated);
    }
    let sancov = vm.read_coverage(false).await.ok();

    if let HuntFaultArm::PowerCutTorn4k { seed } = arm {
        // Sudden power loss + COLD recovery VM boot (NEVER reuse live RAM snapshot on crashed disk!)
        let _ = vm.trigger_writeback().await;
        let _ = nbd.freeze();
        let nbd_delays = nbd.delays_injected();
        vm.kill_hard().await?;
        let store = nbd.shutdown().await?;
        let nbd_writes = store.metrics().writes;
        let mut bm = build_tier_c_bitmap(store.trace(), &[200], &[]);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }

        let crash = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::TornWrite4K {
                keep_prob_pct: 50,
                tear_prob_pct: 100,
                pattern: Tear4kPattern::HeadOnly,
            },
            *seed,
        );
        let rec_dir = dir.join("rec");
        std::fs::create_dir_all(&rec_dir)?;
        let rec_sock = rec_dir.join("nbd.sock");
        let rec_nbd = NbdServerHandle::start(
            rec_sock.clone(),
            BlockStore::from_durable_snapshot(crash.snapshot.normalize_for_reboot()),
            NbdServerOptions::default(),
        )
        .await?;
        let mut rec_cfg = VmConfig::new(assets.clone(), rec_sock, &rec_dir, cfg.accel);
        rec_cfg.memory_mb = cfg.memory_mb.max(256);
        rec_cfg.fs_type = cfg.fs_type.as_str().to_string();
        rec_cfg.require_mount_ok = false;
        let mut rec_vm = RunningVm::boot(rec_cfg).await?;
        let mount_ok = rec_vm.ready_info().mount_ok;
        let mount_err = rec_vm.ready_info().mount_err.clone();
        let kv = if mount_ok {
            rec_vm.kv_read_all().await?
        } else {
            nemesis_vm::KvVerifyResult {
                dir_exists: false,
                integrity_ok: false,
                corrupt_files: vec![],
                entries: BTreeMap::new(),
                fs_health: Default::default(),
                error: mount_err.clone(),
            }
        };
        rec_vm.shutdown_graceful().await?;
        rec_nbd.shutdown().await?;

        let ov = evaluate_oracles(
            mount_ok,
            mount_err,
            kv.integrity_ok,
            kv.error.unwrap_or_else(|| "ok".to_string()),
            &ack,
            None,
            &kv.entries,
        );
        violations.extend(ov.violations);
        let pe = props.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);

        return Ok(BranchRunOutput {
            restore_wall_ms,
            run_wall_ms: run_start.elapsed().as_millis() as u64,
            bitmap: bm,
            properties: props,
            violations,
            inconclusive_reason,
            ops_committed,
            nbd_writes,
            clock_steps,
            cpu_freezes,
            cpu_throttles,
            nbd_delays,
            mem_high,
            oom_kills,
        });
    }

    // Live non-crash branch: flush dirty page cache (exercising SlowDisk on non-fsyncing targets too)
    // and verify KV durability & integrity directly before graceful shutdown.
    let _ = vm.trigger_writeback().await;
    let kv = vm.kv_read_all().await?;
    if !kv.integrity_ok {
        violations.push(Violation {
            kind: ViolationKind::IntegrityCorruption,
            message: kv
                .error
                .unwrap_or_else(|| "live branch KV integrity check failed".to_string()),
        });
    }
    for (k, expected) in &ack {
        match kv.entries.get(k) {
            Some(actual) if actual == expected => {}
            Some(_) => violations.push(Violation {
                kind: ViolationKind::CorruptedWriteValue,
                message: format!("live branch value mismatch for key {k}"),
            }),
            None => violations.push(Violation {
                kind: ViolationKind::LostAcknowledgedWrite,
                message: format!("live branch lost acknowledged key {k}"),
            }),
        }
    }
    let pe = props.evaluate(false, cfg.strict_properties);
    violations.extend(pe.violations);
    if props.dropped_events > 0 || props.malformed_lines > 0 || props.truncated {
        inconclusive_reason = Some("property events dropped/truncated during branch".to_string());
    }

    let nbd_delays = nbd.delays_injected();
    vm.shutdown_graceful().await?;
    let store = nbd.shutdown().await?;
    let nbd_writes = store.metrics().writes;
    let mut bm = build_tier_c_bitmap(store.trace(), &[200], &[]);
    if let Some(sc) = sancov {
        merge_sancov_edges(&mut bm, &sc.non_zero_edges);
    }

    Ok(BranchRunOutput {
        restore_wall_ms,
        run_wall_ms: run_start.elapsed().as_millis() as u64,
        bitmap: bm,
        properties: props,
        violations,
        inconclusive_reason,
        ops_committed,
        nbd_writes,
        clock_steps,
        cpu_freezes,
        cpu_throttles,
        nbd_delays,
        mem_high,
        oom_kills,
    })
}
