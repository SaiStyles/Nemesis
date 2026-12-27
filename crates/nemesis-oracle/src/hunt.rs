//! Unified Adaptive Coverage-Guided Multiverse Hunt Engine (`nemesis hunt`, Nemesis v0.5).
//!
//! Composes:
//! - Depth-1 Golden VM RAM Snapshot (~10ms save via `x-ignore-shared`/`mapped-ram`, ~50ms CoW fork restore)
//! - Support for BOTH built-in KV targets (`--target kv-full-fsync` / `kv-naive`) AND real unmodified
//!   `[service]` binaries, `pack_dir`s, and rootless OCI container pods (`--config nemesis.toml`) across
//!   `[workload.webhook]`, `[workload.http]` ledger, `[workload.fuzz]`, and `[workload.byo]`!
//! - 2-Run Anti-Noise Coverage Calibration (`CoverageCorpus` 64 KiB bitmap + Entropic rarity + live SanCov)
//! - Adaptive UCB1 Steering (`Ucb1Scheduler<HuntArmFamily>`) driven by coverage novelty (`new_edges`,
//!   `new_buckets`, rarity), `sometimes`-property guidance improvements, and bug discoveries!
//! - Full Multi-Modal Non-`fsync` & Storage Chaos Arms (`ClockStep`, `QmpVmPause`, `CgroupFreeze`,
//!   `CpuThrottle`, `MemoryPressure`, `OomKill` + Kubernetes-style restart, `SlowDisk`, `PowerCut`)
//! - Antithesis-Style `PropertyLedger` + Offline Interactive HTML Multiverse DAG & Swimlane Report.

use crate::artifacts::ArtifactResolver;
use crate::http_gate::{
    build_byo_env, build_service_redactor_with_fuzz, cap_jobs_for_memory, classify_http_attempt,
    classify_webhook_attempt, clear_http_v05_live_chaos, drain_vm_properties,
    evaluate_byo_recovery_candidate, evaluate_fuzz_recovery_candidate,
    evaluate_http_recovery_candidate, evaluate_webhook_recovery_candidate, format_byo_receipts,
    parse_method_path, plan_transfers, plan_webhook_events, query_ledger_snapshot,
    query_webhook_observation, render_template, resolve_and_verify_service_disks,
    resolve_byo_exec_target, send_http_via_vm, start_service_stack_with_mocks, ByoReceipt,
    HttpFaultsSpec, HttpGateConfig, HttpV05Evidence, ResolvedServiceDisks,
};
use crate::http_stateful::{
    classify_http_stateful_outcome, evaluate_http_stateful_history, generate_http_stateful_plan,
};
use crate::ledger::{evaluate_ledger_oracle, LedgerSpec, TransferAttempt, TransferOutcome};
use crate::linearizability::{HistoryOp, OpOutcome};
use crate::multiverse::{select_ram_snapshot_dir, MultiverseBranchRecord, MultiverseTreeSummary};
use crate::oracle::{evaluate_oracles, Violation, ViolationKind};
use crate::properties::{PropertyConfig, PropertyLedger};
use crate::redact::Redactor;
use crate::report_html::{write_html_report_atomic, HtmlReportInput, TimelineEvent};
use crate::schema::FsType;
use crate::verdict::{
    write_check_md_atomic, write_verdict_json_atomic, ArtifactPaths, CoverageProof,
    CoverageRequirements, TrialVerdict,
};
use crate::webhook::{evaluate_webhook_oracle, WebhookAttempt, WebhookOutcome};
use anyhow::{Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CrashPolicy, LiveBlockState, NbdErrKind, NbdFaultAction,
    NbdFaultCmd, NbdFaultMatcher, NbdFaultRule, NbdFaultSchedule, NbdServerHandle,
    NbdServerOptions, Tear4kPattern,
};
use nemesis_protocol::CmdStreamEventKind;
use nemesis_search::{
    build_tier_c_bitmap, merge_sancov_edges, CoverageCorpus, SearchArm, Ucb1Scheduler,
};
use nemesis_vm::{
    GuestAssets, KvSyncMode, RamBackingConfig, RunningVm, VmAccel, VmConfig, VmLiveSnapshot,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Chaos arm family steered adaptively by `Ucb1Scheduler<HuntArmFamily>` based on coverage gain,
/// `sometimes` guidance progress, and bug discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HuntArmFamily {
    PowerCut,
    ClockBackward,
    ClockForward,
    QmpVmPause,
    SlowDisk,
    CgroupFreeze,
    CpuThrottle,
    MemoryPressure,
    OomKill,
}

impl SearchArm for HuntArmFamily {}

impl HuntArmFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PowerCut => "power_cut",
            Self::ClockBackward => "clock_backward",
            Self::ClockForward => "clock_forward",
            Self::QmpVmPause => "qmp_vm_pause",
            Self::SlowDisk => "slow_disk",
            Self::CgroupFreeze => "cgroup_freeze",
            Self::CpuThrottle => "cpu_throttle",
            Self::MemoryPressure => "memory_pressure",
            Self::OomKill => "oom_kill",
        }
    }

    pub fn prior(self) -> f64 {
        match self {
            Self::PowerCut => 0.90,
            Self::CgroupFreeze => 0.80,
            Self::ClockForward => 0.78,
            Self::SlowDisk => 0.76,
            Self::ClockBackward => 0.74,
            Self::QmpVmPause => 0.72,
            Self::OomKill => 0.70,
            Self::CpuThrottle => 0.66,
            Self::MemoryPressure => 0.62,
        }
    }

    /// Deterministically materialize concrete fault parameters for the `pull_idx`-th pull of this family.
    pub fn materialize(self, base_seed: u64, pull_idx: usize, branch_id: usize) -> HuntFaultArm {
        let seed = base_seed
            .wrapping_add((branch_id as u64).wrapping_mul(0x9e37_79b9))
            .wrapping_add(pull_idx as u64);
        match self {
            Self::PowerCut => match pull_idx % 3 {
                0 => HuntFaultArm::PowerCutDrop { seed },
                1 => HuntFaultArm::PowerCutTorn4k {
                    seed,
                    tail_only: false,
                },
                _ => HuntFaultArm::PowerCutTorn4k {
                    seed,
                    tail_only: true,
                },
            },
            Self::ClockBackward => {
                const DELTAS: [i64; 3] = [-30_000, -120_000, -300_000];
                HuntFaultArm::ClockStep {
                    delta_ms: DELTAS[pull_idx % DELTAS.len()],
                }
            }
            Self::ClockForward => {
                const DELTAS: [i64; 3] = [65_000, 300_000, 3_600_000];
                HuntFaultArm::ClockStep {
                    delta_ms: DELTAS[pull_idx % DELTAS.len()],
                }
            }
            Self::QmpVmPause => {
                const DURS: [u64; 3] = [300, 550, 900];
                HuntFaultArm::QmpVmPause {
                    duration_ms: DURS[pull_idx % DURS.len()],
                }
            }
            Self::SlowDisk => {
                const RANGES: [(u64, u64); 3] = [(40, 120), (80, 200), (120, 300)];
                let (min_ms, max_ms) = RANGES[pull_idx % RANGES.len()];
                HuntFaultArm::SlowDisk { min_ms, max_ms }
            }
            Self::CgroupFreeze => {
                const DURS: [u64; 3] = [250, 500, 850];
                HuntFaultArm::CgroupFreeze {
                    duration_ms: DURS[pull_idx % DURS.len()],
                }
            }
            Self::CpuThrottle => {
                const PCTS: [u8; 3] = [15, 10, 25];
                HuntFaultArm::CpuThrottle {
                    quota_pct: PCTS[pull_idx % PCTS.len()],
                }
            }
            Self::MemoryPressure => {
                const PCTS: [u8; 3] = [80, 65, 90];
                HuntFaultArm::MemoryPressure {
                    high_pct: PCTS[pull_idx % PCTS.len()],
                }
            }
            Self::OomKill => {
                const HEADROOMS: [(u64, bool); 3] = [(4, true), (2, false), (8, true)];
                let (headroom_mb, oom_group) = HEADROOMS[pull_idx % HEADROOMS.len()];
                HuntFaultArm::OomKill {
                    headroom_mb,
                    oom_group,
                }
            }
        }
    }
}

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
    PowerCutDrop { seed: u64 },
    PowerCutTorn4k { seed: u64, tail_only: bool },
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
            Self::PowerCutDrop { seed } => format!("power-cut:#{}", seed % 10_000),
            Self::PowerCutTorn4k { seed, tail_only } => format!(
                "torn4k-{}:#{}",
                if *tail_only { "tail" } else { "head" },
                seed % 10_000
            ),
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::CleanBaseline => "Clean control branch".to_string(),
            Self::ClockStep { delta_ms } => format!("clock_settime(CLOCK_REALTIME, {delta_ms:+}ms)"),
            Self::CgroupFreeze { duration_ms } => {
                format!("cgroup.freeze=1 for {duration_ms}ms overlapping live traffic")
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
            } => format!("cgroup memory.max=+{headroom_mb}MiB (oom_group={oom_group}) + restart"),
            Self::PowerCutDrop { seed } => {
                format!("SIGKILL + DropAllUnflushed(seed={seed}) cold recovery")
            }
            Self::PowerCutTorn4k { seed, tail_only } => format!(
                "SIGKILL + TornWrite4K({}, seed={seed}) cold recovery",
                if *tail_only { "TailOnly" } else { "HeadOnly" }
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HuntConfig {
    pub target_name: String,
    pub kv_sync_mode: KvSyncMode,
    /// When `Some(...)`, boots this real `[service]` binary / pack / OCI container pod into the
    /// Golden VM Snapshot and hunts it across parallel ~50ms CoW forks!
    pub service_gate: Option<HttpGateConfig>,
    /// Optional pre-loaded base disk matching `service_gate` (e.g. `base-ext4-256m.img` or `base-xfs-320m.img`).
    pub base_disk_override: Option<Arc<BaseDisk>>,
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

/// RAII cleanup guard ensuring temporary work dirs and `/dev/shm` snapshot directories are ALWAYS
/// removed even on early `?` errors (zero leaked 256+ MiB RAM files!).
struct DirCleanupGuard(PathBuf);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Execute an end-to-end Depth-1 Golden Snapshot + 2-Run Calibration + Adaptive UCB1
/// Coverage-Guided Parallel CoW Multiverse Hunt (for BOTH built-in KV targets AND real
/// `[service]` binaries/OCI container pods!) and emit `verdict.json`, `multiverse.json`,
/// `properties.json`, `check.md`, and offline interactive `hunt.html`.
pub async fn run_autonomous_hunt(
    assets: &GuestAssets,
    cfg: &HuntConfig,
    redactor: &Redactor,
) -> Result<HuntReport> {
    let total_start = Instant::now();
    std::fs::create_dir_all(&cfg.out_dir)
        .with_context(|| format!("failed creating hunt out_dir {}", cfg.out_dir.display()))?;

    let eff_redactor = if let Some(sg) = &cfg.service_gate {
        build_service_redactor_with_fuzz(&sg.service, sg.fuzz.as_ref())
    } else {
        redactor.clone()
    };

    let base_disk: BaseDisk = if let Some(bd) = &cfg.base_disk_override {
        bd.as_ref().clone()
    } else {
        let base_disk_path = match cfg.fs_type {
            FsType::Xfs => &assets.base_xfs,
            FsType::Ext4 => &assets.base_ext4,
        };
        BaseDisk::from_file(base_disk_path)?
    };

    let effective_mem_mb = cfg
        .service_gate
        .as_ref()
        .map(|g| g.service.memory_mb)
        .unwrap_or(cfg.memory_mb)
        .max(256);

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
        effective_mem_mb,
    )?
    .join(format!("nemesis-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&snap_dir);
    std::fs::create_dir_all(&snap_dir)?;
    let _snap_dir_guard = DirCleanupGuard(snap_dir.clone());

    let resolved_disks_opt: Option<Arc<ResolvedServiceDisks>> = if let Some(sg) = &cfg.service_gate
    {
        let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
        let resolver = ArtifactResolver::new(cache_dir.map(Path::to_path_buf), None);
        Some(Arc::new(resolve_and_verify_service_disks(
            &sg.service,
            &resolver,
            true,
        )?))
    } else {
        None
    };

    // 1. Boot Golden Root VM ONCE, start real [service] stack or KV seed, and capture Depth-1 snapshot!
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
    let rtc_base = cfg
        .service_gate
        .as_ref()
        .and_then(|g| g.faults.rtc_base.clone())
        .or_else(|| Some("2026-01-01T00:00:00".to_string()));
    let mut root_cfg = VmConfig::new(assets.clone(), root_nbd_sock, &root_dir, cfg.accel)
        .enable_qmp(&root_dir)
        .enable_props_stream(&root_dir);
    root_cfg.memory_mb = effective_mem_mb;
    root_cfg.fs_type = cfg.fs_type.as_str().to_string();
    root_cfg.rtc_base = rtc_base.clone();
    root_cfg.ram_backing = Some(RamBackingConfig {
        path: ram_path,
        share: true,
    });
    if let Some(rd) = &resolved_disks_opt {
        root_cfg.tools_disk = rd.tools_disk.clone();
        root_cfg.container_disks = rd.container_disks.clone();
    }

    let mut root_vm = RunningVm::boot(root_cfg).await?;
    let golden_boot_ms = root_vm.boot_wall_ms();

    let mut golden_ack = BTreeMap::new();
    let mut mock_endpoints_root = BTreeMap::new();
    if let (Some(sg), Some(rd)) = (&cfg.service_gate, &resolved_disks_opt) {
        mock_endpoints_root = start_service_stack_with_mocks(
            &mut root_vm,
            &sg.service,
            rd,
            sg.accel,
            false,
            true,
            &[],
        )
        .await?;
        // For Payment Ledger services, seed initial accounts ONCE in Golden Root so every fork starts warm!
        if sg.webhook.is_none() && sg.byo.is_none() && sg.fuzz.is_none() {
            let base_url = format!("http://127.0.0.1:{}", sg.service.effective_port());
            let (seed_method, seed_path) = parse_method_path(&sg.workload.http.seed)?;
            let seed_url = format!("{base_url}{seed_path}");
            for acct in &sg.workload.accounts {
                let body = render_template(
                    &sg.workload.http.seed_body,
                    &[
                        ("account", acct.clone()),
                        ("initial_balance", sg.workload.initial_balance.to_string()),
                    ],
                );
                let (_, resp) = send_http_via_vm(
                    &mut root_vm,
                    &seed_method,
                    &seed_url,
                    &sg.service.headers,
                    &body,
                    1,
                    5_000,
                )
                .await?;
                let ok = resp
                    .as_ref()
                    .is_some_and(|r| matches!(r.status, Some(200..=299)));
                anyhow::ensure!(ok, "golden root account seed failed for {acct:?}: {resp:?}");
            }
        }
        let _ = root_vm.trigger_writeback().await;
    } else {
        for i in 1..=2u64 {
            let k = format!("golden_{i}");
            let v = format!("seed_val_{i}");
            root_vm.kv_put(KvSyncMode::FullFsync, &k, &v).await?;
            golden_ack.insert(k, v);
        }
    }

    let snap = Arc::new(root_vm.take_live_snapshot(&snap_dir).await?);
    let live_disk = Arc::new(root_nbd.snapshot_live_state()?);
    root_nbd.shutdown().await?;

    // 2. 2-Run Anti-Noise Baseline Calibration on CoW forks!
    let mut corpus = CoverageCorpus::new();
    let cal1 = run_hunt_branch_dispatch(
        0,
        &HuntFaultArm::CleanBaseline,
        assets,
        &snap,
        &live_disk,
        &golden_ack,
        resolved_disks_opt.as_deref(),
        &mock_endpoints_root,
        rtc_base.as_deref(),
        effective_mem_mb,
        cfg,
        &work_root,
        &eff_redactor,
    )
    .await?;
    let cal2 = run_hunt_branch_dispatch(
        1000,
        &HuntFaultArm::CleanBaseline,
        assets,
        &snap,
        &live_disk,
        &golden_ack,
        resolved_disks_opt.as_deref(),
        &mock_endpoints_root,
        rtc_base.as_deref(),
        effective_mem_mb,
        cfg,
        &work_root,
        &eff_redactor,
    )
    .await?;
    corpus.calibrate_baselines(&cal1.bitmap, &cal2.bitmap);

    // 3. Adaptive Coverage + `sometimes`-Guidance UCB1 Exploration Waves!
    let eligible_families: Vec<HuntArmFamily> = if let Some(sg) = &cfg.service_gate {
        let mut fams = vec![
            HuntArmFamily::PowerCut,
            HuntArmFamily::ClockForward,
            HuntArmFamily::ClockBackward,
            HuntArmFamily::QmpVmPause,
            HuntArmFamily::SlowDisk,
        ];
        if !sg.service.oneshot {
            fams.push(HuntArmFamily::CgroupFreeze);
            fams.push(HuntArmFamily::CpuThrottle);
            fams.push(HuntArmFamily::MemoryPressure);
            if sg.faults.oom_kill {
                fams.push(HuntArmFamily::OomKill);
            }
        }
        fams
    } else {
        vec![
            HuntArmFamily::PowerCut,
            HuntArmFamily::ClockForward,
            HuntArmFamily::ClockBackward,
            HuntArmFamily::QmpVmPause,
            HuntArmFamily::SlowDisk,
        ]
    };

    let priors: Vec<(HuntArmFamily, f64)> = eligible_families
        .iter()
        .map(|&f| (f, f.prior()))
        .collect();
    let mut scheduler = Ucb1Scheduler::new(priors, 1.25);
    let mut fam_pulls: BTreeMap<HuntArmFamily, usize> = BTreeMap::new();
    let mut best_guidance: BTreeMap<String, f64> = BTreeMap::new();

    let total_budget = cfg.branches.clamp(1, 64);
    let max_jobs = cap_jobs_for_memory(cfg.jobs.clamp(1, 8), effective_mem_mb);

    let mut branch_records = Vec::with_capacity(total_budget);
    let mut agg_props = PropertyLedger::from_config(&cfg.properties);
    let warmup_p = snap.warmup_props();
    agg_props.ingest_lines(&warmup_p.lines, &eff_redactor);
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
    let mut arms_executed: BTreeSet<HuntArmFamily> = BTreeSet::new();

    let mut next_branch_id = 1usize;
    while branch_records.len() < total_budget {
        let remaining = total_budget - branch_records.len();
        let wave_size = remaining.min(max_jobs);

        // Select wave arms adaptively: cover unpulled families first during cold-start, then
        // let Bayesian-UCB1 steer every subsequent branch toward high-coverage / guidance-closing /
        // bug-finding chaos families!
        let mut wave_plan: Vec<(usize, HuntArmFamily, HuntFaultArm)> = Vec::with_capacity(wave_size);
        let mut chosen_in_wave: BTreeSet<HuntArmFamily> = BTreeSet::new();
        for _ in 0..wave_size {
            let unpulled: Vec<HuntArmFamily> = eligible_families
                .iter()
                .copied()
                .filter(|f| fam_pulls.get(f).copied().unwrap_or(0) == 0 && !chosen_in_wave.contains(f))
                .collect();
            let fam = if !unpulled.is_empty() {
                scheduler
                    .select(Some(&unpulled))
                    .unwrap_or(unpulled[0])
            } else {
                // Once warm, prefer distinct top-ranked families in the same wave when available,
                // falling back to the global UCB1 winner when wave_size > families.len().
                let avail: Vec<HuntArmFamily> = eligible_families
                    .iter()
                    .copied()
                    .filter(|f| !chosen_in_wave.contains(f))
                    .collect();
                if !avail.is_empty() {
                    scheduler
                        .select(Some(&avail))
                        .unwrap_or(eligible_families[0])
                } else {
                    scheduler
                        .select(Some(&eligible_families))
                        .unwrap_or(eligible_families[0])
                }
            };
            chosen_in_wave.insert(fam);
            let p_idx = fam_pulls.get(&fam).copied().unwrap_or(0);
            fam_pulls.insert(fam, p_idx + 1);
            let bid = next_branch_id;
            next_branch_id += 1;
            let arm = fam.materialize(cfg.base_seed, p_idx, bid);
            arms_executed.insert(fam);
            wave_plan.push((bid, fam, arm));
        }

        let mut active_set = tokio::task::JoinSet::new();
        for (bid, fam, arm) in wave_plan {
            let assets_c = assets.clone();
            let snap_c = Arc::clone(&snap);
            let live_c = Arc::clone(&live_disk);
            let ack_c = golden_ack.clone();
            let rd_c = resolved_disks_opt.clone();
            let mocks_c = mock_endpoints_root.clone();
            let rtc_c = rtc_base.clone();
            let cfg_c = cfg.clone();
            let work_c = work_root.clone();
            let red_c = eff_redactor.clone();
            active_set.spawn(async move {
                let res = run_hunt_branch_dispatch(
                    bid,
                    &arm,
                    &assets_c,
                    &snap_c,
                    &live_c,
                    &ack_c,
                    rd_c.as_deref(),
                    &mocks_c,
                    rtc_c.as_deref(),
                    effective_mem_mb,
                    &cfg_c,
                    &work_c,
                    &red_c,
                )
                .await;
                (bid, fam, arm, res)
            });
        }

        let mut wave_results = Vec::with_capacity(wave_size);
        while let Some(joined) = active_set.join_next().await {
            let (bid, fam, arm, res) = joined.context("hunt branch task panicked")?;
            wave_results.push((bid, fam, arm, res?));
        }
        // Process wave results in deterministic branch_id order for reproducible UCB1 updates!
        wave_results.sort_by_key(|(bid, _, _, _)| *bid);

        for (branch_id, fam, arm, out) in wave_results {
            let cov_gain = corpus.ingest(&out.bitmap);

            // Compute `sometimes`-property guidance improvement reward (Antithesis-style minimization).
            let mut guidance_gain = 0.0f64;
            for (pid, rec) in &out.properties.records {
                if let Some(mg) = rec.min_guidance {
                    if mg.is_finite() && mg >= 0.0 {
                        let prev = best_guidance.get(pid).copied();
                        if prev.is_none_or(|p| mg < p) {
                            if let Some(p) = prev {
                                guidance_gain += (p - mg) / (p.abs() + 1.0);
                            } else {
                                guidance_gain += 0.25;
                            }
                            best_guidance.insert(pid.clone(), mg);
                        }
                    }
                }
            }

            let bug_found = !out.violations.is_empty();
            let reward = (if bug_found { 10.0 } else { 0.0 })
                + (cov_gain.new_edges as f64) * 1.5
                + (cov_gain.new_buckets as f64) * 0.5
                + (cov_gain.rare_edge_score.min(10.0)) * 0.25
                + guidance_gain * 4.0;
            let novelty_hash = compute_bitmap_fingerprint(&out.bitmap, fam);
            scheduler.observe_reward(&fam, novelty_hash, reward, bug_found);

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
            if bug_found {
                crash_states_fail += 1;
                all_violations.extend(out.violations.clone());
            }

            let status = if bug_found {
                "fail"
            } else if out.inconclusive_reason.is_some() {
                "inconclusive"
            } else if cov_gain.interesting || guidance_gain > 0.0 {
                "interesting"
            } else {
                "pass"
            };

            timeline.push(TimelineEvent {
                seq: tl_seq,
                lane: match arm {
                    HuntFaultArm::SlowDisk { .. }
                    | HuntFaultArm::PowerCutDrop { .. }
                    | HuntFaultArm::PowerCutTorn4k { .. } => "nbd",
                    _ => "client",
                }
                .to_string(),
                label: format!("b{}: {}", branch_id, arm.label()),
                severity: if bug_found { "fail" } else { "fault" }.to_string(),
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

    let scheduler_arm_pulls: BTreeMap<String, u64> = fam_pulls
        .iter()
        .map(|(f, &c)| (f.as_str().to_string(), c as u64))
        .collect();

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
        scheduler_arm_pulls,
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
    let explicit_mem_pressure = cfg
        .service_gate
        .as_ref()
        .is_some_and(|g| g.faults.memory_pressure_pct.is_some());
    let explicit_oom = cfg
        .service_gate
        .as_ref()
        .is_some_and(|g| g.faults.oom_kill);
    let mut reqs = CoverageRequirements {
        min_committed_ops: 1,
        require_nbd_writes: true,
        require_crash_states_evaluated: true,
        require_clock_chaos_fired: arms_executed.contains(&HuntArmFamily::ClockForward)
            || arms_executed.contains(&HuntArmFamily::ClockBackward),
        require_cpu_chaos_fired: arms_executed.contains(&HuntArmFamily::QmpVmPause)
            || arms_executed.contains(&HuntArmFamily::CgroupFreeze)
            || arms_executed.contains(&HuntArmFamily::CpuThrottle),
        require_slow_disk_fired: arms_executed.contains(&HuntArmFamily::SlowDisk),
        require_memory_pressure_fired: explicit_mem_pressure,
        require_memory_oom_fired: explicit_oom,
        ..Default::default()
    };
    agg_props.apply_to_coverage(&prop_eval, true, &mut cov, &mut reqs);

    let first_branch_inconclusive = if all_violations.is_empty() {
        multiverse
            .branches
            .iter()
            .find_map(|b| b.inconclusive_reason.clone())
    } else {
        None
    };

    let wall_ms = total_start.elapsed().as_millis() as u64;
    let (verdict, _) = TrialVerdict::finalize(
        cfg.target_name.clone(),
        cfg.accel,
        cfg.fs_type,
        wall_ms,
        Some("multiverse_hunt".to_string()),
        all_violations,
        first_branch_inconclusive,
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
    write_verdict_json_atomic(&cfg.out_dir.join("verdict.json"), &verdict, &eff_redactor)?;
    write_check_md_atomic(&cfg.out_dir.join("check.md"), &verdict, &eff_redactor)?;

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
        check_md: Some(verdict.render_check_md(&eff_redactor)),
    };
    write_html_report_atomic(&html_path, &html_input, &eff_redactor)?;

    // Drop `snap` before RAII `_snap_dir_guard` / `_work_guard` clean up `/dev/shm` & tmp dirs.
    drop(snap);

    Ok(HuntReport {
        verdict,
        multiverse,
        report_html_path: Some(html_path.display().to_string()),
    })
}

fn compute_bitmap_fingerprint(bm: &[u8; nemesis_search::COV_MAP_SIZE], fam: HuntArmFamily) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ (fam as u64);
    for (idx, &v) in bm.iter().enumerate() {
        if v != 0 {
            h ^= ((idx as u64) << 8) | u64::from(v);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h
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
async fn run_hunt_branch_dispatch(
    branch_id: usize,
    arm: &HuntFaultArm,
    assets: &GuestAssets,
    snap: &VmLiveSnapshot,
    live_disk: &LiveBlockState,
    golden_ack: &BTreeMap<String, String>,
    resolved_disks: Option<&ResolvedServiceDisks>,
    mock_endpoints: &BTreeMap<String, String>,
    rtc_base: Option<&str>,
    effective_mem_mb: u32,
    cfg: &HuntConfig,
    work_root: &Path,
    redactor: &Redactor,
) -> Result<BranchRunOutput> {
    if let (Some(sg), Some(rd)) = (&cfg.service_gate, resolved_disks) {
        run_single_service_hunt_branch(
            branch_id,
            arm,
            assets,
            snap,
            live_disk,
            sg,
            rd,
            mock_endpoints,
            rtc_base,
            effective_mem_mb,
            cfg,
            work_root,
            redactor,
        )
        .await
    } else {
        run_single_kv_hunt_branch(
            branch_id,
            arm,
            assets,
            snap,
            live_disk,
            golden_ack,
            rtc_base,
            effective_mem_mb,
            cfg,
            work_root,
            redactor,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_service_hunt_branch(
    branch_id: usize,
    arm: &HuntFaultArm,
    assets: &GuestAssets,
    snap: &VmLiveSnapshot,
    live_disk: &LiveBlockState,
    sg: &HttpGateConfig,
    rd: &ResolvedServiceDisks,
    mock_endpoints: &BTreeMap<String, String>,
    rtc_base: Option<&str>,
    effective_mem_mb: u32,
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
                count: 8,
                sticky: false,
                label: Some(format!("hunt-svc-slow-disk-b{branch_id}")),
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
    fcfg.memory_mb = effective_mem_mb;
    fcfg.fs_type = cfg.fs_type.as_str().to_string();
    fcfg.rtc_base = rtc_base.map(ToString::to_string);
    fcfg.tools_disk = rd.tools_disk.clone();
    fcfg.container_disks = rd.container_disks.clone();

    let mut vm = RunningVm::restore_from_snapshot(snap, fcfg).await?;
    let restore_wall_ms = vm.boot_wall_ms();
    let run_start = Instant::now();

    let mut ev = HttpV05Evidence::new(&cfg.properties);
    let mut violations = Vec::new();
    let mut inconclusive_reason = None;
    let mut http_statuses: Vec<u16> = Vec::new();
    let mut ops_committed = 0u64;

    // 1. Arm chaos directly against the ALREADY-RUNNING warm `[service]` / OCI container!
    let mut arm_faults = HttpFaultsSpec {
        power_cut: matches!(
            arm,
            HuntFaultArm::PowerCutDrop { .. } | HuntFaultArm::PowerCutTorn4k { .. }
        ),
        ..Default::default()
    };
    match arm {
        HuntFaultArm::ClockStep { delta_ms } => {
            let _ = vm.clock_step(*delta_ms).await?;
            ev.clock_steps_applied += 1;
            arm_faults.clock_step_ms = Some(*delta_ms);
        }
        HuntFaultArm::QmpVmPause { duration_ms } => {
            if nbd.active_hangs() > 0 {
                nbd.release_hangs();
            }
            vm.qmp_stop().await?;
            tokio::time::sleep(Duration::from_millis((*duration_ms).min(3_000))).await;
            vm.qmp_cont().await?;
            ev.cpu_freezes_verified += 1;
        }
        HuntFaultArm::CgroupFreeze { duration_ms } if !sg.service.oneshot => {
            let dur = (*duration_ms).min(3_000);
            let frz = vm.process_freeze(None, true, dur).await?;
            if frz.frozen_verified {
                ev.cpu_freezes_verified += 1;
            }
            arm_faults.cpu_freeze_ms = Some(dur);
        }
        HuntFaultArm::CpuThrottle { quota_pct } if !sg.service.oneshot => {
            let _ = vm.cpu_throttle(None, Some(*quota_pct), 100_000).await?;
            ev.cpu_throttles_applied += 1;
            arm_faults.cpu_throttle_pct = Some(*quota_pct);
        }
        HuntFaultArm::MemoryPressure { high_pct } if !sg.service.oneshot => {
            let ms = vm
                .memory_limit(None, None, None, Some(*high_pct), None, false, false)
                .await?;
            ev.memory_high_events = ev.memory_high_events.max(ms.high_events);
            arm_faults.memory_pressure_pct = Some(*high_pct);
        }
        HuntFaultArm::OomKill {
            headroom_mb,
            oom_group,
        } if !sg.service.oneshot => {
            let ms = vm
                .memory_limit(
                    None,
                    None,
                    None,
                    None,
                    Some(headroom_mb.saturating_mul(1024 * 1024)),
                    *oom_group,
                    false,
                )
                .await?;
            ev.memory_oom_kills = ev.memory_oom_kills.max(ms.oom_kill_events);
            arm_faults.oom_kill = true;
            arm_faults.oom_headroom_mb = Some(*headroom_mb);
            arm_faults.oom_group = *oom_group;
        }
        _ => {}
    }

    let is_power_cut = matches!(
        arm,
        HuntFaultArm::PowerCutDrop { .. } | HuntFaultArm::PowerCutTorn4k { .. }
    );
    let base_url = format!("http://127.0.0.1:{}", sg.service.effective_port());

    // 2. Drive the real `[service]` workload (Webhook / Ledger / Fuzz / BYO) & evaluate oracle!
    if let Some(wh) = &sg.webhook {
        let mut events = plan_webhook_events(3, wh);
        // Tag event IDs uniquely per branch for clarity in violation diagnostics.
        for e in &mut events {
            e.event_id = format!("b{branch_id}_{}", e.event_id);
            e.body = render_template(
                &wh.body,
                &[
                    ("event_id", e.event_id.clone()),
                    ("key", e.event_id.clone()),
                    ("idempotency_key", e.event_id.clone()),
                    ("seq", e.seq.to_string()),
                ],
            );
        }
        let (mut_method, mut_path_tpl) = parse_method_path(&wh.mutate)?;
        let mut attempts = Vec::with_capacity(events.len());
        for (i, ev_item) in events.iter().enumerate() {
            let path = render_template(
                &mut_path_tpl,
                &[
                    ("event_id", ev_item.event_id.clone()),
                    ("key", ev_item.event_id.clone()),
                    ("idempotency_key", ev_item.event_id.clone()),
                    ("seq", ev_item.seq.to_string()),
                ],
            );
            let url = format!("{base_url}{path}");
            let mut headers = sg.service.headers.clone();
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            if !wh.idempotency_header.trim().is_empty() {
                headers.insert(wh.idempotency_header.clone(), ev_item.event_id.clone());
            }
            let (_, resp) =
                send_http_via_vm(&mut vm, &mut_method, &url, &headers, &ev_item.body, 1, 5_000)
                    .await?;
            let att_opt = resp.and_then(|r| r.attempts.into_iter().next());
            if let Some(code) = att_opt.as_ref().and_then(|a| a.status) {
                http_statuses.push(code);
            }
            let outcome = att_opt
                .map(|a| classify_webhook_attempt(&a))
                .unwrap_or(WebhookOutcome::Indeterminate {
                    reason: "no HTTP response".to_string(),
                });
            if matches!(outcome, WebhookOutcome::Committed) {
                ops_committed += 1;
            }
            attempts.push(WebhookAttempt {
                attempt_id: (i + 1) as u64,
                event_id: ev_item.event_id.clone(),
                seq: ev_item.seq,
                expected_fields: ev_item.expected_fields.clone(),
                outcome,
            });
        }

        drain_vm_properties(&mut vm, &mut ev.properties, redactor).await;
        let sancov = vm.read_coverage(false).await.ok();

        if is_power_cut {
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &[]);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_snap = apply_hunt_crash(&store, arm);
            let rec_dir = dir.join("rec");
            std::fs::create_dir_all(&rec_dir)?;
            let last_committed_evt = if wh.idempotent {
                events.iter().rev().find(|e| {
                    attempts
                        .iter()
                        .any(|a| a.event_id == e.event_id && matches!(a.outcome, WebhookOutcome::Committed))
                })
            } else {
                None
            };
            let (rec_v, rec_inconc, rec_props) = evaluate_webhook_recovery_candidate(
                assets,
                &sg.service,
                wh,
                rd,
                sg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                false,
                &rec_dir,
                crash_snap,
                attempts,
                last_committed_evt,
                &arm.label(),
            )
            .await?;
            ev.properties.merge(&rec_props);
            violations.extend(rec_v);
            if rec_inconc && violations.is_empty() {
                inconclusive_reason = Some("webhook recovery oracle inconclusive".to_string());
            }
            let pe = ev.properties.evaluate(false, cfg.strict_properties);
            violations.extend(pe.violations);
            return Ok(BranchRunOutput {
                restore_wall_ms,
                run_wall_ms: run_start.elapsed().as_millis() as u64,
                bitmap: bm,
                properties: ev.properties,
                violations,
                inconclusive_reason,
                ops_committed,
                nbd_writes,
                clock_steps: ev.clock_steps_applied,
                cpu_freezes: ev.cpu_freezes_verified,
                cpu_throttles: ev.cpu_throttles_applied,
                nbd_delays,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
            });
        }

        if let Err(e) = clear_http_v05_live_chaos(
            &mut vm,
            &sg.service,
            rd,
            cfg.accel,
            false,
            &arm_faults,
            mock_endpoints,
            &mut ev,
        )
        .await
        {
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
        } else {
            let all_ids: Vec<String> = events.iter().map(|e| e.event_id.clone()).collect();
            match query_webhook_observation(&mut vm, &base_url, wh, &sg.service.headers, &all_ids)
                .await
            {
                Ok(obs) => {
                    let v = evaluate_webhook_oracle(
                        &attempts,
                        &obs,
                        &wh.check_fields,
                        wh.idempotent,
                        &arm.label(),
                    );
                    violations.extend(v.violations);
                }
                Err(e) => violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("hunt live webhook observation failed: {e:#}"),
                }),
            }
        }
        let _ = vm.trigger_writeback().await;
        // Sample workload NBD writes BEFORE `shutdown_graceful()` so ext4 clean-unmount
        // superblock flushes never mask `MisconfiguredDataMount` (`nbd_writes == 0`)!
        let nbd_writes = nbd.writes_seen().saturating_sub(live_disk.metrics.writes);
        let nbd_delays = nbd.delays_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &[]);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        return Ok(BranchRunOutput {
            restore_wall_ms,
            run_wall_ms: run_start.elapsed().as_millis() as u64,
            bitmap: bm,
            properties: ev.properties,
            violations,
            inconclusive_reason,
            ops_committed,
            nbd_writes,
            clock_steps: ev.clock_steps_applied,
            cpu_freezes: ev.cpu_freezes_verified,
            cpu_throttles: ev.cpu_throttles_applied,
            nbd_delays,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
        });
    } else if let Some(fuzz) = &sg.fuzz {
        let mut branch_fuzz = fuzz.clone();
        branch_fuzz.ops = branch_fuzz.ops.clamp(4, 10);
        branch_fuzz.seed = fuzz.seed ^ (branch_id as u64);
        let plan = generate_http_stateful_plan(&branch_fuzz);
        let mut history = Vec::with_capacity(plan.len() + branch_fuzz.key_space);
        for op in &plan {
            let url = format!("{base_url}{}", op.path);
            let mut headers = sg.service.headers.clone();
            for (k, v) in &branch_fuzz.headers {
                headers.insert(k.clone(), v.clone());
            }
            if let Some(etag) = &op.if_match {
                headers.insert("If-Match".to_string(), etag.clone());
            }
            let body = op.body.as_deref().unwrap_or("");
            let inv = run_start.elapsed().as_nanos() as u64;
            let (_, resp) =
                send_http_via_vm(&mut vm, &op.method, &url, &headers, body, 1, 4_000).await?;
            let ret = run_start.elapsed().as_nanos() as u64;
            let att_opt = resp.and_then(|r| r.attempts.into_iter().next());
            if let Some(code) = att_opt.as_ref().and_then(|a| a.status) {
                http_statuses.push(code);
            }
            let outcome = if let Some(att) = att_opt {
                classify_http_stateful_outcome(
                    &op.kv_op,
                    att.status,
                    &att.body,
                    att.timed_out,
                    att.error.as_deref(),
                )
            } else {
                OpOutcome::Indeterminate {
                    reason: "no HTTP response".to_string(),
                }
            };
            if matches!(outcome, OpOutcome::Ok { .. }) {
                ops_committed += 1;
            }
            history.push(HistoryOp {
                op_id: op.op_id,
                client_id: op.client_id,
                target_node: 1,
                invoke_ns: inv,
                return_ns: ret,
                op: op.kv_op.clone(),
                outcome,
            });
        }
        drain_vm_properties(&mut vm, &mut ev.properties, redactor).await;
        let sancov = vm.read_coverage(false).await.ok();
        let (_, fv, _) = evaluate_http_stateful_history(&history);
        violations.extend(fv);

        if is_power_cut && violations.is_empty() {
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &[]);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_snap = apply_hunt_crash(&store, arm);
            let rec_dir = dir.join("rec");
            std::fs::create_dir_all(&rec_dir)?;
            let (rec_v, rec_budget, rec_props) = evaluate_fuzz_recovery_candidate(
                assets,
                &sg.service,
                &branch_fuzz,
                rd,
                sg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                false,
                &rec_dir,
                crash_snap,
                history,
                &arm.label(),
            )
            .await?;
            ev.properties.merge(&rec_props);
            violations.extend(rec_v);
            if rec_budget && violations.is_empty() {
                inconclusive_reason = Some("fuzz recovery oracle budget exceeded".to_string());
            }
            let pe = ev.properties.evaluate(false, cfg.strict_properties);
            violations.extend(pe.violations);
            return Ok(BranchRunOutput {
                restore_wall_ms,
                run_wall_ms: run_start.elapsed().as_millis() as u64,
                bitmap: bm,
                properties: ev.properties,
                violations,
                inconclusive_reason,
                ops_committed,
                nbd_writes,
                clock_steps: ev.clock_steps_applied,
                cpu_freezes: ev.cpu_freezes_verified,
                cpu_throttles: ev.cpu_throttles_applied,
                nbd_delays,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
            });
        }

        if let Err(e) = clear_http_v05_live_chaos(
            &mut vm,
            &sg.service,
            rd,
            cfg.accel,
            false,
            &arm_faults,
            mock_endpoints,
            &mut ev,
        )
        .await
        {
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
        }
        let _ = vm.trigger_writeback().await;
        let nbd_writes = nbd.writes_seen().saturating_sub(live_disk.metrics.writes);
        let nbd_delays = nbd.delays_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &[]);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        return Ok(BranchRunOutput {
            restore_wall_ms,
            run_wall_ms: run_start.elapsed().as_millis() as u64,
            bitmap: bm,
            properties: ev.properties,
            violations,
            inconclusive_reason,
            ops_committed,
            nbd_writes,
            clock_steps: ev.clock_steps_applied,
            cpu_freezes: ev.cpu_freezes_verified,
            cpu_throttles: ev.cpu_throttles_applied,
            nbd_delays,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
        });
    } else if let Some(byo) = &sg.byo {
        let exec_target = resolve_byo_exec_target(&byo.exec_in, &sg.service, rd)?;
        let wl_env = build_byo_env(
            &sg.service,
            byo,
            rd,
            cfg.base_seed ^ (branch_id as u64),
            mock_endpoints,
        );
        let mut receipts: Vec<ByoReceipt> = Vec::new();
        let mut ambiguous: Vec<ByoReceipt> = Vec::new();
        let wl_out = vm
            .run_command_streaming(
                exec_target.clone(),
                byo.workload_cmd.clone(),
                wl_env.clone(),
                None,
                None,
                false,
                false,
                true,
                false,
                Vec::new(),
                byo.workload_timeout_ms,
                |_seq, event| match event {
                    CmdStreamEventKind::Receipt {
                        receipt_id,
                        payload,
                    } => {
                        receipts.push(ByoReceipt {
                            id: receipt_id,
                            payload,
                            trace_before: 0,
                            trace_seq: 0,
                            op_ordinal: receipts.len(),
                        });
                    }
                    CmdStreamEventKind::Ambiguous {
                        receipt_id,
                        payload,
                    } => {
                        ambiguous.push(ByoReceipt {
                            id: receipt_id,
                            payload,
                            trace_before: 0,
                            trace_seq: 0,
                            op_ordinal: ambiguous.len(),
                        });
                    }
                    _ => {}
                },
            )
            .await?;
        ops_committed = receipts.len() as u64;
        drain_vm_properties(&mut vm, &mut ev.properties, redactor).await;
        let sancov = vm.read_coverage(false).await.ok();

        if is_power_cut {
            let pre_crash_effects = if !sg.service.mocks.is_empty() {
                vm.mock_drain(false).await.map(|(r, _)| r).unwrap_or_default()
            } else {
                Vec::new()
            };
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes);
            let mut bm = build_tier_c_bitmap(store.trace(), &[200], &[]);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_snap = apply_hunt_crash(&store, arm);
            let rec_dir = dir.join("rec");
            std::fs::create_dir_all(&rec_dir)?;
            let out = evaluate_byo_recovery_candidate(
                assets,
                &sg.service,
                byo,
                rd,
                sg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                false,
                cfg.base_seed,
                &rec_dir,
                crash_snap,
                &receipts,
                &ambiguous,
                &pre_crash_effects,
                receipts.len() + ambiguous.len(),
                false,
                &arm.label(),
                None,
            )
            .await?;
            ev.properties.merge(&out.properties);
            violations.extend(out.violations);
            if inconclusive_reason.is_none() {
                inconclusive_reason = out.inconclusive_reason;
            }
            let pe = ev.properties.evaluate(false, cfg.strict_properties);
            violations.extend(pe.violations);
            return Ok(BranchRunOutput {
                restore_wall_ms,
                run_wall_ms: run_start.elapsed().as_millis() as u64,
                bitmap: bm,
                properties: ev.properties,
                violations,
                inconclusive_reason,
                ops_committed,
                nbd_writes,
                clock_steps: ev.clock_steps_applied,
                cpu_freezes: ev.cpu_freezes_verified,
                cpu_throttles: ev.cpu_throttles_applied,
                nbd_delays,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
            });
        }

        if let Err(e) = clear_http_v05_live_chaos(
            &mut vm,
            &sg.service,
            rd,
            cfg.accel,
            false,
            &arm_faults,
            mock_endpoints,
            &mut ev,
        )
        .await
        {
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
        } else if !receipts.is_empty() {
            let real_text = format_byo_receipts(&receipts);
            let amb_text = format_byo_receipts(&ambiguous);
            let v_out = vm
                .run_command_streaming(
                    exec_target,
                    byo.verify_cmd.clone(),
                    wl_env,
                    Some(real_text),
                    Some(amb_text),
                    true,
                    false,
                    false,
                    byo.scripts_dir.is_some(),
                    Vec::new(),
                    byo.verify_timeout_ms,
                    |_, _| {},
                )
                .await?;
            if v_out.exit_code != 0 {
                violations.push(Violation {
                    kind: ViolationKind::VerifyCmdFailed,
                    message: format!(
                        "BYO verify_cmd exited {} after {} ({})",
                        v_out.exit_code,
                        arm.label(),
                        redactor.cap_outcome_reason(v_out.stderr.trim())
                    ),
                });
            }
        } else if wl_out.exit_code != 0 && ev.memory_oom_kills == 0 {
            inconclusive_reason = Some(format!(
                "BYO workload_cmd exited {} with 0 receipts",
                wl_out.exit_code
            ));
        }

        let _ = vm.trigger_writeback().await;
        let nbd_writes = nbd.writes_seen().saturating_sub(live_disk.metrics.writes);
        let nbd_delays = nbd.delays_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let mut bm = build_tier_c_bitmap(store.trace(), &[200], &[]);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        return Ok(BranchRunOutput {
            restore_wall_ms,
            run_wall_ms: run_start.elapsed().as_millis() as u64,
            bitmap: bm,
            properties: ev.properties,
            violations,
            inconclusive_reason,
            ops_committed,
            nbd_writes,
            clock_steps: ev.clock_steps_applied,
            cpu_freezes: ev.cpu_freezes_verified,
            cpu_throttles: ev.cpu_throttles_applied,
            nbd_delays,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
        });
    } else {
        // Default `[workload.http]` Payment Ledger mode!
        let mut branch_wl = sg.workload.clone();
        branch_wl.ops = branch_wl.ops.clamp(2, 4);
        branch_wl.workload_seed = sg.workload.workload_seed ^ (branch_id as u64);
        let transfers = plan_transfers(&branch_wl)?;
        let ledger_spec = LedgerSpec {
            initial_balances: branch_wl
                .accounts
                .iter()
                .map(|a| (a.clone(), branch_wl.initial_balance))
                .collect(),
            min_balance: branch_wl.min_balance,
        };
        let (tx_method, tx_path) = parse_method_path(&branch_wl.http.transfer)?;
        let tx_url = format!("{base_url}{tx_path}");
        let mut attempts = Vec::with_capacity(transfers.len());
        for (i, pt) in transfers.iter().enumerate() {
            let body = render_template(
                &branch_wl.http.transfer_body,
                &[
                    ("from", pt.from.clone()),
                    ("to", pt.to.clone()),
                    ("amount", pt.amount.to_string()),
                    ("idempotency_key", pt.key.clone()),
                ],
            );
            let mut headers = sg.service.headers.clone();
            headers.insert(branch_wl.http.idempotency_header.clone(), pt.key.clone());
            let inv = run_start.elapsed().as_nanos() as u64;
            let (_, resp) =
                send_http_via_vm(&mut vm, &tx_method, &tx_url, &headers, &body, 1, 5_000).await?;
            let ret = run_start.elapsed().as_nanos() as u64;
            let att_opt = resp.and_then(|r| r.attempts.into_iter().next());
            if let Some(code) = att_opt.as_ref().and_then(|a| a.status) {
                http_statuses.push(code);
            }
            let outcome = att_opt
                .map(|a| classify_http_attempt(&a))
                .unwrap_or(TransferOutcome::Indeterminate {
                    reason: "no HTTP response".to_string(),
                });
            if matches!(outcome, TransferOutcome::Committed { .. }) {
                ops_committed += 1;
            }
            attempts.push(TransferAttempt {
                attempt_id: (i + 1) as u64,
                idempotency_key: pt.key.clone(),
                from_account: pt.from.clone(),
                to_account: pt.to.clone(),
                amount: pt.amount,
                client_id: 1,
                target_node: 1,
                invoke_ns: inv,
                return_ns: ret,
                outcome,
            });
        }
        drain_vm_properties(&mut vm, &mut ev.properties, redactor).await;
        let sancov = vm.read_coverage(false).await.ok();

        if is_power_cut {
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &[]);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_snap = apply_hunt_crash(&store, arm);
            let rec_dir = dir.join("rec");
            std::fs::create_dir_all(&rec_dir)?;
            let last_committed_tx = transfers.iter().rev().find(|pt| {
                attempts.iter().any(|a| {
                    a.idempotency_key == pt.key
                        && matches!(a.outcome, TransferOutcome::Committed { .. })
                })
            });
            let (rec_v, rec_budget, rec_props) = evaluate_http_recovery_candidate(
                assets,
                &sg.service,
                &branch_wl,
                &ledger_spec,
                rd,
                sg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                false,
                &rec_dir,
                crash_snap,
                attempts,
                last_committed_tx,
                &arm.label(),
            )
            .await?;
            ev.properties.merge(&rec_props);
            violations.extend(rec_v);
            if rec_budget && violations.is_empty() {
                inconclusive_reason = Some("ledger recovery oracle budget exceeded".to_string());
            }
            let pe = ev.properties.evaluate(false, cfg.strict_properties);
            violations.extend(pe.violations);
            return Ok(BranchRunOutput {
                restore_wall_ms,
                run_wall_ms: run_start.elapsed().as_millis() as u64,
                bitmap: bm,
                properties: ev.properties,
                violations,
                inconclusive_reason,
                ops_committed,
                nbd_writes,
                clock_steps: ev.clock_steps_applied,
                cpu_freezes: ev.cpu_freezes_verified,
                cpu_throttles: ev.cpu_throttles_applied,
                nbd_delays,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
            });
        }

        if let Err(e) = clear_http_v05_live_chaos(
            &mut vm,
            &sg.service,
            rd,
            cfg.accel,
            false,
            &arm_faults,
            mock_endpoints,
            &mut ev,
        )
        .await
        {
            violations.push(Violation {
                kind: ViolationKind::RecoveryHealthViolation,
                message: format!("{e:#}"),
            });
        } else {
            let keys: Vec<String> = transfers.iter().map(|t| t.key.clone()).collect();
            match query_ledger_snapshot(
                &mut vm,
                &base_url,
                &branch_wl.http,
                &sg.service.headers,
                &keys,
                1,
                &arm.label(),
                run_start,
            )
            .await
            {
                Ok(snap_bal) => {
                    let lv = evaluate_ledger_oracle(&ledger_spec, &attempts, &[], &[snap_bal]);
                    violations.extend(lv.violations);
                }
                Err(e) => violations.push(Violation {
                    kind: ViolationKind::RecoveryHealthViolation,
                    message: format!("hunt live ledger query failed: {e:#}"),
                }),
            }
        }
        let _ = vm.trigger_writeback().await;
        let nbd_writes = nbd.writes_seen().saturating_sub(live_disk.metrics.writes);
        let nbd_delays = nbd.delays_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &[]);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        Ok(BranchRunOutput {
            restore_wall_ms,
            run_wall_ms: run_start.elapsed().as_millis() as u64,
            bitmap: bm,
            properties: ev.properties,
            violations,
            inconclusive_reason,
            ops_committed,
            nbd_writes,
            clock_steps: ev.clock_steps_applied,
            cpu_freezes: ev.cpu_freezes_verified,
            cpu_throttles: ev.cpu_throttles_applied,
            nbd_delays,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
        })
    }
}

fn apply_hunt_crash(store: &BlockStore, arm: &HuntFaultArm) -> nemesis_nbd::DurableSnapshot {
    match arm {
        HuntFaultArm::PowerCutTorn4k { seed, tail_only } => {
            apply_crash(
                store.durable_snapshot(),
                store.volatile_ops(),
                &CrashPolicy::TornWrite4K {
                    keep_prob_pct: 50,
                    tear_prob_pct: 100,
                    pattern: if *tail_only {
                        Tear4kPattern::TailOnly
                    } else {
                        Tear4kPattern::HeadOnly
                    },
                },
                *seed,
            )
            .snapshot
        }
        HuntFaultArm::PowerCutDrop { seed } => {
            apply_crash(
                store.durable_snapshot(),
                store.volatile_ops(),
                &CrashPolicy::DropAllUnflushed,
                *seed,
            )
            .snapshot
        }
        _ => store.durable_snapshot().clone(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_kv_hunt_branch(
    branch_id: usize,
    arm: &HuntFaultArm,
    assets: &GuestAssets,
    snap: &VmLiveSnapshot,
    live_disk: &LiveBlockState,
    golden_ack: &BTreeMap<String, String>,
    rtc_base: Option<&str>,
    effective_mem_mb: u32,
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
    fcfg.memory_mb = effective_mem_mb;
    fcfg.fs_type = cfg.fs_type.as_str().to_string();
    fcfg.rtc_base = rtc_base.map(ToString::to_string);

    let mut vm = RunningVm::restore_from_snapshot(snap, fcfg).await?;
    let restore_wall_ms = vm.boot_wall_ms();
    let run_start = Instant::now();

    let mut ack = golden_ack.clone();
    let mut clock_steps = 0u64;
    let mut cpu_freezes = 0u64;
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
        _ => {}
    }

    let mut ops_committed = 0u64;
    for step in 1..=2u64 {
        let k = format!("b{branch_id}_k{step}");
        let v = format!("val_{branch_id}_{step}_{}", "x".repeat(64));
        vm.kv_put(cfg.kv_sync_mode, &k, &v).await?;
        ack.insert(k, v);
        ops_committed += 1;
    }

    let mut props = PropertyLedger::from_config(&cfg.properties);
    drain_vm_properties(&mut vm, &mut props, redactor).await;
    let sancov = vm.read_coverage(false).await.ok();

    if matches!(
        arm,
        HuntFaultArm::PowerCutDrop { .. } | HuntFaultArm::PowerCutTorn4k { .. }
    ) {
        let _ = vm.trigger_writeback().await;
        nbd.freeze();
        let nbd_delays = nbd.delays_injected();
        vm.kill_hard().await?;
        let store = nbd.shutdown().await?;
        let nbd_writes = store
            .metrics()
            .writes
            .saturating_sub(live_disk.metrics.writes);
        let mut bm = build_tier_c_bitmap(store.trace(), &[200], &[]);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }

        let crash_snap = apply_hunt_crash(&store, arm);
        let rec_dir = dir.join("rec");
        std::fs::create_dir_all(&rec_dir)?;
        let rec_sock = rec_dir.join("nbd.sock");
        let rec_nbd = NbdServerHandle::start(
            rec_sock.clone(),
            BlockStore::from_durable_snapshot(crash_snap.normalize_for_reboot()),
            NbdServerOptions::default(),
        )
        .await?;
        let mut rec_cfg = VmConfig::new(assets.clone(), rec_sock, &rec_dir, cfg.accel)
            .enable_props_stream(&rec_dir);
        rec_cfg.memory_mb = effective_mem_mb;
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
        drain_vm_properties(&mut rec_vm, &mut props, redactor).await;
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
            cpu_throttles: 0,
            nbd_delays,
            mem_high: 0,
            oom_kills: 0,
        });
    }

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

    let nbd_writes = nbd.writes_seen().saturating_sub(live_disk.metrics.writes);
    let nbd_delays = nbd.delays_injected();
    vm.shutdown_graceful().await?;
    let store = nbd.shutdown().await?;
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
        cpu_throttles: 0,
        nbd_delays,
        mem_high: 0,
        oom_kills: 0,
    })
}
