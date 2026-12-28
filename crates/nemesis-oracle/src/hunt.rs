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

use crate::artifacts::{compute_file_sha256, ArtifactResolver};
use crate::engine::generate_workload_ops;
use crate::http_gate::{
    build_byo_env, build_service_redactor_with_fuzz, cap_jobs_for_memory, classify_http_attempt,
    classify_webhook_attempt, clear_http_v05_live_chaos, drain_vm_properties,
    evaluate_byo_recovery_candidate, evaluate_fuzz_recovery_candidate,
    evaluate_http_recovery_candidate, evaluate_webhook_recovery_candidate, format_byo_receipts,
    parse_method_path, plan_transfers, plan_webhook_events, query_ledger_snapshot,
    query_webhook_observation, redact_byo_for_seed, redact_fuzz_for_seed,
    redact_ledger_workload_for_seed, redact_service_for_seed, redact_webhook_for_seed,
    render_template, resolve_and_verify_service_disks, sanitize_history_op_for_seed,
    sanitize_transfer_attempt_for_seed, sanitize_webhook_attempt_for_seed, resolve_byo_exec_target,
    send_http_via_vm, start_service_stack_with_mocks, ByoReceipt, GuestHttpResp,
    HttpFailureSignature, HttpFaultsSpec, HttpGateConfig, HttpLedgerWorkloadSpec, HttpServiceSeed,
    HttpV05Evidence, ResolvedServiceDisks,
};
use crate::http_stateful::{
    classify_http_stateful_outcome, evaluate_http_stateful_history, generate_http_stateful_plan,
    HttpStatefulFuzzSpec, PlannedHttpFuzzOp,
};
use crate::ledger::{evaluate_ledger_oracle, LedgerSpec, TransferAttempt, TransferOutcome};
use crate::linearizability::{HistoryOp, OpOutcome};
use crate::multiverse::{select_ram_snapshot_dir, MultiverseBranchRecord, MultiverseTreeSummary};
use crate::oracle::{evaluate_oracles_with_ambiguous, InFlightTx, Violation, ViolationKind};
use crate::properties::{PropertyConfig, PropertyLedger};
use crate::redact::Redactor;
use crate::report_html::{write_html_report_atomic, HtmlReportInput, TimelineEvent};
use crate::schema::{
    BugSeed, CrashSpec, FailureSignature, FsType, NbdSummary, TargetSpec, WorkloadSpec,
    SCHEMA_VERSION,
};
use crate::verdict::{
    write_check_md_atomic, write_verdict_json_atomic, ArtifactPaths, CoverageProof,
    CoverageRequirements, TrialVerdict,
};
use crate::webhook::{evaluate_webhook_oracle, WebhookAttempt, WebhookOutcome};
use anyhow::{Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashOutcome, CrashPolicy, LiveBlockState,
    NbdErrKind, NbdFaultAction, NbdFaultCmd, NbdFaultMatcher, NbdFaultRule, NbdFaultSchedule,
    NbdServerHandle, NbdServerOptions, Tear4kPattern,
};
use nemesis_protocol::{CmdStreamEventKind, GuestRequest, GuestResponse, MockEffectRecord};
use nemesis_search::{
    build_tier_c_bitmap, merge_sancov_edges, CoverageCorpus, SearchArm, Ucb1Scheduler,
};
use nemesis_vm::{
    GuestAssets, KvSyncMode, MultiplexedVm, RamBackingConfig, RunningVm, VmAccel, VmConfig,
    VmLiveSnapshot,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// Chaos arm family steered adaptively by `Ucb1Scheduler<HuntArmFamily>` based on coverage gain,
/// `sometimes` guidance progress, and bug discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HuntArmFamily {
    PowerCut,
    DiskEio,
    Enospc,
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
            Self::DiskEio => "disk_eio",
            Self::Enospc => "enospc",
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
            Self::DiskEio => 0.83,
            Self::Enospc => 0.81,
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
            Self::DiskEio => HuntFaultArm::DiskEio {
                seed,
                on_flush: pull_idx % 2 == 1,
            },
            Self::Enospc => HuntFaultArm::Enospc { seed },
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
    DiskEio { seed: u64, on_flush: bool },
    Enospc { seed: u64 },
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
            Self::DiskEio { seed, on_flush } => format!(
                "disk-eio-{}:#{}",
                if *on_flush { "flush" } else { "write" },
                seed % 10_000
            ),
            Self::Enospc { seed } => format!("enospc:#{}", seed % 10_000),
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
            Self::DiskEio { seed, on_flush } => format!(
                "NBD EIO injection on {} (seed={seed})",
                if *on_flush { "FLUSH" } else { "WRITE" }
            ),
            Self::Enospc { seed } => {
                format!("Guest VFS fill_disk(-ENOSPC) + cold recovery (seed={seed})")
            }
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
    pub vcpus: u8,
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
    let effective_vcpus = cfg
        .service_gate
        .as_ref()
        .map(|g| g.service.vcpus)
        .unwrap_or(cfg.vcpus)
        .clamp(1, 4);

    std::fs::create_dir_all(&cfg.out_dir)?;
    // Clean stale artifacts from any prior hunt/gate run in the same output directory.
    for stale in [
        "bug.seed",
        "bug.seed.cow.json",
        "multiverse.json",
        "properties.json",
        "verdict.json",
        "check.md",
        "hunt.html",
    ] {
        let _ = std::fs::remove_file(cfg.out_dir.join(stale));
    }
    if let Ok(entries) = std::fs::read_dir(&cfg.out_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("branch-")
                && (s.ends_with(".bug.seed") || s.ends_with(".bug.seed.cow.json"))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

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
    root_cfg.vcpus = effective_vcpus;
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
        let kv_ops = generate_workload_ops(&hunt_kv_workload(cfg.base_seed));
        for (k, v) in kv_ops.into_iter().take(2) {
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
            HuntArmFamily::DiskEio,
            HuntArmFamily::Enospc,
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
            HuntArmFamily::DiskEio,
            HuntArmFamily::Enospc,
            HuntArmFamily::ClockForward,
            HuntArmFamily::ClockBackward,
            HuntArmFamily::QmpVmPause,
            HuntArmFamily::SlowDisk,
        ]
    };

    let explicit_mem_pressure = cfg
        .service_gate
        .as_ref()
        .is_some_and(|g| g.faults.memory_pressure_pct.is_some());
    let explicit_oom = cfg
        .service_gate
        .as_ref()
        .is_some_and(|g| g.faults.oom_kill);
    let priors: Vec<(HuntArmFamily, f64)> = eligible_families
        .iter()
        .map(|&f| {
            let p = match f {
                HuntArmFamily::MemoryPressure if explicit_mem_pressure => 0.96,
                HuntArmFamily::OomKill if explicit_oom => 0.95,
                _ => f.prior(),
            };
            (f, p)
        })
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
    let mut total_faults_injected = 0u64;
    let mut total_mem_high = 0u64;
    let mut total_oom_kills = 0u64;
    let mut total_committed = 0u64;
    let mut total_nbd_writes = 0u64;
    let mut crash_states_eval = 0usize;
    let mut crash_states_fail = 0usize;
    let mut arms_executed: BTreeSet<HuntArmFamily> = BTreeSet::new();
    let mut first_bug_seed_path: Option<String> = None;
    let mut first_bug_cow_path: Option<String> = None;
    let mut first_bug_seed_sha256: Option<String> = None;
    let cache_dir_opt = assets
        .base_ext4
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);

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
            total_faults_injected += out.faults_injected;
            total_mem_high += out.mem_high;
            total_oom_kills += out.oom_kills;
            total_committed += out.ops_committed;
            total_nbd_writes += out.nbd_writes;
            crash_states_eval += 1;
            let mut branch_seed_path: Option<String> = None;
            if bug_found {
                crash_states_fail += 1;
                all_violations.extend(out.violations.clone());
                if let Some(seed_payload) = out.seed_payload {
                    let is_first = first_bug_seed_path.is_none();
                    let (written_path, has_cow) = write_hunt_branch_seed(
                        &cfg.out_dir,
                        branch_id,
                        is_first,
                        seed_payload,
                        cfg,
                        &base_disk,
                        cache_dir_opt.as_deref(),
                        &eff_redactor,
                    )?;
                    if is_first {
                        let canon_seed = cfg.out_dir.join("bug.seed");
                        first_bug_seed_sha256 = compute_file_sha256(&canon_seed).ok();
                        first_bug_seed_path = Some(canon_seed.display().to_string());
                        if has_cow {
                            first_bug_cow_path =
                                Some(cfg.out_dir.join("bug.seed.cow.json").display().to_string());
                        }
                    }
                    branch_seed_path = Some(written_path.display().to_string());
                }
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
                    | HuntFaultArm::PowerCutTorn4k { .. }
                    | HuntFaultArm::DiskEio { .. }
                    | HuntFaultArm::Enospc { .. } => "nbd",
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
            let scrubbed_violations: Vec<Violation> = out
                .violations
                .into_iter()
                .map(|v| Violation {
                    kind: v.kind,
                    message: eff_redactor.scrub_untrusted_output(&v.message),
                })
                .collect();
            let scrubbed_inconc = out
                .inconclusive_reason
                .map(|r| eff_redactor.scrub_untrusted_output(&r));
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
                violations: scrubbed_violations,
                inconclusive_reason: scrubbed_inconc,
                seed_path: branch_seed_path,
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

    let disk_eio_ran = arms_executed.contains(&HuntArmFamily::DiskEio);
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
        faults_expected: disk_eio_ran,
        faults_injected: total_faults_injected,
        ..Default::default()
    };
    let mut reqs = CoverageRequirements {
        min_committed_ops: 1,
        require_nbd_writes: true,
        require_crash_states_evaluated: true,
        require_faults_fired: disk_eio_ran,
        require_clock_chaos_fired: arms_executed.contains(&HuntArmFamily::ClockForward)
            || arms_executed.contains(&HuntArmFamily::ClockBackward),
        require_cpu_chaos_fired: arms_executed.contains(&HuntArmFamily::QmpVmPause)
            || arms_executed.contains(&HuntArmFamily::CgroupFreeze)
            || arms_executed.contains(&HuntArmFamily::CpuThrottle),
        require_slow_disk_fired: arms_executed.contains(&HuntArmFamily::SlowDisk),
        require_memory_pressure_fired: explicit_mem_pressure
            && arms_executed.contains(&HuntArmFamily::MemoryPressure),
        require_memory_oom_fired: explicit_oom && arms_executed.contains(&HuntArmFamily::OomKill),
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

    let repro_cmd = first_bug_seed_path.as_ref().map(|p| {
        if first_bug_cow_path.is_some() {
            format!("nemesis replay {p} --exact-disk")
        } else {
            format!("nemesis replay {p}")
        }
    });
    let verify_fix_cmd = first_bug_seed_path.as_ref().map(|p| {
        if let Some(sha) = &first_bug_seed_sha256 {
            format!("nemesis verify-fix {p} --expect-seed-sha256 {sha}")
        } else {
            format!("nemesis verify-fix {p}")
        }
    });
    let cfg_sha = cfg
        .service_gate
        .as_ref()
        .and_then(|g| g.config_sha256.clone());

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
        ArtifactPaths {
            bug_seed: first_bug_seed_path,
            exact_disk_patch: first_bug_cow_path,
            seed_sha256: first_bug_seed_sha256,
            config_sha256: cfg_sha,
            repro_cmd,
            verify_fix_cmd,
            ..Default::default()
        },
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

#[allow(clippy::large_enum_variant)]
enum HuntBranchSeed {
    Kv {
        crash_policy: CrashPolicy,
        crash_seed: u64,
        fault_schedule: Option<NbdFaultSchedule>,
        fill_disk_after_op: Option<u64>,
        acked_op_count: u64,
        acked_count: usize,
        ambiguous_op_indices: Vec<u64>,
        nbd_summary: NbdSummary,
        failure: FailureSignature,
        cow_patch: Option<CowDiskPatch>,
    },
    Service {
        faults: HttpFaultsSpec,
        failure: HttpFailureSignature,
        live_committed: u64,
        post_crash_replay_key: Option<String>,
        workload_override: Option<HttpLedgerWorkloadSpec>,
        fuzz_override: Option<HttpStatefulFuzzSpec>,
        cow_patch: Option<CowDiskPatch>,
        exact_disk_attempts: Vec<TransferAttempt>,
        exact_disk_webhook_attempts: Vec<WebhookAttempt>,
        exact_disk_fuzz_history: Vec<HistoryOp>,
        exact_disk_byo_receipts: Vec<ByoReceipt>,
        exact_disk_byo_ambiguous: Vec<ByoReceipt>,
        exact_disk_mock_effects: Vec<MockEffectRecord>,
    },
}

fn hunt_kv_workload(base_seed: u64) -> WorkloadSpec {
    WorkloadSpec {
        total_ops: 4,
        crash_after_op: 4,
        value_bytes: 64,
        workload_seed: base_seed,
        trigger_writeback: true,
    }
}

fn sorted_violation_kinds(violations: &[Violation]) -> Vec<ViolationKind> {
    let mut kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

fn hash_failure_digest(phase: &str, violations: &[Violation]) -> String {
    let mut h = Sha256::new();
    h.update(phase.as_bytes());
    for v in violations {
        h.update(b"|");
        h.update(format!("{:?}:{}", v.kind, v.message).as_bytes());
    }
    let out = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn build_hunt_nbd_schedule(
    arm: &HuntFaultArm,
    branch_id: usize,
    prefix: &str,
) -> Option<NbdFaultSchedule> {
    match arm {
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
                label: Some(format!("{prefix}-slow-disk-b{branch_id}")),
            }],
            ..Default::default()
        }),
        HuntFaultArm::DiskEio { on_flush, .. } => Some(NbdFaultSchedule {
            rules: vec![NbdFaultRule {
                matcher: NbdFaultMatcher::NthCmd {
                    cmd: if *on_flush {
                        NbdFaultCmd::Flush
                    } else {
                        NbdFaultCmd::Write
                    },
                    nth: 1,
                },
                action: NbdFaultAction::Error,
                error: NbdErrKind::Eio,
                count: 2,
                sticky: false,
                label: Some(format!("{prefix}-disk-eio-b{branch_id}")),
            }],
            ..Default::default()
        }),
        // Note: `HuntFaultArm::Enospc` uses true guest VFS `vm.fill_disk()` instead of
        // `NbdErrKind::Enospc` because QEMU `virtio-blk` downgrades NBD ENOSPC to `-EIO`.
        _ => None,
    }
}

fn arm_errnos(arm: &HuntFaultArm, faults_injected: u64, enospc_fired: bool) -> Vec<(u32, i32)> {
    match arm {
        HuntFaultArm::DiskEio { on_flush: true, .. } if faults_injected > 0 => vec![(74, 5)],
        HuntFaultArm::DiskEio { on_flush: false, .. } if faults_injected > 0 => vec![(1, 5)],
        HuntFaultArm::Enospc { .. } if enospc_fired => vec![(1, 28)],
        _ => Vec::new(),
    }
}

fn bounded_cow_patch(snap: &nemesis_nbd::DurableSnapshot) -> Option<CowDiskPatch> {
    if snap.dirty_sector_count() <= 150_000 {
        CowDiskPatch::from_snapshot(snap).ok()
    } else {
        None
    }
}

async fn drain_mux_properties(
    mux: &MultiplexedVm,
    ledger: &mut PropertyLedger,
    redactor: &Redactor,
) {
    // Match `drain_vm_properties`: call DrainProperties RPC FIRST so the guest flushes buffered
    // lines, sleep 20ms for in-flight virtio-serial delivery, THEN drain `take_streamed_properties()`.
    if let Ok((lines, dropped, truncated)) = mux.drain_properties(false).await {
        ledger.ingest_lines(&lines, redactor);
        ledger.record_dropped(dropped, truncated);
    }
    if mux.ready_info().props_port_ready {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let streamed = mux.take_streamed_properties();
    ledger.ingest_lines(&streamed.lines, redactor);
    ledger.record_dropped(streamed.dropped, false);
}

#[allow(clippy::too_many_arguments)]
fn write_hunt_branch_seed(
    out_dir: &Path,
    branch_id: usize,
    also_write_canonical: bool,
    payload: HuntBranchSeed,
    cfg: &HuntConfig,
    base_disk: &BaseDisk,
    cache_dir: Option<&Path>,
    redactor: &Redactor,
) -> Result<(PathBuf, bool)> {
    let branch_seed_path = out_dir.join(format!("branch-{branch_id}.bug.seed"));
    let branch_patch_name = format!("branch-{branch_id}.bug.seed.cow.json");
    let mut has_cow_patch = false;
    match payload {
        HuntBranchSeed::Kv {
            crash_policy,
            crash_seed,
            fault_schedule,
            fill_disk_after_op,
            acked_op_count,
            acked_count,
            ambiguous_op_indices,
            nbd_summary,
            failure,
            cow_patch,
        } => {
            if let Some(patch) = &cow_patch {
                std::fs::write(
                    out_dir.join(&branch_patch_name),
                    serde_json::to_vec(patch)?,
                )?;
                if also_write_canonical {
                    std::fs::write(
                        out_dir.join("bug.seed.cow.json"),
                        serde_json::to_vec(patch)?,
                    )?;
                }
                has_cow_patch = true;
            }
            let mut seed = BugSeed {
                schema_version: SCHEMA_VERSION,
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                target: TargetSpec::Kv {
                    mode: cfg.kv_sync_mode,
                },
                workload: hunt_kv_workload(cfg.base_seed),
                crash: CrashSpec {
                    seed: crash_seed,
                    policy: crash_policy,
                    accel: cfg.accel,
                    freeze_before_flush: None,
                    fs_type: cfg.fs_type,
                    fault_schedule,
                    nested_crash: None,
                    fill_disk_after_op,
                    fill_disk_leave_bytes: fill_disk_after_op.map(|_| 4096),
                    release_disk_before_crash: false,
                    continue_after_fault: !ambiguous_op_indices.is_empty(),
                },
                acked_op_count: acked_op_count.max(1),
                in_flight_op: None,
                bootstrap_completed: false,
                acknowledged_count: acked_count,
                expected_failure: failure,
                nbd_summary,
                exact_disk_patch_file: cow_patch.as_ref().map(|_| branch_patch_name.clone()),
                ambiguous_op_indices,
                highlighted_decisions: Vec::new(),
                config_sha256: None,
                workload_sha256: None,
            };
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
            std::fs::write(&branch_seed_path, serde_json::to_string_pretty(&seed)?)?;
            if also_write_canonical {
                let mut canon = seed;
                canon.exact_disk_patch_file =
                    cow_patch.as_ref().map(|_| "bug.seed.cow.json".to_string());
                canon.workload_sha256 = Some(canon.compute_workload_sha256()?);
                std::fs::write(out_dir.join("bug.seed"), serde_json::to_string_pretty(&canon)?)?;
            }
        }
        HuntBranchSeed::Service {
            faults,
            failure,
            live_committed,
            post_crash_replay_key,
            workload_override,
            fuzz_override,
            cow_patch,
            exact_disk_attempts,
            exact_disk_webhook_attempts,
            exact_disk_fuzz_history,
            exact_disk_byo_receipts,
            exact_disk_byo_ambiguous,
            exact_disk_mock_effects,
        } => {
            let sg = cfg
                .service_gate
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing service_gate for Service hunt seed"))?;
            let (svc_spec, needs_env) = redact_service_for_seed(&sg.service, cache_dir);
            let wl_src = workload_override.as_ref().unwrap_or(&sg.workload);
            let fuzz_src = fuzz_override.as_ref().or(sg.fuzz.as_ref());
            let has_patch = cow_patch.is_some();
            let sanitized_attempts: Vec<TransferAttempt> = if has_patch {
                exact_disk_attempts
                    .iter()
                    .map(|a| sanitize_transfer_attempt_for_seed(a, redactor))
                    .collect()
            } else {
                Vec::new()
            };
            let sanitized_wh_attempts: Vec<WebhookAttempt> = if has_patch {
                exact_disk_webhook_attempts
                    .iter()
                    .map(|a| sanitize_webhook_attempt_for_seed(a, redactor))
                    .collect()
            } else {
                Vec::new()
            };
            let sanitized_fuzz_history: Vec<HistoryOp> = if has_patch {
                exact_disk_fuzz_history
                    .iter()
                    .map(|h| sanitize_history_op_for_seed(h, redactor))
                    .collect()
            } else {
                Vec::new()
            };
            let scrub_receipts = |rs: &[ByoReceipt]| -> Vec<ByoReceipt> {
                if !has_patch {
                    return Vec::new();
                }
                rs.iter()
                    .map(|r| ByoReceipt {
                        id: redactor.scrub_untrusted_output(&r.id),
                        payload: redactor.scrub_untrusted_output(&r.payload),
                        ..r.clone()
                    })
                    .collect()
            };
            let sanitized_byo_receipts = scrub_receipts(&exact_disk_byo_receipts);
            let sanitized_byo_ambiguous = scrub_receipts(&exact_disk_byo_ambiguous);
            let sanitized_mock_effects: Vec<MockEffectRecord> = if has_patch {
                exact_disk_mock_effects
                    .iter()
                    .map(|m| MockEffectRecord {
                        mock: m.mock.clone(),
                        effect_id: m
                            .effect_id
                            .as_deref()
                            .map(|id| redactor.scrub_untrusted_output(id)),
                        method: m.method.clone(),
                        path: redactor.scrub_untrusted_output(&m.path),
                        ..m.clone()
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let mut seed = HttpServiceSeed {
                schema_version: SCHEMA_VERSION,
                kind: "http_service_seed".to_string(),
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                service: svc_spec,
                workload: redact_ledger_workload_for_seed(wl_src, redactor),
                webhook: sg
                    .webhook
                    .as_ref()
                    .map(|w| redact_webhook_for_seed(w, redactor)),
                byo: sg.byo.as_ref().map(|b| redact_byo_for_seed(b, redactor)),
                fuzz: fuzz_src.map(|f| redact_fuzz_for_seed(f, redactor)),
                byo_scripts_sha256: sg.byo_scripts_sha256.clone(),
                faults,
                properties: (!sg.properties.is_default()).then(|| sg.properties.clone()),
                sqlite_integrity_check: sg.sqlite_integrity_check.clone(),
                accel: cfg.accel,
                base_disk_sha256: base_disk.sha256().to_string(),
                expected_failure: failure,
                post_crash_replay_key,
                exact_disk_patch_file: cow_patch.as_ref().map(|_| branch_patch_name.clone()),
                exact_disk_attempts: sanitized_attempts,
                exact_disk_webhook_attempts: sanitized_wh_attempts,
                exact_disk_byo_receipts: sanitized_byo_receipts,
                exact_disk_byo_ambiguous: sanitized_byo_ambiguous,
                exact_disk_mock_effects: sanitized_mock_effects,
                exact_disk_fuzz_history: sanitized_fuzz_history,
                needs_env,
                fs_type: cfg.fs_type,
                config_sha256: sg.config_sha256.clone(),
                workload_sha256: None,
                live_committed_count: Some(live_committed),
            };
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
            let pretty = serde_json::to_string_pretty(&seed)?;
            let mut encoded = if pretty.len() <= 4800 {
                pretty
            } else {
                serde_json::to_string(&seed)?
            };
            // Soundly prune pure Read / failed-CAS fuzz ops first if > 5120 B, then drop
            // exact_disk payload + sidecar cleanly BEFORE writing `.cow.json` so zero orphans occur.
            if encoded.len() > 5120 && !seed.exact_disk_fuzz_history.is_empty() {
                seed.exact_disk_fuzz_history.retain(|h| {
                    use crate::linearizability::{KvOp, KvOutput, OpOutcome};
                    !matches!(
                        (&h.op, &h.outcome),
                        (KvOp::Read { .. }, _)
                            | (
                                KvOp::Cas { .. },
                                OpOutcome::Ok {
                                    output: KvOutput::CasResult { swapped: false },
                                },
                            )
                            | (_, OpOutcome::Err { .. })
                    )
                });
                encoded = serde_json::to_string(&seed)?;
            }
            if encoded.len() > 5120 {
                seed.exact_disk_attempts.clear();
                seed.exact_disk_webhook_attempts.clear();
                seed.exact_disk_fuzz_history.clear();
                seed.exact_disk_byo_receipts.clear();
                seed.exact_disk_byo_ambiguous.clear();
                seed.exact_disk_mock_effects.clear();
                seed.exact_disk_patch_file = None;
                encoded = serde_json::to_string(&seed)?;
            }
            if let (Some(patch), Some(_)) = (&cow_patch, seed.exact_disk_patch_file.as_ref()) {
                std::fs::write(
                    out_dir.join(&branch_patch_name),
                    serde_json::to_vec(patch)?,
                )?;
                if also_write_canonical {
                    std::fs::write(
                        out_dir.join("bug.seed.cow.json"),
                        serde_json::to_vec(patch)?,
                    )?;
                }
                has_cow_patch = true;
            }
            std::fs::write(&branch_seed_path, encoded)?;
            if also_write_canonical {
                let mut canon = seed;
                canon.exact_disk_patch_file =
                    has_cow_patch.then(|| "bug.seed.cow.json".to_string());
                canon.workload_sha256 = Some(canon.compute_workload_sha256()?);
                let p = serde_json::to_string_pretty(&canon)?;
                let enc = if p.len() <= 4800 {
                    p
                } else {
                    serde_json::to_string(&canon)?
                };
                std::fs::write(out_dir.join("bug.seed"), enc)?;
            }
        }
    }
    Ok((branch_seed_path, has_cow_patch))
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
    faults_injected: u64,
    mem_high: u64,
    oom_kills: u64,
    seed_payload: Option<HuntBranchSeed>,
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

    let initial_sched = build_hunt_nbd_schedule(arm, branch_id, "hunt-svc");

    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::from_live_state(live_disk.clone()),
        NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: initial_sched.clone(),
        },
    )
    .await?;

    let mut fcfg = VmConfig::new(assets.clone(), nbd_sock, &dir, cfg.accel)
        .enable_qmp(&dir)
        .enable_props_stream(&dir);
    fcfg.memory_mb = effective_mem_mb;
    fcfg.vcpus = sg.service.vcpus.clamp(1, 4);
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
    let mut enospc_fired = false;
    let mut enospc_fill_writes = 0u64;

    let needs_cold_recovery = matches!(
        arm,
        HuntFaultArm::PowerCutDrop { .. }
            | HuntFaultArm::PowerCutTorn4k { .. }
            | HuntFaultArm::DiskEio { .. }
            | HuntFaultArm::Enospc { .. }
    );
    let allow_pre_fs_err = matches!(
        arm,
        HuntFaultArm::DiskEio { .. } | HuntFaultArm::Enospc { .. }
    );
    let branch_seed = cfg.base_seed ^ (branch_id as u64);

    // Anchor replayable `DiskEio { on_flush: true }` schedules to the workload's real first
    // op marker so cold Boot-1 mount / `setup_cmd` / seeding in `replay` & `verify-fix` are
    // never aborted by an unanchored `NthCmd { Flush, nth: 1 }`.
    let replay_flush_eio_sched = match arm {
        HuntFaultArm::DiskEio { on_flush: true, .. } => {
            let marker = if sg.webhook.is_some() {
                Some("webhook:0")
            } else if sg.fuzz.is_some() {
                Some("fuzz:0")
            } else if sg.byo.is_some() {
                sg.faults.eio_at_marker.as_deref()
            } else {
                Some("transfer:0")
            };
            marker.map(|m| NbdFaultSchedule {
                rules: vec![NbdFaultRule {
                    matcher: NbdFaultMatcher::FlushAfterMarker {
                        after_marker: m.to_string(),
                        before_marker: None,
                        nth: 1,
                    },
                    action: NbdFaultAction::Error,
                    error: NbdErrKind::Eio,
                    count: 2,
                    sticky: false,
                    label: Some(format!("hunt-svc-flush-eio-b{branch_id}")),
                }],
                ..Default::default()
            })
        }
        _ => None,
    };

    // 1. Arm chaos directly against the ALREADY-RUNNING warm `[service]` / OCI container!
    let mut arm_faults = HttpFaultsSpec {
        power_cut: needs_cold_recovery,
        network_chaos: false,
        torn_4k: matches!(arm, HuntFaultArm::PowerCutTorn4k { .. }),
        enospc: matches!(arm, HuntFaultArm::Enospc { .. }),
        enospc_leave_bytes: sg.faults.enospc_leave_bytes,
        enospc_release_before_crash: sg.faults.enospc_release_before_crash,
        branches_per_barrier: 2,
        base_seed: branch_seed,
        disk_eio: matches!(arm, HuntFaultArm::DiskEio { .. }),
        nbd_fault_schedule: replay_flush_eio_sched,
        eio_at_op: None,
        eio_at_marker: None,
        clock_step_ms: None,
        rtc_base: sg.faults.rtc_base.clone(),
        cpu_freeze_ms: None,
        vm_pause_ms: match arm {
            HuntFaultArm::QmpVmPause { duration_ms } => Some((*duration_ms).min(3_000)),
            _ => None,
        },
        cpu_throttle_pct: None,
        memory_pressure_pct: None,
        oom_kill: false,
        oom_headroom_mb: None,
        oom_group: false,
        slow_disk_ms: match arm {
            HuntFaultArm::SlowDisk { max_ms, .. } => Some(*max_ms),
            _ => None,
        },
    };
    match arm {
        HuntFaultArm::Enospc { .. } => {
            let writes_pre = nbd.writes_seen();
            if vm.fill_disk(sg.faults.enospc_leave_bytes).await.is_ok() {
                enospc_fired = true;
                let _ = vm.trigger_writeback().await;
                enospc_fill_writes = nbd.writes_seen().saturating_sub(writes_pre);
            }
        }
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

    let base_url = format!("http://127.0.0.1:{}", sg.service.effective_port());

    // 2. Drive the real `[service]` workload (Webhook / Ledger / Fuzz / BYO) & evaluate oracle!
    if let Some(wh) = &sg.webhook {
        // Keep canonical event_ids from `plan_webhook_events` and match `branch_wh_wl.ops` so
        // `expected_fields` AND `http_gate/replay.rs` `post_crash_replay_key` stay 100% in sync!
        let wh_ops = sg.workload.ops.clamp(2, 4);
        let mut branch_wh_wl = sg.workload.clone();
        branch_wh_wl.ops = wh_ops;
        let events = plan_webhook_events(wh_ops, wh);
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

        if needs_cold_recovery {
            if enospc_fired && sg.faults.enospc_release_before_crash {
                let _ = vm.release_disk().await;
            }
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            let faults_injected = nbd.faults_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes)
                .saturating_sub(enospc_fill_writes);
            let errnos = arm_errnos(arm, faults_injected, enospc_fired);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_out = apply_hunt_crash(&store, arm);
            let crash_snap = crash_out.snapshot;
            let cow_patch = bounded_cow_patch(&crash_snap);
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
            let post_crash_key = last_committed_evt.map(|e| e.event_id.clone());
            let (rec_v, rec_inconc, rec_props) = evaluate_webhook_recovery_candidate(
                assets,
                &sg.service,
                wh,
                rd,
                sg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                allow_pre_fs_err,
                &rec_dir,
                crash_snap,
                attempts.clone(),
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
            let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
                faults: arm_faults.clone(),
                failure: HttpFailureSignature {
                    violation_kinds: sorted_violation_kinds(&violations),
                    phase: format!("hunt_{}", arm.label()),
                    failing_barrier_flush: None,
                    failing_policy_torn_4k: matches!(arm, HuntFaultArm::PowerCutTorn4k { .. }),
                    failing_policy_keep_all: false,
                    digest_sha256: hash_failure_digest(&arm.label(), &violations),
                    barrier_anchor: None,
                },
                live_committed: ops_committed,
                post_crash_replay_key: post_crash_key,
                workload_override: Some(branch_wh_wl),
                fuzz_override: None,
                cow_patch,
                exact_disk_attempts: Vec::new(),
                exact_disk_webhook_attempts: attempts,
                exact_disk_fuzz_history: Vec::new(),
                exact_disk_byo_receipts: Vec::new(),
                exact_disk_byo_ambiguous: Vec::new(),
                exact_disk_mock_effects: Vec::new(),
            });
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
                faults_injected,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
                seed_payload,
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
        // Sample fork-local NBD writes BEFORE `shutdown_graceful()` so ext4 clean-unmount
        // superblock flushes never mask `MisconfiguredDataMount` (`nbd_writes == 0`)!
        let nbd_writes = nbd.writes_seen();
        let nbd_delays = nbd.delays_injected();
        let faults_injected = nbd.faults_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let errnos = arm_errnos(arm, faults_injected, enospc_fired);
        let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
            faults: arm_faults.clone(),
            failure: HttpFailureSignature {
                violation_kinds: sorted_violation_kinds(&violations),
                phase: format!("hunt_{}", arm.label()),
                failing_barrier_flush: None,
                failing_policy_torn_4k: false,
                failing_policy_keep_all: false,
                digest_sha256: hash_failure_digest(&arm.label(), &violations),
                barrier_anchor: None,
            },
            live_committed: ops_committed,
            post_crash_replay_key: None,
            workload_override: Some(branch_wh_wl),
            fuzz_override: None,
            cow_patch: None,
            exact_disk_attempts: Vec::new(),
            exact_disk_webhook_attempts: Vec::new(),
            exact_disk_fuzz_history: Vec::new(),
            exact_disk_byo_receipts: Vec::new(),
            exact_disk_byo_ambiguous: Vec::new(),
            exact_disk_mock_effects: Vec::new(),
        });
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
            faults_injected,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
            seed_payload,
        })
    } else if let Some(fuzz) = &sg.fuzz {
        let mut branch_fuzz = fuzz.clone();
        branch_fuzz.ops = branch_fuzz.ops.clamp(4, 16);
        branch_fuzz.seed = fuzz.seed ^ (branch_id as u64);
        let plan = generate_http_stateful_plan(&branch_fuzz);
        let mut history = Vec::with_capacity(plan.len() + branch_fuzz.key_space);
        let use_concurrent_mux =
            branch_fuzz.concurrency > 1 && !matches!(arm, HuntFaultArm::OomKill { .. });
        if use_concurrent_mux {
            let mux = Arc::new(vm.into_multiplexed()?);
            let workers = branch_fuzz.concurrency.clamp(1, 8);
            let queue: Arc<StdMutex<VecDeque<PlannedHttpFuzzOp>>> =
                Arc::new(StdMutex::new(plan.iter().cloned().collect()));
            let hist_shared: Arc<StdMutex<Vec<HistoryOp>>> =
                Arc::new(StdMutex::new(Vec::with_capacity(plan.len())));
            let statuses_shared: Arc<StdMutex<Vec<u16>>> =
                Arc::new(StdMutex::new(Vec::with_capacity(plan.len())));
            let mut base_headers = sg.service.headers.clone();
            for (k, v) in &branch_fuzz.headers {
                base_headers.insert(k.clone(), v.clone());
            }
            let mut set: JoinSet<Result<()>> = JoinSet::new();
            for wid in 0..workers {
                let q = Arc::clone(&queue);
                let hs = Arc::clone(&hist_shared);
                let ss = Arc::clone(&statuses_shared);
                let cmux = Arc::clone(&mux);
                let burl = base_url.clone();
                let bheaders = base_headers.clone();
                set.spawn(async move {
                    loop {
                        let next = { q.lock().unwrap_or_else(|e| e.into_inner()).pop_front() };
                        let Some(op) = next else { break };
                        let url = format!("{burl}{}", op.path);
                        let mut headers = bheaders.clone();
                        if let Some(etag) = &op.if_match {
                            headers.insert("If-Match".to_string(), etag.clone());
                        }
                        let body = op.body.as_deref().unwrap_or("");
                        let op_json = serde_json::json!({
                            "method": op.method,
                            "url": url,
                            "headers": headers,
                            "body": body,
                            "concurrent": 1,
                        })
                        .to_string();
                        let inv = run_start.elapsed().as_nanos() as u64;
                        let out = cmux.client_op(wid as u8, "@http", &op_json, 4_000).await;
                        let ret = run_start.elapsed().as_nanos() as u64;
                        let outcome = match out {
                            Ok(o) => {
                                if let Ok(resp) = serde_json::from_str::<GuestHttpResp>(&o.result_json) {
                                    if let Some(att) = resp.attempts.into_iter().next() {
                                        if let Some(code) = att.status {
                                            ss.lock().unwrap_or_else(|e| e.into_inner()).push(code);
                                        }
                                        classify_http_stateful_outcome(
                                            &op.kv_op,
                                            att.status,
                                            &att.body,
                                            att.timed_out,
                                            att.error.as_deref(),
                                        )
                                    } else {
                                        OpOutcome::Indeterminate {
                                            reason: "empty HTTP attempt list".to_string(),
                                        }
                                    }
                                } else {
                                    OpOutcome::Indeterminate {
                                        reason: o
                                            .error
                                            .unwrap_or_else(|| "malformed @http reply".to_string()),
                                    }
                                }
                            }
                            Err(e) => OpOutcome::Indeterminate {
                                reason: format!("{e:#}"),
                            },
                        };
                        hs.lock().unwrap_or_else(|e| e.into_inner()).push(HistoryOp {
                            op_id: op.op_id,
                            client_id: (wid + 1) as u8,
                            target_node: 1,
                            invoke_ns: inv,
                            return_ns: ret,
                            op: op.kv_op,
                            outcome,
                        });
                    }
                    Ok(())
                });
            }
            while let Some(joined) = set.join_next().await {
                joined.context("hunt concurrent fuzz worker panicked")??;
            }
            history = std::mem::take(&mut *hist_shared.lock().unwrap_or_else(|e| e.into_inner()));
            http_statuses.extend(std::mem::take(
                &mut *statuses_shared.lock().unwrap_or_else(|e| e.into_inner()),
            ));
            ops_committed = history
                .iter()
                .filter(|h| matches!(h.outcome, OpOutcome::Ok { .. }))
                .count() as u64;
            drain_mux_properties(&mux, &mut ev.properties, redactor).await;
            let sancov = mux.read_coverage(false).await.ok();
            let (_, fv, live_budget) = evaluate_http_stateful_history(&history);
            violations.extend(fv);
            if live_budget && violations.is_empty() {
                inconclusive_reason = Some("fuzz live oracle budget exceeded".to_string());
            }

            if needs_cold_recovery && violations.is_empty() {
                if enospc_fired && sg.faults.enospc_release_before_crash {
                    let _ = mux
                        .call(GuestRequest::ReleaseDisk, mux.rpc_timeout())
                        .await;
                }
                let _ = mux.trigger_writeback().await;
                nbd.freeze();
                let nbd_delays = nbd.delays_injected();
                let faults_injected = nbd.faults_injected();
                mux.kill_hard().await?;
                let store = nbd.shutdown().await?;
                let nbd_writes = store
                    .metrics()
                    .writes
                    .saturating_sub(live_disk.metrics.writes)
                    .saturating_sub(enospc_fill_writes);
                let errnos = arm_errnos(arm, faults_injected, enospc_fired);
                let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
                if let Some(sc) = sancov {
                    merge_sancov_edges(&mut bm, &sc.non_zero_edges);
                }
                let crash_out = apply_hunt_crash(&store, arm);
                let crash_snap = crash_out.snapshot;
                let cow_patch = bounded_cow_patch(&crash_snap);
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
                    allow_pre_fs_err,
                    &rec_dir,
                    crash_snap,
                    history.clone(),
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
                let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
                    faults: arm_faults.clone(),
                    failure: HttpFailureSignature {
                        violation_kinds: sorted_violation_kinds(&violations),
                        phase: format!("hunt_{}", arm.label()),
                        failing_barrier_flush: None,
                        failing_policy_torn_4k: matches!(arm, HuntFaultArm::PowerCutTorn4k { .. }),
                        failing_policy_keep_all: false,
                        digest_sha256: hash_failure_digest(&arm.label(), &violations),
                        barrier_anchor: None,
                    },
                    live_committed: ops_committed,
                    post_crash_replay_key: None,
                    workload_override: None,
                    fuzz_override: Some(branch_fuzz.clone()),
                    cow_patch,
                    exact_disk_attempts: Vec::new(),
                    exact_disk_webhook_attempts: Vec::new(),
                    exact_disk_fuzz_history: history,
                    exact_disk_byo_receipts: Vec::new(),
                    exact_disk_byo_ambiguous: Vec::new(),
                    exact_disk_mock_effects: Vec::new(),
                });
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
                    faults_injected,
                    mem_high: ev.memory_high_events,
                    oom_kills: ev.memory_oom_kills,
                    seed_payload,
                });
            }

            // Clear live cgroup chaos on MultiplexedVm before graceful shutdown, preserving
            // post-workload `memory.high` / `oom_kill` counters from the guest reply!
            if !sg.service.oneshot && arm_faults.has_live_non_storage_chaos() {
                let rpc_to = mux.rpc_timeout();
                let _ = mux
                    .call(
                        GuestRequest::ProcessFreeze {
                            target: None,
                            frozen: false,
                            max_duration_ms: 3_000,
                        },
                        rpc_to,
                    )
                    .await;
                let _ = mux
                    .call(
                        GuestRequest::CpuThrottle {
                            target: None,
                            quota_pct: None,
                            period_us: 100_000,
                        },
                        rpc_to,
                    )
                    .await;
                if let Ok(GuestResponse::MemoryState {
                    high_events,
                    oom_kill_events,
                    ..
                }) = mux
                    .call(
                        GuestRequest::MemoryLimit {
                            target: None,
                            high_bytes: None,
                            max_bytes: None,
                            relative_unreclaimable_pct: None,
                            headroom_bytes: None,
                            oom_group: false,
                            clear: true,
                        },
                        rpc_to,
                    )
                    .await
                {
                    ev.memory_high_events = ev.memory_high_events.max(high_events);
                    ev.memory_oom_kills = ev.memory_oom_kills.max(oom_kill_events);
                }
            }
            let _ = mux.trigger_writeback().await;
            let nbd_writes = nbd.writes_seen();
            let nbd_delays = nbd.delays_injected();
            let faults_injected = nbd.faults_injected();
            mux.shutdown_graceful().await?;
            let store = nbd.shutdown().await?;
            let errnos = arm_errnos(arm, faults_injected, enospc_fired);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let pe = ev.properties.evaluate(false, cfg.strict_properties);
            violations.extend(pe.violations);
            let mut live_faults = arm_faults.clone();
            live_faults.power_cut = false;
            live_faults.torn_4k = false;
            let live_phase = if needs_cold_recovery {
                "hunt_live_fuzz".to_string()
            } else {
                format!("hunt_{}", arm.label())
            };
            let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
                faults: live_faults,
                failure: HttpFailureSignature {
                    violation_kinds: sorted_violation_kinds(&violations),
                    phase: live_phase.clone(),
                    failing_barrier_flush: None,
                    failing_policy_torn_4k: false,
                    failing_policy_keep_all: false,
                    digest_sha256: hash_failure_digest(&live_phase, &violations),
                    barrier_anchor: None,
                },
                live_committed: ops_committed,
                post_crash_replay_key: None,
                workload_override: None,
                fuzz_override: Some(branch_fuzz.clone()),
                cow_patch: None,
                exact_disk_attempts: Vec::new(),
                exact_disk_webhook_attempts: Vec::new(),
                exact_disk_fuzz_history: Vec::new(),
                exact_disk_byo_receipts: Vec::new(),
                exact_disk_byo_ambiguous: Vec::new(),
                exact_disk_mock_effects: Vec::new(),
            });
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
                faults_injected,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
                seed_payload,
            });
        }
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
        let (_, fv, live_budget) = evaluate_http_stateful_history(&history);
        violations.extend(fv);
        if live_budget && violations.is_empty() {
            inconclusive_reason = Some("fuzz live oracle budget exceeded".to_string());
        }

        if needs_cold_recovery && violations.is_empty() {
            if enospc_fired && sg.faults.enospc_release_before_crash {
                let _ = vm.release_disk().await;
            }
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            let faults_injected = nbd.faults_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes)
                .saturating_sub(enospc_fill_writes);
            let errnos = arm_errnos(arm, faults_injected, enospc_fired);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_out = apply_hunt_crash(&store, arm);
            let crash_snap = crash_out.snapshot;
            let cow_patch = bounded_cow_patch(&crash_snap);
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
                allow_pre_fs_err,
                &rec_dir,
                crash_snap,
                history.clone(),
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
            let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
                faults: arm_faults.clone(),
                failure: HttpFailureSignature {
                    violation_kinds: sorted_violation_kinds(&violations),
                    phase: format!("hunt_{}", arm.label()),
                    failing_barrier_flush: None,
                    failing_policy_torn_4k: matches!(arm, HuntFaultArm::PowerCutTorn4k { .. }),
                    failing_policy_keep_all: false,
                    digest_sha256: hash_failure_digest(&arm.label(), &violations),
                    barrier_anchor: None,
                },
                live_committed: ops_committed,
                post_crash_replay_key: None,
                workload_override: None,
                fuzz_override: Some(branch_fuzz.clone()),
                cow_patch,
                exact_disk_attempts: Vec::new(),
                exact_disk_webhook_attempts: Vec::new(),
                exact_disk_fuzz_history: history,
                exact_disk_byo_receipts: Vec::new(),
                exact_disk_byo_ambiguous: Vec::new(),
                exact_disk_mock_effects: Vec::new(),
            });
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
                faults_injected,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
                seed_payload,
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
        let nbd_writes = nbd.writes_seen();
        let nbd_delays = nbd.delays_injected();
        let faults_injected = nbd.faults_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let errnos = arm_errnos(arm, faults_injected, enospc_fired);
        let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        let mut live_faults = arm_faults.clone();
        live_faults.power_cut = false;
        live_faults.torn_4k = false;
        let live_phase = if needs_cold_recovery {
            "hunt_live_fuzz".to_string()
        } else {
            format!("hunt_{}", arm.label())
        };
        let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
            faults: live_faults,
            failure: HttpFailureSignature {
                violation_kinds: sorted_violation_kinds(&violations),
                phase: live_phase.clone(),
                failing_barrier_flush: None,
                failing_policy_torn_4k: false,
                failing_policy_keep_all: false,
                digest_sha256: hash_failure_digest(&live_phase, &violations),
                barrier_anchor: None,
            },
            live_committed: ops_committed,
            post_crash_replay_key: None,
            workload_override: None,
            fuzz_override: Some(branch_fuzz),
            cow_patch: None,
            exact_disk_attempts: Vec::new(),
            exact_disk_webhook_attempts: Vec::new(),
            exact_disk_fuzz_history: Vec::new(),
            exact_disk_byo_receipts: Vec::new(),
            exact_disk_byo_ambiguous: Vec::new(),
            exact_disk_mock_effects: Vec::new(),
        });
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
            faults_injected,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
            seed_payload,
        })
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
        let mut byo_statuses: Vec<u16> = Vec::with_capacity(4);
        byo_statuses.push(if wl_out.exit_code == 0 {
            200
        } else {
            500 + (wl_out.exit_code.unsigned_abs().min(99) as u16)
        });
        if !ambiguous.is_empty() {
            byo_statuses.push(202);
        }
        drain_vm_properties(&mut vm, &mut ev.properties, redactor).await;
        let sancov = vm.read_coverage(false).await.ok();

        if needs_cold_recovery {
            if enospc_fired && sg.faults.enospc_release_before_crash {
                let _ = vm.release_disk().await;
            }
            let pre_crash_effects = if !sg.service.mocks.is_empty() {
                vm.mock_drain(false).await.map(|(r, _)| r).unwrap_or_default()
            } else {
                Vec::new()
            };
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            let faults_injected = nbd.faults_injected();
            if faults_injected > 0 || enospc_fired {
                byo_statuses.push(503);
            }
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes)
                .saturating_sub(enospc_fill_writes);
            let errnos = arm_errnos(arm, faults_injected, enospc_fired);
            let mut bm = build_tier_c_bitmap(store.trace(), &byo_statuses, &errnos);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_out = apply_hunt_crash(&store, arm);
            let crash_snap = crash_out.snapshot;
            let cow_patch = bounded_cow_patch(&crash_snap);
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
                allow_pre_fs_err,
                branch_seed,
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
            let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
                faults: arm_faults.clone(),
                failure: HttpFailureSignature {
                    violation_kinds: sorted_violation_kinds(&violations),
                    phase: format!("hunt_{}", arm.label()),
                    failing_barrier_flush: None,
                    failing_policy_torn_4k: matches!(arm, HuntFaultArm::PowerCutTorn4k { .. }),
                    failing_policy_keep_all: false,
                    digest_sha256: hash_failure_digest(&arm.label(), &violations),
                    barrier_anchor: None,
                },
                live_committed: ops_committed,
                post_crash_replay_key: None,
                workload_override: None,
                fuzz_override: None,
                cow_patch,
                exact_disk_attempts: Vec::new(),
                exact_disk_webhook_attempts: Vec::new(),
                exact_disk_fuzz_history: Vec::new(),
                exact_disk_byo_receipts: receipts,
                exact_disk_byo_ambiguous: ambiguous,
                exact_disk_mock_effects: pre_crash_effects,
            });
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
                faults_injected,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
                seed_payload,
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
            byo_statuses.push(503);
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
            byo_statuses.push(if v_out.exit_code == 0 {
                200
            } else {
                500 + (v_out.exit_code.unsigned_abs().min(99) as u16)
            });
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
        } else if wl_out.exit_code != 0 && ev.memory_oom_kills == 0 && nbd.faults_injected() == 0 {
            inconclusive_reason = Some(format!(
                "BYO workload_cmd exited {} with 0 receipts",
                wl_out.exit_code
            ));
        }

        let _ = vm.trigger_writeback().await;
        let nbd_writes = nbd.writes_seen();
        let nbd_delays = nbd.delays_injected();
        let faults_injected = nbd.faults_injected();
        if faults_injected > 0 || ev.memory_oom_kills > 0 {
            byo_statuses.push(503);
        }
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let errnos = arm_errnos(arm, faults_injected, enospc_fired);
        let mut bm = build_tier_c_bitmap(store.trace(), &byo_statuses, &errnos);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
            faults: arm_faults.clone(),
            failure: HttpFailureSignature {
                violation_kinds: sorted_violation_kinds(&violations),
                phase: format!("hunt_{}", arm.label()),
                failing_barrier_flush: None,
                failing_policy_torn_4k: false,
                failing_policy_keep_all: false,
                digest_sha256: hash_failure_digest(&arm.label(), &violations),
                barrier_anchor: None,
            },
            live_committed: ops_committed,
            post_crash_replay_key: None,
            workload_override: None,
            fuzz_override: None,
            cow_patch: None,
            exact_disk_attempts: Vec::new(),
            exact_disk_webhook_attempts: Vec::new(),
            exact_disk_fuzz_history: Vec::new(),
            exact_disk_byo_receipts: Vec::new(),
            exact_disk_byo_ambiguous: Vec::new(),
            exact_disk_mock_effects: Vec::new(),
        });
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
            faults_injected,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
            seed_payload,
        })
    } else {
        // Default `[workload.http]` Payment Ledger mode!
        let mut branch_wl = sg.workload.clone();
        branch_wl.ops = if matches!(arm, HuntFaultArm::Enospc { .. }) {
            sg.workload.ops.clamp(3, 4)
        } else {
            sg.workload.ops.clamp(2, 4)
        };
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

        if needs_cold_recovery {
            if enospc_fired && sg.faults.enospc_release_before_crash {
                let _ = vm.release_disk().await;
            }
            let _ = vm.trigger_writeback().await;
            nbd.freeze();
            let nbd_delays = nbd.delays_injected();
            let faults_injected = nbd.faults_injected();
            vm.kill_hard().await?;
            let store = nbd.shutdown().await?;
            let nbd_writes = store
                .metrics()
                .writes
                .saturating_sub(live_disk.metrics.writes)
                .saturating_sub(enospc_fill_writes);
            let errnos = arm_errnos(arm, faults_injected, enospc_fired);
            let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
            if let Some(sc) = sancov {
                merge_sancov_edges(&mut bm, &sc.non_zero_edges);
            }
            let crash_out = apply_hunt_crash(&store, arm);
            let crash_snap = crash_out.snapshot;
            let cow_patch = bounded_cow_patch(&crash_snap);
            let rec_dir = dir.join("rec");
            std::fs::create_dir_all(&rec_dir)?;
            let last_committed_tx = transfers.iter().rev().find(|pt| {
                attempts.iter().any(|a| {
                    a.idempotency_key == pt.key
                        && matches!(a.outcome, TransferOutcome::Committed { .. })
                })
            });
            let post_crash_key = last_committed_tx.map(|pt| pt.key.clone());
            let (rec_v, rec_budget, rec_props) = evaluate_http_recovery_candidate(
                assets,
                &sg.service,
                &branch_wl,
                &ledger_spec,
                rd,
                sg.sqlite_integrity_check.as_deref(),
                cfg.accel,
                cfg.fs_type,
                allow_pre_fs_err,
                &rec_dir,
                crash_snap,
                attempts.clone(),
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
            let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
                faults: arm_faults.clone(),
                failure: HttpFailureSignature {
                    violation_kinds: sorted_violation_kinds(&violations),
                    phase: format!("hunt_{}", arm.label()),
                    failing_barrier_flush: None,
                    failing_policy_torn_4k: matches!(arm, HuntFaultArm::PowerCutTorn4k { .. }),
                    failing_policy_keep_all: false,
                    digest_sha256: hash_failure_digest(&arm.label(), &violations),
                    barrier_anchor: None,
                },
                live_committed: ops_committed,
                post_crash_replay_key: post_crash_key,
                workload_override: Some(branch_wl.clone()),
                fuzz_override: None,
                cow_patch,
                exact_disk_attempts: attempts,
                exact_disk_webhook_attempts: Vec::new(),
                exact_disk_fuzz_history: Vec::new(),
                exact_disk_byo_receipts: Vec::new(),
                exact_disk_byo_ambiguous: Vec::new(),
                exact_disk_mock_effects: Vec::new(),
            });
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
                faults_injected,
                mem_high: ev.memory_high_events,
                oom_kills: ev.memory_oom_kills,
                seed_payload,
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
        let nbd_writes = nbd.writes_seen();
        let nbd_delays = nbd.delays_injected();
        let faults_injected = nbd.faults_injected();
        vm.shutdown_graceful().await?;
        let store = nbd.shutdown().await?;
        let errnos = arm_errnos(arm, faults_injected, enospc_fired);
        let mut bm = build_tier_c_bitmap(store.trace(), &http_statuses, &errnos);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }
        let pe = ev.properties.evaluate(false, cfg.strict_properties);
        violations.extend(pe.violations);
        let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Service {
            faults: arm_faults.clone(),
            failure: HttpFailureSignature {
                violation_kinds: sorted_violation_kinds(&violations),
                phase: format!("hunt_{}", arm.label()),
                failing_barrier_flush: None,
                failing_policy_torn_4k: false,
                failing_policy_keep_all: false,
                digest_sha256: hash_failure_digest(&arm.label(), &violations),
                barrier_anchor: None,
            },
            live_committed: ops_committed,
            post_crash_replay_key: None,
            workload_override: Some(branch_wl),
            fuzz_override: None,
            cow_patch: None,
            exact_disk_attempts: Vec::new(),
            exact_disk_webhook_attempts: Vec::new(),
            exact_disk_fuzz_history: Vec::new(),
            exact_disk_byo_receipts: Vec::new(),
            exact_disk_byo_ambiguous: Vec::new(),
            exact_disk_mock_effects: Vec::new(),
        });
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
            faults_injected,
            mem_high: ev.memory_high_events,
            oom_kills: ev.memory_oom_kills,
            seed_payload,
        })
    }
}

fn apply_hunt_crash(store: &BlockStore, arm: &HuntFaultArm) -> CrashOutcome {
    match arm {
        HuntFaultArm::PowerCutTorn4k { seed, tail_only } => apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::TornWrite4K {
                keep_prob_pct: 100,
                tear_prob_pct: 100,
                pattern: if *tail_only {
                    Tear4kPattern::TailOnly
                } else {
                    Tear4kPattern::HeadOnly
                },
            },
            *seed,
        ),
        HuntFaultArm::PowerCutDrop { seed }
        | HuntFaultArm::DiskEio { seed, .. }
        | HuntFaultArm::Enospc { seed } => apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            *seed,
        ),
        _ => apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::KeepAllUnflushed,
            0,
        ),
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

    let initial_sched = build_hunt_nbd_schedule(arm, branch_id, "hunt-kv");

    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::from_live_state(live_disk.clone()),
        NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: initial_sched.clone(),
        },
    )
    .await?;

    let mut fcfg = VmConfig::new(assets.clone(), nbd_sock, &dir, cfg.accel)
        .enable_qmp(&dir)
        .enable_props_stream(&dir);
    fcfg.memory_mb = effective_mem_mb;
    fcfg.vcpus = cfg.vcpus.clamp(1, 4);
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
    let mut kv_statuses: Vec<u16> = Vec::new();

    let mut enospc_fired = false;
    let mut enospc_fill_writes = 0u64;
    match arm {
        HuntFaultArm::Enospc { .. } => {
            let writes_pre = nbd.writes_seen();
            if vm.fill_disk(4096).await.is_ok() {
                enospc_fired = true;
                let _ = vm.trigger_writeback().await;
                enospc_fill_writes = nbd.writes_seen().saturating_sub(writes_pre);
            }
        }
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

    let is_io_fault = matches!(
        arm,
        HuntFaultArm::DiskEio { .. } | HuntFaultArm::Enospc { .. }
    );
    let mut ops_committed = 0u64;
    let mut highest_acked_op: u64 = 2; // golden root ops 1 & 2
    let mut ambiguous_op_indices: Vec<u64> = Vec::new();
    let mut ambiguous_txs: Vec<InFlightTx> = Vec::new();
    let kv_ops = generate_workload_ops(&hunt_kv_workload(cfg.base_seed));
    for (offset_idx, (k, v)) in kv_ops.into_iter().skip(2).take(2).enumerate() {
        let op_idx = (offset_idx as u64) + 3;
        match vm.kv_put(cfg.kv_sync_mode, &k, &v).await {
            Ok(_) => {
                ack.insert(k, v);
                ops_committed += 1;
                highest_acked_op = op_idx;
                kv_statuses.push(200);
            }
            Err(_) if is_io_fault => {
                // Target rejected write on injected EIO/ENOSPC (ambiguous: may have persisted
                // e.g. if `rename()` succeeded before `dir.sync_all()` returned `-EIO`).
                ambiguous_op_indices.push(op_idx);
                ambiguous_txs.push(InFlightTx {
                    put: (k, v),
                    delete_key: None,
                });
                kv_statuses.push(503);
            }
            Err(e) => return Err(e),
        }
    }

    let mut props = PropertyLedger::from_config(&cfg.properties);
    drain_vm_properties(&mut vm, &mut props, redactor).await;
    let sancov = vm.read_coverage(false).await.ok();

    let needs_cold_recovery = matches!(
        arm,
        HuntFaultArm::PowerCutDrop { .. }
            | HuntFaultArm::PowerCutTorn4k { .. }
            | HuntFaultArm::DiskEio { .. }
            | HuntFaultArm::Enospc { .. }
    );

    if needs_cold_recovery {
        let _ = vm.trigger_writeback().await;
        nbd.freeze();
        let nbd_delays = nbd.delays_injected();
        let faults_injected = nbd.faults_injected();
        vm.kill_hard().await?;
        let store = nbd.shutdown().await?;
        let nbd_writes = store
            .metrics()
            .writes
            .saturating_sub(live_disk.metrics.writes)
            .saturating_sub(enospc_fill_writes);
        let errnos = arm_errnos(arm, faults_injected, enospc_fired);
        let mut bm = build_tier_c_bitmap(store.trace(), &kv_statuses, &errnos);
        if let Some(sc) = sancov {
            merge_sancov_edges(&mut bm, &sc.non_zero_edges);
        }

        let crash_out = apply_hunt_crash(&store, arm);
        let crash_snap = crash_out.snapshot;
        let cow_patch = bounded_cow_patch(&crash_snap);
        let nbd_summary = NbdSummary {
            base_disk_sha256: store.durable_snapshot().base().sha256().to_string(),
            pre_crash_durable_sha256: crash_out.pre_crash_durable_sha256,
            post_crash_disk_sha256: crash_out.post_crash_disk_sha256,
            writes: store.metrics().writes,
            fua_writes: store.metrics().fua_writes,
            flushes: store.metrics().flushes,
            volatile_ops_total: crash_out.volatile_ops_total,
            volatile_ops_kept: crash_out.volatile_ops_kept,
            volatile_ops_dropped: crash_out.volatile_ops_dropped,
            volatile_ops_torn: crash_out.volatile_ops_torn,
            dirty_sectors_post_crash: crash_snap.dirty_sector_count(),
            faults_injected,
        };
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
        rec_cfg.vcpus = cfg.vcpus.clamp(1, 4);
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

        let ov = evaluate_oracles_with_ambiguous(
            mount_ok,
            mount_err,
            kv.integrity_ok,
            kv.error.unwrap_or_else(|| "ok".to_string()),
            &ack,
            &BTreeSet::new(),
            None,
            &ambiguous_txs,
            &kv.entries,
        );
        let missing_key_count = ack.keys().filter(|k| !kv.entries.contains_key(*k)).count();
        let mismatched_key_count = ack
            .iter()
            .filter(|(k, v)| kv.entries.get(*k).is_some_and(|a| a != *v))
            .count();
        let oracle_sig = ov.failure_signature;
        violations.extend(ov.violations);
        let pe = props.evaluate(false, cfg.strict_properties);
        let prop_failed = !pe.violations.is_empty();
        violations.extend(pe.violations);

        let seed_payload = (!violations.is_empty()).then(|| {
            let (crash_policy, crash_seed) = match arm {
                HuntFaultArm::PowerCutTorn4k { seed, tail_only } => (
                    CrashPolicy::TornWrite4K {
                        keep_prob_pct: 100,
                        tear_prob_pct: 100,
                        pattern: if *tail_only {
                            Tear4kPattern::TailOnly
                        } else {
                            Tear4kPattern::HeadOnly
                        },
                    },
                    *seed,
                ),
                HuntFaultArm::PowerCutDrop { seed }
                | HuntFaultArm::DiskEio { seed, .. }
                | HuntFaultArm::Enospc { seed } => (CrashPolicy::DropAllUnflushed, *seed),
                _ => (CrashPolicy::DropAllUnflushed, cfg.base_seed),
            };
            // For live replay compatibility on KV DiskEio seeds, anchor the fault at op 3
            // (after Boot-1 ext4 mount and ops 1..2) so Boot-1 mount isn't aborted by nth=1!
            let replay_sched = match arm {
                HuntFaultArm::DiskEio { on_flush, .. } => Some(NbdFaultSchedule {
                    rules: vec![NbdFaultRule {
                        matcher: if *on_flush {
                            NbdFaultMatcher::FlushAfterMarker {
                                after_marker: "op:3".to_string(),
                                before_marker: None,
                                nth: 1,
                            }
                        } else {
                            NbdFaultMatcher::WriteShape {
                                after_marker: Some("op:3".to_string()),
                                before_marker: None,
                                min_len: Some(512),
                                max_len: None,
                                inplace: None,
                                fua: None,
                                nth: 1,
                            }
                        },
                        action: NbdFaultAction::Error,
                        error: NbdErrKind::Eio,
                        count: 2,
                        sticky: false,
                        label: Some(format!("hunt-kv-disk-eio-b{branch_id}")),
                    }],
                    ..Default::default()
                }),
                _ => initial_sched.clone(),
            };
            let failure = match oracle_sig {
                Some(sig) if !prop_failed => sig,
                _ => FailureSignature {
                    violation_kinds: sorted_violation_kinds(&violations),
                    missing_key_count,
                    mismatched_key_count,
                    integrity_ok: kv.integrity_ok,
                    mount_ok,
                    digest_sha256: hash_failure_digest(&arm.label(), &violations),
                    barrier_anchor: None,
                },
            };
            HuntBranchSeed::Kv {
                crash_policy,
                crash_seed,
                fault_schedule: replay_sched,
                fill_disk_after_op: matches!(arm, HuntFaultArm::Enospc { .. }).then_some(2),
                acked_op_count: highest_acked_op,
                acked_count: ack.len(),
                ambiguous_op_indices: ambiguous_op_indices.clone(),
                nbd_summary,
                failure,
                cow_patch,
            }
        });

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
            faults_injected,
            mem_high: 0,
            oom_kills: 0,
            seed_payload,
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
    let mut missing_key_count = 0usize;
    let mut mismatched_key_count = 0usize;
    for (k, expected) in &ack {
        match kv.entries.get(k) {
            Some(actual) if actual == expected => {}
            Some(_) => {
                mismatched_key_count += 1;
                violations.push(Violation {
                    kind: ViolationKind::CorruptedWriteValue,
                    message: format!("live branch value mismatch for key {k}"),
                });
            }
            None => {
                missing_key_count += 1;
                violations.push(Violation {
                    kind: ViolationKind::LostAcknowledgedWrite,
                    message: format!("live branch lost acknowledged key {k}"),
                });
            }
        }
    }
    let pe = props.evaluate(false, cfg.strict_properties);
    violations.extend(pe.violations);
    if props.dropped_events > 0 || props.malformed_lines > 0 || props.truncated {
        inconclusive_reason = Some("property events dropped/truncated during branch".to_string());
    }

    let nbd_writes = nbd.writes_seen();
    let nbd_delays = nbd.delays_injected();
    let faults_injected = nbd.faults_injected();
    vm.shutdown_graceful().await?;
    let store = nbd.shutdown().await?;
    let errnos = arm_errnos(arm, faults_injected, enospc_fired);
    let mut bm = build_tier_c_bitmap(store.trace(), &kv_statuses, &errnos);
    if let Some(sc) = sancov {
        merge_sancov_edges(&mut bm, &sc.non_zero_edges);
    }
    let seed_payload = (!violations.is_empty()).then(|| HuntBranchSeed::Kv {
        crash_policy: CrashPolicy::KeepAllUnflushed,
        crash_seed: cfg.base_seed ^ (branch_id as u64),
        fault_schedule: initial_sched,
        fill_disk_after_op: None,
        acked_op_count: highest_acked_op,
        acked_count: ack.len(),
        ambiguous_op_indices,
        nbd_summary: NbdSummary {
            base_disk_sha256: store.durable_snapshot().base().sha256().to_string(),
            pre_crash_durable_sha256: store.durable_snapshot().disk_sha256(),
            post_crash_disk_sha256: store.durable_snapshot().disk_sha256(),
            writes: store.metrics().writes,
            fua_writes: store.metrics().fua_writes,
            flushes: store.metrics().flushes,
            volatile_ops_total: store.volatile_ops().len(),
            volatile_ops_kept: 0,
            volatile_ops_dropped: 0,
            volatile_ops_torn: 0,
            dirty_sectors_post_crash: store.durable_snapshot().dirty_sector_count(),
            faults_injected,
        },
        failure: FailureSignature {
            violation_kinds: sorted_violation_kinds(&violations),
            missing_key_count,
            mismatched_key_count,
            integrity_ok: kv.integrity_ok,
            mount_ok: true,
            digest_sha256: hash_failure_digest(&arm.label(), &violations),
            barrier_anchor: None,
        },
        cow_patch: None,
    });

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
        faults_injected,
        mem_high: 0,
        oom_kills: 0,
        seed_payload,
    })
}
