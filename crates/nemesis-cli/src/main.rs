mod net_smoke;
mod pack;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use nemesis_nbd::{
    BaseDisk, CrashPolicy, NbdErrKind, NbdEventKind, NbdFaultSchedule, Tear4kPattern,
};
use nemesis_oracle::{
    replay_seed, replay_seed_with_overrides, run_barrier_sweep, run_campaign, run_guided_search,
    run_trial, shrink_crash, BugSeed, CampaignConfig, CrashSpec, GuidedSearchConfig,
    NestedCrashSpec, ReplayMode, SweepConfig, TargetSpec, TraceRecord, WorkloadSpec,
    SCHEMA_VERSION,
};
use nemesis_vm::{GuestAssets, KvSyncMode, VmAccel};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "nemesis",
    version,
    about = "Open-Core Rootless Deterministic Crash-Consistency & Chaos-Replay Engine"
)]
struct Cli {
    /// Path to .nemesis-cache containing guest/vmlinuz-virt, initramfs.cpio, base-ext4-32m.img
    #[arg(long, global = true, default_value = ".nemesis-cache")]
    cache_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum TargetArg {
    KvNaive,
    KvNoDirFsync,
    KvFullFsync,
    SqliteWalOff,
    SqliteWalNormal,
    SqliteWalFull,
    DuckdbWalStandard,
    DuckdbWalFull,
    DuckdbWalNone,
    Pack,
}

#[derive(Clone, Copy, ValueEnum)]
enum PolicyArg {
    DropAll,
    KeepAll,
    Reorder,
    Torn,
    Torn4k,
    Prefix,
}

#[derive(Clone, Copy, ValueEnum)]
enum Tear4kPatternArg {
    Random,
    InOrderPrefix,
    OutOfOrderSubset,
    HeadOnly,
    TailOnly,
}

impl From<Tear4kPatternArg> for Tear4kPattern {
    fn from(p: Tear4kPatternArg) -> Self {
        match p {
            Tear4kPatternArg::Random => Tear4kPattern::Random,
            Tear4kPatternArg::InOrderPrefix => Tear4kPattern::InOrderPrefix,
            Tear4kPatternArg::OutOfOrderSubset => Tear4kPattern::OutOfOrderSubset,
            Tear4kPatternArg::HeadOnly => Tear4kPattern::HeadOnly,
            Tear4kPatternArg::TailOnly => Tear4kPattern::TailOnly,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum IoErrArg {
    Eio,
    Enospc,
}

impl From<IoErrArg> for NbdErrKind {
    fn from(e: IoErrArg) -> Self {
        match e {
            IoErrArg::Eio => NbdErrKind::Eio,
            IoErrArg::Enospc => NbdErrKind::Enospc,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum AccelArg {
    Auto,
    Kvm,
    Tcg,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReplayAccelArg {
    /// Auto-detect KVM if /dev/kvm is R/W, else deterministic TCG (portable across laptops & free CI).
    Auto,
    /// Force KVM hardware acceleration.
    Kvm,
    /// Force deterministic single-vCPU TCG icount.
    Tcg,
    /// Strictly use whatever `crash.accel` was recorded inside bug.seed.
    Seed,
}

impl ReplayAccelArg {
    fn to_override(self) -> Option<VmAccel> {
        match self {
            ReplayAccelArg::Auto => Some(AccelArg::Auto.into()),
            ReplayAccelArg::Kvm => Some(VmAccel::Kvm),
            ReplayAccelArg::Tcg => Some(VmAccel::TcgIcount),
            ReplayAccelArg::Seed => None,
        }
    }
}

fn detect_kvm_available() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok()
}

impl From<AccelArg> for VmAccel {
    fn from(a: AccelArg) -> Self {
        match a {
            AccelArg::Auto => {
                if detect_kvm_available() {
                    VmAccel::Kvm
                } else {
                    VmAccel::TcgIcount
                }
            }
            AccelArg::Kvm => VmAccel::Kvm,
            AccelArg::Tcg => VmAccel::TcgIcount,
        }
    }
}

fn default_parallel_jobs() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    (cpus / 2).clamp(1, 6)
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a single live crash-consistency trial
    Run {
        #[arg(long, value_enum)]
        target: TargetArg,

        #[arg(long, value_enum, default_value = "drop-all")]
        policy: PolicyArg,

        #[arg(long, default_value_t = 42)]
        seed: u64,

        #[arg(long, default_value_t = 1)]
        workload_seed: u64,

        #[arg(long, default_value_t = 12)]
        ops: u64,

        #[arg(long)]
        crash_after: Option<u64>,

        #[arg(long, default_value_t = 512)]
        value_bytes: usize,

        #[arg(long, default_value_t = 4)]
        wal_autocheckpoint: i64,

        #[arg(long, default_value_t = 0)]
        checkpoint_every: u64,

        /// Bootstrap SQLite/DuckDB durably before workload (models existing production DB)
        #[arg(long)]
        bootstrap_durable: bool,

        /// Mix deterministic DELETEs into transactions (DuckDB: tests delete durability & atomicity)
        #[arg(long)]
        mix_deletes: bool,

        /// Run CHECKPOINT inside the final recovery verifier (DuckDB)
        #[arg(long)]
        verify_checkpoint: bool,

        /// Path to packed read-only ext4 tools image (required when `--target pack`)
        #[arg(long)]
        tools_img: Option<PathBuf>,

        /// Human label for `--target pack`
        #[arg(long, default_value = "custom")]
        pack_name: String,

        /// Relative adapter binary path inside `/mnt/tools/` (for `--target pack`)
        #[arg(long, default_value = "bin/nemesis-adapter")]
        adapter: String,

        /// Optional JSON config passed to adapter `--config` (for `--target pack`)
        #[arg(long, default_value = "")]
        pack_config: String,

        /// Guest RAM in MiB for `--target pack`
        #[arg(long, default_value_t = 384)]
        memory_mb: u32,

        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u8).range(0..=100))]
        keep_prob: u8,

        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u8).range(0..=100))]
        tear_prob: u8,

        /// Tear pattern when `--policy torn-4k` is selected
        #[arg(long, value_enum, default_value = "random")]
        tear4k_pattern: Tear4kPatternArg,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        #[arg(long)]
        freeze_before_flush: Option<u64>,

        /// Inject a live block I/O error (`--io-error`) on 1-based NBD_CMD_WRITE #N
        #[arg(long)]
        fail_write_at: Option<u64>,

        /// Inject a live block I/O error (`--io-error`) on 1-based NBD_CMD_FLUSH #N
        #[arg(long)]
        fail_flush_at: Option<u64>,

        /// Error code for live `--fail-write-at` / `--fail-flush-at` injection
        #[arg(long, value_enum, default_value = "eio")]
        io_error: IoErrArg,

        /// Keep failing all subsequent writes/flushes once live I/O error triggers
        #[arg(long)]
        io_error_sticky: bool,

        /// Inject a nested second power-cut (SIGKILL #2) during crash recovery
        #[arg(long)]
        nested_crash: bool,

        /// 1-based NBD_CMD_FLUSH index during Recovery VM #1 at which Crash #2 strikes
        /// (default 2 skips ext4 mount()'s unjournaled 1024B superblock update at flush #1)
        #[arg(long, default_value_t = 2)]
        nested_flush: u64,

        /// Crash-amnesia policy for nested Crash #2 during recovery
        #[arg(long, value_enum, default_value = "torn")]
        nested_policy: PolicyArg,

        /// Deterministic PRNG seed for nested Crash #2
        #[arg(long, default_value_t = 999)]
        nested_seed: u64,

        /// Run CHECKPOINT during Recovery VM #1 before Crash #2 (DuckDB)
        #[arg(long)]
        nested_checkpoint: bool,

        /// Disable pre-crash sync_file_range writeback (leave dirty pages in guest RAM page cache only)
        #[arg(long)]
        no_writeback: bool,

        /// Save reproducible bug.seed (+ .cow.json sidecar) if a violation is caught
        #[arg(long)]
        out_seed: Option<PathBuf>,

        /// Save chronological NDJSON event timeline to trace.jsonl
        #[arg(long)]
        trace: Option<PathBuf>,

        /// Automatically run violation-preserving causal delta-shrinker before saving outputs
        #[arg(long)]
        shrink: bool,

        /// Emit machine-readable JSON RunReport
        #[arg(long)]
        json: bool,
    },

    /// Run a flush-calibrated multi-seed randomized crash campaign across all 4 crash-amnesia policies
    Campaign {
        #[arg(long, value_enum)]
        target: TargetArg,

        #[arg(long, default_value_t = 100)]
        seeds: usize,

        #[arg(long, default_value_t = 1000)]
        base_seed: u64,

        #[arg(long, default_value_t = 12)]
        ops: u64,

        #[arg(long, default_value_t = 512)]
        value_bytes: usize,

        #[arg(long, default_value_t = 4)]
        wal_autocheckpoint: i64,

        #[arg(long, default_value_t = 0)]
        checkpoint_every: u64,

        #[arg(long)]
        bootstrap_durable: bool,

        #[arg(long)]
        mix_deletes: bool,

        #[arg(long)]
        verify_checkpoint: bool,

        #[arg(long)]
        tools_img: Option<PathBuf>,

        #[arg(long, default_value = "custom")]
        pack_name: String,

        #[arg(long, default_value = "bin/nemesis-adapter")]
        adapter: String,

        #[arg(long, default_value = "")]
        pack_config: String,

        #[arg(long, default_value_t = 384)]
        memory_mb: u32,

        /// Number of crash-amnesia CoW branches per live QEMU run when volatile_ops is non-empty
        #[arg(long, default_value_t = 1)]
        cow_branches: usize,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        #[arg(long)]
        stop_on_fail: bool,

        #[arg(long)]
        no_writeback: bool,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Exhaustive NBD-Barrier CoW Branching sweep (+ optional recursive Nested Crash During Recovery)
    Sweep {
        #[arg(long, value_enum)]
        target: TargetArg,

        #[arg(long, default_value_t = 12)]
        ops: u64,

        #[arg(long, default_value_t = 512)]
        value_bytes: usize,

        #[arg(long, default_value_t = 1)]
        workload_seed: u64,

        #[arg(long, default_value_t = 2000)]
        base_seed: u64,

        #[arg(long, default_value_t = 4)]
        wal_autocheckpoint: i64,

        #[arg(long, default_value_t = 0)]
        checkpoint_every: u64,

        #[arg(long)]
        bootstrap_durable: bool,

        #[arg(long)]
        mix_deletes: bool,

        #[arg(long)]
        verify_checkpoint: bool,

        #[arg(long)]
        tools_img: Option<PathBuf>,

        #[arg(long, default_value = "custom")]
        pack_name: String,

        #[arg(long, default_value = "bin/nemesis-adapter")]
        adapter: String,

        #[arg(long, default_value = "")]
        pack_config: String,

        #[arg(long, default_value_t = 384)]
        memory_mb: u32,

        /// Number of crash-amnesia policies branched per captured NBD_CMD_FLUSH barrier
        #[arg(long, default_value_t = 3)]
        branches_per_barrier: usize,

        /// Also branch barriers captured during target open/bootstrap
        #[arg(long)]
        include_init_barriers: bool,

        /// Recursively record recovery NBD barriers and inject Crash #2 during crash recovery
        #[arg(long)]
        nested_crash: bool,

        /// Max recovery flush barriers branched per single-crash disk when --nested-crash is set
        #[arg(long, default_value_t = 3)]
        max_nested_barriers: usize,

        /// Run CHECKPOINT inside Recovery VM #1 (DuckDB) so nested crashes torture recovery checkpoints
        #[arg(long)]
        nested_checkpoint: bool,

        /// Restrict torn-write policies strictly to 4 KiB-page-atomic `TornWrite4K` (zero 512B sector tearing)
        #[arg(long)]
        torn_4k: bool,

        /// Parallel KVM recovery VM worker pool size (defaults to min(nproc/2, 6))
        #[arg(long)]
        jobs: Option<usize>,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        #[arg(long)]
        stop_on_fail: bool,

        #[arg(long)]
        no_writeback: bool,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// UCB1 Guided Fault Optimizer (`nemesis-search`) prioritizing high-risk barriers (>4 KiB in-place overwrites)
    Search {
        #[arg(long, value_enum)]
        target: TargetArg,

        #[arg(long, default_value_t = 12)]
        ops: u64,

        #[arg(long, default_value_t = 1024)]
        value_bytes: usize,

        #[arg(long, default_value_t = 1)]
        workload_seed: u64,

        #[arg(long, default_value_t = 3000)]
        base_seed: u64,

        #[arg(long, default_value_t = 4)]
        wal_autocheckpoint: i64,

        #[arg(long, default_value_t = 0)]
        checkpoint_every: u64,

        #[arg(long)]
        bootstrap_durable: bool,

        #[arg(long)]
        mix_deletes: bool,

        #[arg(long)]
        verify_checkpoint: bool,

        #[arg(long)]
        tools_img: Option<PathBuf>,

        #[arg(long, default_value = "custom")]
        pack_name: String,

        #[arg(long, default_value = "bin/nemesis-adapter")]
        adapter: String,

        #[arg(long, default_value = "")]
        pack_config: String,

        #[arg(long, default_value_t = 384)]
        memory_mb: u32,

        /// Maximum recovery boots evaluated by UCB1 scheduler
        #[arg(long, default_value_t = 40)]
        budget: usize,

        /// Restrict torn-write arms strictly to 4 KiB-page-atomic `TornWrite4K`
        #[arg(long)]
        torn_4k: bool,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        #[arg(long)]
        stop_on_fail: bool,

        #[arg(long)]
        no_writeback: bool,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Deterministically replay a saved bug.seed in <10s
    Replay {
        seed_file: PathBuf,

        /// Replay bit-identical crashed disk directly from CoW patch sidecar (<1s, 100% deterministic)
        #[arg(long)]
        exact_disk: bool,

        /// QEMU acceleration override (`auto` works on BOTH KVM and free TCG CI runners; `seed` uses recorded accel)
        #[arg(long, value_enum, default_value = "auto")]
        accel: ReplayAccelArg,

        #[arg(long)]
        json: bool,
    },

    /// Inspect a bug.seed and optional chronological trace.jsonl NBD barrier timeline
    Inspect {
        seed_file: PathBuf,

        #[arg(long)]
        trace: Option<PathBuf>,
    },

    /// Pack any Linux binary + adapter directory into a rootless, byte-reproducible read-only ext4 tools.img
    Pack {
        src_dir: PathBuf,

        #[arg(long)]
        out: PathBuf,

        #[arg(long)]
        size_mb: Option<u64>,
    },

    /// Run a zero-config CI/PR verification gate from `nemesis.toml` (auto-detects KVM vs TCG)
    Gate {
        #[arg(default_value = "nemesis.toml")]
        config_file: PathBuf,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        #[arg(long)]
        jobs: Option<usize>,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Boot a live 3-node rootless microVM cluster on `nemesis-net` and verify L2 switching, asymmetric partition, duplication, and dual-node power-cut reboot
    NetSmoke {
        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        #[arg(long, default_value_t = 42)]
        seed: u64,

        #[arg(long)]
        json: bool,
    },
}

struct PackArgs {
    tools_img: Option<PathBuf>,
    name: String,
    adapter: String,
    config_json: String,
    memory_mb: u32,
}

fn build_target(
    arg: TargetArg,
    wal_autocheckpoint: i64,
    checkpoint_every: u64,
    bootstrap_durable: bool,
    mix_deletes: bool,
    verify_checkpoint: bool,
    pack_args: PackArgs,
) -> Result<TargetSpec> {
    Ok(match arg {
        TargetArg::KvNaive => TargetSpec::Kv {
            mode: KvSyncMode::NaiveNoFsync,
        },
        TargetArg::KvNoDirFsync => TargetSpec::Kv {
            mode: KvSyncMode::NoDirFsync,
        },
        TargetArg::KvFullFsync => TargetSpec::Kv {
            mode: KvSyncMode::FullFsync,
        },
        TargetArg::SqliteWalOff => TargetSpec::SqliteWal {
            db: "test.db".to_string(),
            synchronous: "OFF".to_string(),
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
        },
        TargetArg::SqliteWalNormal => TargetSpec::SqliteWal {
            db: "test.db".to_string(),
            synchronous: "NORMAL".to_string(),
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
        },
        TargetArg::SqliteWalFull => TargetSpec::SqliteWal {
            db: "test.db".to_string(),
            synchronous: "FULL".to_string(),
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
        },
        TargetArg::DuckdbWalStandard => TargetSpec::DuckdbWal {
            db: "test.duckdb".to_string(),
            fsync_mode: "STANDARD".to_string(),
            wal_autocheckpoint_entries: wal_autocheckpoint.max(0) as u64,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
        },
        TargetArg::DuckdbWalFull => TargetSpec::DuckdbWal {
            db: "test.duckdb".to_string(),
            fsync_mode: "FULL".to_string(),
            wal_autocheckpoint_entries: wal_autocheckpoint.max(0) as u64,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
        },
        TargetArg::DuckdbWalNone => TargetSpec::DuckdbWal {
            db: "test.duckdb".to_string(),
            fsync_mode: "NONE".to_string(),
            wal_autocheckpoint_entries: wal_autocheckpoint.max(0) as u64,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
        },
        TargetArg::Pack => {
            let img = pack_args.tools_img.ok_or_else(|| {
                anyhow::anyhow!("--tools-img <path> is required when --target pack")
            })?;
            let sha = pack::sha256_file(&img)?;
            TargetSpec::GenericPack {
                name: pack_args.name,
                tools_img: img.to_string_lossy().into_owned(),
                tools_sha256: Some(sha),
                adapter: pack_args.adapter,
                config_json: pack_args.config_json,
                mix_deletes,
                memory_mb: pack_args.memory_mb,
            }
        }
    })
}

fn build_policy(
    arg: PolicyArg,
    keep_prob: u8,
    tear_prob: u8,
    tear4k_pattern: Tear4kPatternArg,
) -> CrashPolicy {
    match arg {
        PolicyArg::DropAll => CrashPolicy::DropAllUnflushed,
        PolicyArg::KeepAll => CrashPolicy::KeepAllUnflushed,
        PolicyArg::Reorder => CrashPolicy::ReorderSubset {
            keep_prob_pct: keep_prob,
        },
        PolicyArg::Torn => CrashPolicy::TornWrite {
            keep_prob_pct: keep_prob,
            tear_prob_pct: tear_prob,
        },
        PolicyArg::Torn4k => CrashPolicy::TornWrite4K {
            keep_prob_pct: keep_prob,
            tear_prob_pct: tear_prob,
            pattern: tear4k_pattern.into(),
        },
        PolicyArg::Prefix => CrashPolicy::PrefixCut {
            keep_fraction_pct: keep_prob,
        },
    }
}

fn validate_common_args(
    ops: u64,
    crash_after: Option<u64>,
    value_bytes: usize,
    freeze_before_flush: Option<u64>,
) -> Result<()> {
    if ops == 0 {
        bail!("--ops must be >= 1");
    }
    if let Some(ca) = crash_after {
        if ca == 0 || ca > ops {
            bail!("--crash-after ({ca}) must be within 1..={ops}");
        }
    }
    if value_bytes < 8 {
        bail!("--value-bytes ({value_bytes}) must be >= 8");
    }
    if freeze_before_flush == Some(0) {
        bail!("--freeze-before-flush is 1-based and must be >= 1");
    }
    Ok(())
}

fn inspect_seed(seed_file: &Path, trace_file: Option<&Path>) -> Result<()> {
    let raw = fs::read_to_string(seed_file)?;
    let seed: BugSeed = serde_json::from_str(&raw)?;
    if seed.schema_version != SCHEMA_VERSION {
        bail!(
            "unsupported bug.seed schema_version {} (expected {})",
            seed.schema_version,
            SCHEMA_VERSION
        );
    }
    let size_bytes = raw.len();

    println!("=== Nemesis Bug Seed ({size_bytes} bytes, schema v{}) ===", seed.schema_version);
    println!("Target:           {:?}", seed.target);
    println!(
        "Workload:         seed={} ops={} crash_after={} value_bytes={} writeback={}",
        seed.workload.workload_seed,
        seed.workload.total_ops,
        seed.workload.crash_after_op,
        seed.workload.value_bytes,
        seed.workload.trigger_writeback
    );
    println!(
        "Acknowledged:     total={} (workload_ops={}, in_flight_op={:?}, bootstrap_completed={})",
        seed.acknowledged_count, seed.acked_op_count, seed.in_flight_op, seed.bootstrap_completed
    );
    println!(
        "Crash:            seed={} accel={:?} freeze_before_flush={:?}",
        seed.crash.seed, seed.crash.accel, seed.crash.freeze_before_flush
    );
    println!("Crash Policy:     {:?}", seed.crash.policy);
    if let Some(fs) = &seed.crash.fault_schedule {
        println!(
            "Fault Schedule:   fail_write_at={:?} fail_flush_at={:?} error={:?} sticky={}",
            fs.fail_write_at, fs.fail_flush_at, fs.error, fs.sticky
        );
    }
    if let Some(nc) = &seed.crash.nested_crash {
        println!(
            "Nested Crash #2:  recovery_flush={} seed={} run_ckpt={} policy={:?}",
            nc.recovery_flush, nc.seed, nc.run_recovery_checkpoint, nc.policy
        );
    }
    println!(
        "Violations:       {:?} (missing={} mismatched={} integrity_ok={} mount_ok={})",
        seed.expected_failure.violation_kinds,
        seed.expected_failure.missing_key_count,
        seed.expected_failure.mismatched_key_count,
        seed.expected_failure.integrity_ok,
        seed.expected_failure.mount_ok
    );
    println!("Failure Digest:   {}", seed.expected_failure.digest_sha256);
    println!(
        "NBD Summary:      writes={} fua={} flushes={} faults_injected={} volatile_total={} kept={} dropped={} torn={}",
        seed.nbd_summary.writes,
        seed.nbd_summary.fua_writes,
        seed.nbd_summary.flushes,
        seed.nbd_summary.faults_injected,
        seed.nbd_summary.volatile_ops_total,
        seed.nbd_summary.volatile_ops_kept,
        seed.nbd_summary.volatile_ops_dropped,
        seed.nbd_summary.volatile_ops_torn
    );
    println!("Base Disk SHA:    {}", seed.nbd_summary.base_disk_sha256);
    println!("Post-Crash SHA:   {}", seed.nbd_summary.post_crash_disk_sha256);
    if let Some(cow) = &seed.exact_disk_patch_file {
        println!("Exact Disk Patch: {cow}");
    }
    if !seed.highlighted_decisions.is_empty() {
        println!("Highlighted Faulted Volatile Writes:");
        for d in &seed.highlighted_decisions {
            println!(
                "  op_seq={:<4} epoch={:<3} off=0x{:08x} len={:<6} ({} sectors) -> {:?}",
                d.op_seq, d.flush_epoch, d.offset, d.len, d.total_sectors, d.action
            );
        }
    }

    if let Some(tf) = trace_file {
        println!("\n=== Chronological NBD Barrier Timeline ({}) ===", tf.display());
        let content = fs::read_to_string(tf)?;
        let mut flush_count = 0u64;
        let mut ops_since_flush = 0u64;
        let mut bytes_since_flush = 0u64;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let rec: TraceRecord = serde_json::from_str(line)?;
            match rec {
                TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_flush_epoch,
                    ..
                } => {
                    println!(
                        "  [READY   ] bootstrap_completed={bootstrap_completed} flush_epoch={nbd_flush_epoch}"
                    );
                }
                TraceRecord::WorkloadAck {
                    op_index,
                    key,
                    nbd_flush_epoch,
                    nbd_pending_volatile,
                    ..
                } => {
                    println!(
                        "  [ACK #{op_index:<3}] key={key} flush_epoch={nbd_flush_epoch} pending_volatile={nbd_pending_volatile}"
                    );
                }
                TraceRecord::Writeback {
                    files_flushed,
                    nbd_pending_volatile,
                    ..
                } => {
                    println!(
                        "  [WRBACK  ] files={files_flushed} pending_volatile={nbd_pending_volatile}"
                    );
                }
                TraceRecord::NbdEvent { event } => match event.kind {
                    NbdEventKind::Write { len, fua, .. } => {
                        ops_since_flush += 1;
                        bytes_since_flush += len as u64;
                        if fua {
                            println!("  [NBD FUA ] write len={len}");
                        }
                    }
                    NbdEventKind::WriteZeroes { len, fua, .. } => {
                        ops_since_flush += 1;
                        bytes_since_flush += len as u64;
                        println!("  [NBD ZERO] len={len} fua={fua}");
                    }
                    NbdEventKind::Trim { len, fua, .. } => {
                        ops_since_flush += 1;
                        println!("  [NBD TRIM] len={len} fua={fua}");
                    }
                    NbdEventKind::Flush {
                        flush_epoch,
                        committed_ops,
                        committed_sectors,
                    } => {
                        flush_count += 1;
                        println!(
                            "  [FLUSH #{flush_epoch:<2}] committed_ops={committed_ops} sectors={committed_sectors} (since_prev: {ops_since_flush} ops, {bytes_since_flush} B)"
                        );
                        ops_since_flush = 0;
                        bytes_since_flush = 0;
                    }
                    NbdEventKind::Read { .. } => {}
                    NbdEventKind::FaultInjected {
                        cmd,
                        offset,
                        len,
                        error_code,
                        sticky,
                    } => {
                        println!(
                            "  [NBD FAULT] cmd={cmd} off=0x{offset:08x} len={len} errno={error_code} sticky={sticky}"
                        );
                    }
                },
                TraceRecord::PowerCut {
                    acked_ops,
                    frozen_by_barrier,
                    volatile_ops_total,
                    volatile_ops_dropped,
                    volatile_ops_torn,
                    ..
                } => {
                    if ops_since_flush > 0 {
                        println!(
                            "  [UNFLUSH ] trailing_ops={ops_since_flush} trailing_bytes={bytes_since_flush} B"
                        );
                    }
                    println!(
                        "  [POWERCUT] acked_ops={acked_ops} barrier_cut={frozen_by_barrier} unflushed={volatile_ops_total} dropped={volatile_ops_dropped} torn={volatile_ops_torn} total_flushes={flush_count}"
                    );
                }
                TraceRecord::NestedPowerCut {
                    recovery_flush_target,
                    frozen_by_barrier,
                    volatile_ops_total,
                    volatile_ops_dropped,
                    volatile_ops_torn,
                    ..
                } => {
                    println!(
                        "  [NESTED#2] recovery_flush={recovery_flush_target} barrier_cut={frozen_by_barrier} unflushed={volatile_ops_total} dropped={volatile_ops_dropped} torn={volatile_ops_torn}"
                    );
                }
                TraceRecord::OracleResult {
                    passed,
                    acknowledged_count,
                    recovered_count,
                    missing_keys,
                    integrity_output,
                    ..
                } => {
                    println!(
                        "  [ORACLE  ] passed={passed} ack={acknowledged_count} recovered={recovered_count} missing={} integrity={integrity_output:?}",
                        missing_keys.len()
                    );
                }
                TraceRecord::Header { .. } => {}
            }
        }
    }
    Ok(())
}

async fn run_cli(cli: Cli) -> Result<ExitCode> {
    let assets = GuestAssets::from_cache_dir(&cli.cache_dir);

    match cli.command {
        Commands::Run {
            target,
            policy,
            seed,
            workload_seed,
            ops,
            crash_after,
            value_bytes,
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
            tools_img,
            pack_name,
            adapter,
            pack_config,
            memory_mb,
            keep_prob,
            tear_prob,
            tear4k_pattern,
            accel,
            freeze_before_flush,
            fail_write_at,
            fail_flush_at,
            io_error,
            io_error_sticky,
            nested_crash,
            nested_flush,
            nested_policy,
            nested_seed,
            nested_checkpoint,
            no_writeback,
            out_seed,
            trace,
            shrink,
            json,
        } => {
            validate_common_args(ops, crash_after, value_bytes, freeze_before_flush)?;
            if nested_crash && nested_flush == 0 {
                bail!("--nested-flush is 1-based and must be >= 1");
            }
            if nested_crash && shrink {
                bail!("--shrink cannot be combined with --nested-crash (use --exact-disk replay on the saved bug.seed)");
            }
            let target_spec = build_target(
                target,
                wal_autocheckpoint,
                checkpoint_every,
                bootstrap_durable,
                mix_deletes,
                verify_checkpoint,
                PackArgs {
                    tools_img,
                    name: pack_name,
                    adapter,
                    config_json: pack_config,
                    memory_mb,
                },
            )?;
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let workload = WorkloadSpec {
                workload_seed,
                total_ops: ops,
                crash_after_op: crash_after.unwrap_or(ops),
                value_bytes,
                trigger_writeback: !no_writeback,
            };
            let nested_spec = if nested_crash {
                Some(NestedCrashSpec {
                    recovery_flush: nested_flush,
                    policy: build_policy(nested_policy, keep_prob, tear_prob, tear4k_pattern),
                    seed: nested_seed,
                    run_recovery_checkpoint: nested_checkpoint,
                })
            } else {
                None
            };
            let fault_schedule = if fail_write_at.is_some() || fail_flush_at.is_some() {
                if fail_write_at == Some(0) || fail_flush_at == Some(0) {
                    bail!("--fail-write-at / --fail-flush-at are 1-based and must be >= 1");
                }
                let err_kind: NbdErrKind = io_error.into();
                if err_kind == NbdErrKind::Enospc {
                    eprintln!(
                        "WARNING: --io-error enospc sends wire NBD_ENOSPC (28) over NBD, \
                         but QEMU virtio-blk-device maps all block errors to guest -EIO (VIRTIO_BLK_S_IOERR)."
                    );
                }
                Some(NbdFaultSchedule {
                    fail_write_at,
                    fail_flush_at,
                    error: err_kind,
                    sticky: io_error_sticky,
                })
            } else {
                None
            };
            let crash = CrashSpec {
                seed,
                policy: build_policy(policy, keep_prob, tear_prob, tear4k_pattern),
                accel: accel.into(),
                freeze_before_flush,
                fault_schedule,
                nested_crash: nested_spec,
            };

            let mut trial = run_trial(&assets, &base_disk, target_spec, workload, crash).await?;

            // Apply --shrink atomically BEFORE writing trace.jsonl, bug.seed, or printing stdout/JSON!
            if !trial.report.passed && shrink && trial.report.crash.nested_crash.is_none() {
                let shrunk = shrink_crash(&assets, &trial).await?;
                if !json {
                    println!(
                        "SHRUNK: {} faulted volatile ops -> {} minimal causal ops in {}ms ({} recovery boots, policy={:?})",
                        shrunk.report.initial_faulted_ops,
                        shrunk.report.shrunk_faulted_ops,
                        shrunk.report.wall_ms,
                        shrunk.report.candidate_boots,
                        shrunk.policy
                    );
                }
                trial = trial.apply_shrunk(
                    shrunk.policy,
                    shrunk.crash_outcome,
                    shrunk.verdict,
                    shrunk.recovered,
                    shrunk.report,
                )?;
            }

            if let Some(trace_path) = &trace {
                trial.write_trace_jsonl(trace_path)?;
            }
            if !trial.report.passed {
                if let Some(sp) = &out_seed {
                    trial.write_bug_seed(sp, true)?;
                }
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&trial.report)?);
            } else {
                let r = &trial.report;
                let status = if r.passed { "PASS" } else { "BUG CAUGHT" };
                let nested_tag = r
                    .nested_summary
                    .as_ref()
                    .map(|n| {
                        format!(
                            " nested(flush={},cut={},vol={},drop={},torn={})",
                            n.recovery_flush_target,
                            n.frozen_by_barrier,
                            n.volatile_ops_total,
                            n.volatile_ops_dropped,
                            n.volatile_ops_torn
                        )
                    })
                    .unwrap_or_default();
                println!(
                    "[{status}] target={} ack={}/{} recovered={} flushes={} volatile={} (dropped={} torn={}){nested_tag} wall={}ms (boot1={}ms boot2={}ms)",
                    r.target.short_name(),
                    r.acked_op_count,
                    r.workload.total_ops,
                    r.recovered_count,
                    r.nbd_metrics.flushes,
                    r.nbd_summary.volatile_ops_total,
                    r.nbd_summary.volatile_ops_dropped,
                    r.nbd_summary.volatile_ops_torn,
                    r.total_wall_ms,
                    r.boot1_ms,
                    r.boot2_ms
                );
                if !r.passed {
                    for v in &r.verdict.violations {
                        println!("  VIOLATION [{:?}]: {}", v.kind, v.message);
                    }
                    if let Some(sp) = &out_seed {
                        let sz = fs::metadata(sp).map(|m| m.len()).unwrap_or(0);
                        println!(
                            "  Saved reproducer: {} ({} bytes) -> replay via `nemesis replay {}`",
                            sp.display(),
                            sz,
                            sp.display()
                        );
                    }
                }
            }

            Ok(if trial.report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }

        Commands::Campaign {
            target,
            seeds,
            base_seed,
            ops,
            value_bytes,
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
            tools_img,
            pack_name,
            adapter,
            pack_config,
            memory_mb,
            cow_branches,
            accel,
            stop_on_fail,
            no_writeback,
            out_dir,
            json,
        } => {
            if seeds == 0 {
                bail!("--seeds must be >= 1");
            }
            if cow_branches == 0 {
                bail!("--cow-branches must be >= 1");
            }
            validate_common_args(ops, None, value_bytes, None)?;
            let target_spec = build_target(
                target,
                wal_autocheckpoint,
                checkpoint_every,
                bootstrap_durable,
                mix_deletes,
                verify_checkpoint,
                PackArgs {
                    tools_img,
                    name: pack_name,
                    adapter,
                    config_json: pack_config,
                    memory_mb,
                },
            )?;
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let cfg = CampaignConfig {
                target: target_spec,
                accel: accel.into(),
                num_seeds: seeds,
                base_seed,
                ops_per_trial: ops,
                value_bytes,
                trigger_writeback: !no_writeback,
                cow_branches_per_run: cow_branches,
                stop_on_first_failure: stop_on_fail,
                output_dir: out_dir,
            };

            let (summary, _first_fail) = run_campaign(&assets, &base_disk, cfg).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("=== Campaign Complete: {} ===", summary.target.short_name());
                println!(
                    "Seeds: {}/{} PASSED, {} FAILED (live_cuts={}, pre_flush_cuts={}, zero_ack={}, acked_ops={}, flushes={}, volatile_tortured={}, dropped={}, torn={}, wall={:.2}s)",
                    summary.passed_seeds,
                    summary.total_seeds_tested,
                    summary.failed_seeds,
                    summary.live_power_cuts,
                    summary.pre_flush_barrier_cuts,
                    summary.zero_ack_trials,
                    summary.total_acknowledged_ops,
                    summary.total_flushes_observed,
                    summary.total_volatile_ops_tortured,
                    summary.total_volatile_ops_dropped,
                    summary.total_volatile_ops_torn,
                    (summary.total_wall_ms as f64) / 1000.0
                );
                println!("Policies: {:?}", summary.policy_counts);
                if let Some(sp) = &summary.first_bug_seed_path {
                    println!("First bug seed saved: {sp}");
                }
            }

            Ok(if summary.failed_seeds == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }

        Commands::Sweep {
            target,
            ops,
            value_bytes,
            workload_seed,
            base_seed,
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
            tools_img,
            pack_name,
            adapter,
            pack_config,
            memory_mb,
            branches_per_barrier,
            include_init_barriers,
            nested_crash,
            max_nested_barriers,
            nested_checkpoint,
            torn_4k,
            jobs,
            accel,
            stop_on_fail,
            no_writeback,
            out_dir,
            json,
        } => {
            if branches_per_barrier == 0 {
                bail!("--branches-per-barrier must be >= 1");
            }
            if nested_crash && max_nested_barriers == 0 {
                bail!("--max-nested-barriers must be >= 1 when --nested-crash is enabled");
            }
            validate_common_args(ops, None, value_bytes, None)?;
            let target_spec = build_target(
                target,
                wal_autocheckpoint,
                checkpoint_every,
                bootstrap_durable,
                mix_deletes,
                verify_checkpoint,
                PackArgs {
                    tools_img,
                    name: pack_name,
                    adapter,
                    config_json: pack_config,
                    memory_mb,
                },
            )?;
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let workload = WorkloadSpec {
                workload_seed,
                total_ops: ops,
                crash_after_op: ops,
                value_bytes,
                trigger_writeback: !no_writeback,
            };
            let resolved_accel: VmAccel = accel.into();
            let resolved_jobs = jobs.unwrap_or_else(|| {
                if resolved_accel == VmAccel::Kvm {
                    default_parallel_jobs()
                } else {
                    2
                }
            });
            if resolved_jobs == 0 {
                bail!("--jobs must be >= 1");
            }
            let cfg = SweepConfig {
                target: target_spec,
                accel: resolved_accel,
                workload,
                base_seed,
                branches_per_barrier,
                include_init_barriers,
                nested_crash,
                max_nested_barriers_per_cut: max_nested_barriers,
                nested_recovery_checkpoint: nested_checkpoint,
                torn_4k_only: torn_4k,
                jobs: resolved_jobs,
                stop_on_first_failure: stop_on_fail,
                output_dir: out_dir,
            };

            let (summary, _first_fail) = run_barrier_sweep(&assets, &base_disk, cfg).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "=== NBD-Barrier CoW Sweep Complete: {} ===",
                    summary.target.short_name()
                );
                println!(
                    "States: {}/{} PASSED, {} FAILED | barriers={}/{} (rec_flushes={}, trailing={}) | unique_disks={} | nested_tested={} (rec_barriers={}) | deduped={} | wall={:.2}s",
                    summary.passed_states,
                    summary.passed_states + summary.failed_states,
                    summary.failed_states,
                    summary.barriers_tested,
                    summary.barriers_captured,
                    summary.recording_flushes,
                    summary.trailing_volatile_tested,
                    summary.unique_crashed_disks_tested,
                    summary.nested_crashes_tested,
                    summary.nested_recovery_barriers_captured,
                    summary.deduped_snapshots_skipped,
                    (summary.total_wall_ms as f64) / 1000.0
                );
                println!("Policies: {:?}", summary.policy_counts);
                if let Some(sp) = &summary.first_bug_seed_path {
                    println!("First bug seed saved: {sp}");
                }
            }

            Ok(if summary.failed_states == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }

        Commands::Search {
            target,
            ops,
            value_bytes,
            workload_seed,
            base_seed,
            wal_autocheckpoint,
            checkpoint_every,
            bootstrap_durable,
            mix_deletes,
            verify_checkpoint,
            tools_img,
            pack_name,
            adapter,
            pack_config,
            memory_mb,
            budget,
            torn_4k,
            accel,
            stop_on_fail,
            no_writeback,
            out_dir,
            json,
        } => {
            if budget == 0 {
                bail!("--budget must be >= 1");
            }
            validate_common_args(ops, None, value_bytes, None)?;
            let target_spec = build_target(
                target,
                wal_autocheckpoint,
                checkpoint_every,
                bootstrap_durable,
                mix_deletes,
                verify_checkpoint,
                PackArgs {
                    tools_img,
                    name: pack_name,
                    adapter,
                    config_json: pack_config,
                    memory_mb,
                },
            )?;
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let cfg = GuidedSearchConfig {
                target: target_spec,
                accel: accel.into(),
                workload: WorkloadSpec {
                    workload_seed,
                    total_ops: ops,
                    crash_after_op: ops,
                    value_bytes,
                    trigger_writeback: !no_writeback,
                },
                base_seed,
                budget,
                torn_4k_only: torn_4k,
                stop_on_first_failure: stop_on_fail,
                output_dir: out_dir,
            };
            let (report, _fail) = run_guided_search(&assets, &base_disk, cfg).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "=== UCB1 Guided Search Complete: {} ===",
                    report.target.short_name()
                );
                println!(
                    "Evaluated: {}/{} PASSED, {} FAILED | barriers={} (in_place_multi_4k={}) | boots_to_first_bug={:?} | novelties={} | wall={:.2}s",
                    report.passed_states,
                    report.candidates_evaluated,
                    report.failed_states,
                    report.barriers_analyzed,
                    report.inplace_multipage_barriers,
                    report.boots_to_first_bug,
                    report.search_summary.unique_novelties,
                    (report.total_wall_ms as f64) / 1000.0
                );
                if let Some(sp) = &report.first_bug_seed_path {
                    println!("First bug seed saved: {sp}");
                }
            }
            Ok(if report.failed_states == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }

        Commands::Replay {
            seed_file,
            exact_disk,
            accel,
            json,
        } => {
            assets.validate()?;
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let mode = if exact_disk {
                ReplayMode::ExactDisk
            } else {
                ReplayMode::FullEndToEnd
            };
            let res = replay_seed(&assets, &base_disk, &seed_file, mode, accel.to_override())
                .await
                .with_context(|| format!("replay failed for {}", seed_file.display()))?;

            let strict_ok = if exact_disk {
                res.reproduced_failure && res.exact_violation_kinds_match && res.exact_digest_match
            } else {
                res.reproduced_failure && res.exact_violation_kinds_match
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                let tag = if strict_ok {
                    "REPRODUCED"
                } else {
                    "REPLAY MISMATCH"
                };
                println!(
                    "[{tag}] mode={} wall={}ms kinds_match={} exact_digest_match={}",
                    res.mode, res.wall_ms, res.exact_violation_kinds_match, res.exact_digest_match
                );
                for v in &res.verdict.violations {
                    println!("  VIOLATION [{:?}]: {}", v.kind, v.message);
                }
            }

            if !strict_ok {
                bail!(
                    "replay did not strictly match recorded failure (reproduced={}, kinds_match={}, digest_match={})",
                    res.reproduced_failure,
                    res.exact_violation_kinds_match,
                    res.exact_digest_match
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Inspect { seed_file, trace } => {
            inspect_seed(&seed_file, trace.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Pack {
            src_dir,
            out,
            size_mb,
        } => {
            let (out_path, sha, mb) =
                pack::build_tools_pack(&cli.cache_dir, &src_dir, &out, size_mb)?;
            println!(
                "[PACKED] {} ({} MiB, sha256={})",
                out_path.display(),
                mb,
                sha
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Gate {
            config_file,
            accel,
            jobs,
            out_dir,
            json,
        } => {
            assets.validate()?;
            let raw = fs::read_to_string(&config_file)
                .with_context(|| format!("failed reading {}", config_file.display()))?;
            let cfg_toml: pack::NemesisToml = toml::from_str(&raw)
                .with_context(|| format!("invalid TOML in {}", config_file.display()))?;
            let cfg_dir = config_file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));

            // Validate TOML & CLI inputs strictly before executing any VMs!
            pack::validate_target_name(&cfg_toml.target.name)?;
            validate_common_args(cfg_toml.workload.ops, None, cfg_toml.workload.value_bytes, None)?;
            if cfg_toml.sweep.branches_per_barrier == 0 {
                bail!("nemesis.toml sweep.branches_per_barrier must be >= 1");
            }
            if cfg_toml.sweep.nested_crash && cfg_toml.sweep.max_nested_barriers == 0 {
                bail!("nemesis.toml sweep.max_nested_barriers must be >= 1 when nested_crash = true");
            }
            if jobs == Some(0) {
                bail!("--jobs must be >= 1");
            }

            let resolved_accel: VmAccel = accel.into();
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;

            // 1. Prepare output directory, clearing stale artifacts so passing runs never leak old bug.seed!
            let work_out = out_dir.unwrap_or_else(|| cfg_dir.join("nemesis-gate-out"));
            fs::create_dir_all(&work_out)?;
            for stale in ["bug.seed", "bug.seed.cow.json", "trace.jsonl"] {
                let p = work_out.join(stale);
                if p.exists() {
                    let _ = fs::remove_file(&p);
                }
            }

            // 2. Pack PR's target directory FIRST into work_out/<name>.tools.img so BOTH regressions
            //    and the new sweep test the PR's actual build!
            let pack_src = cfg_dir.join(&cfg_toml.target.pack_dir);
            let tools_out = work_out.join(format!("{}.tools.img", cfg_toml.target.name));
            let (tools_path, tools_sha, _) = pack::build_tools_pack(
                &cli.cache_dir,
                &pack_src,
                &tools_out,
                cfg_toml.target.size_mb,
            )?;

            let target_spec = TargetSpec::GenericPack {
                name: cfg_toml.target.name.clone(),
                tools_img: tools_path.to_string_lossy().into_owned(),
                tools_sha256: Some(tools_sha),
                adapter: cfg_toml.target.adapter.clone(),
                config_json: cfg_toml.target.config_json.clone(),
                mix_deletes: cfg_toml.target.mix_deletes,
                memory_mb: cfg_toml.target.memory_mb,
            };

            // 3. Re-test checked-in regression seeds against the PR's newly packed image (`FullEndToEnd`):
            //    a previously fixed bug MUST NOT regress (i.e., `res.reproduced_failure` MUST be false!).
            for reg_rel in &cfg_toml.regressions {
                let reg_path = cfg_dir.join(reg_rel);
                let res = replay_seed_with_overrides(
                    &assets,
                    &base_disk,
                    &reg_path,
                    ReplayMode::FullEndToEnd,
                    Some(resolved_accel),
                    Some(target_spec.clone()),
                )
                .await
                .with_context(|| format!("regression seed failed to run: {}", reg_path.display()))?;
                if res.reproduced_failure {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[GATE REGRESSION] PR re-introduced bug from {} ({:?})",
                            reg_path.display(),
                            res.observed_kinds
                        );
                    }
                    return Ok(ExitCode::from(2));
                }
            }

            // 4. Auto-size sweep vs smoke trial based on KVM vs TCG runner capability
            if resolved_accel == VmAccel::Kvm {
                let resolved_jobs = jobs.unwrap_or_else(default_parallel_jobs);
                let sweep_cfg = SweepConfig {
                    target: target_spec,
                    accel: VmAccel::Kvm,
                    workload: WorkloadSpec {
                        workload_seed: cfg_toml.workload.workload_seed,
                        total_ops: cfg_toml.workload.ops,
                        crash_after_op: cfg_toml.workload.ops,
                        value_bytes: cfg_toml.workload.value_bytes,
                        trigger_writeback: cfg_toml.workload.trigger_writeback,
                    },
                    base_seed: cfg_toml.sweep.base_seed,
                    branches_per_barrier: cfg_toml.sweep.branches_per_barrier,
                    include_init_barriers: false,
                    nested_crash: cfg_toml.sweep.nested_crash,
                    max_nested_barriers_per_cut: cfg_toml.sweep.max_nested_barriers,
                    nested_recovery_checkpoint: false,
                    torn_4k_only: cfg_toml.sweep.torn_4k,
                    jobs: resolved_jobs,
                    stop_on_first_failure: true,
                    output_dir: Some(work_out.clone()),
                };
                let (summary, _fail) = run_barrier_sweep(&assets, &base_disk, sweep_cfg).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "[GATE KVM] target={} states={}/{} FAILED={} barriers={} nested={} wall={:.2}s",
                        summary.target.short_name(),
                        summary.passed_states,
                        summary.passed_states + summary.failed_states,
                        summary.failed_states,
                        summary.barriers_tested,
                        summary.nested_crashes_tested,
                        (summary.total_wall_ms as f64) / 1000.0
                    );
                    if let Some(sp) = &summary.first_bug_seed_path {
                        println!("  Bug seed saved: {sp}");
                    }
                }
                Ok(if summary.failed_states == 0 {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(2)
                })
            } else {
                // Free CI (no /dev/kvm): explicitly warn when downsizing config for deterministic TCG smoke mode!
                let tcg_ops = cfg_toml.workload.ops.min(6);
                if cfg_toml.workload.ops > 6
                    || cfg_toml.sweep.nested_crash
                    || cfg_toml.sweep.branches_per_barrier > 1
                {
                    eprintln!(
                        "WARNING: TCG smoke mode (no /dev/kvm) downsizing gate from ops={} branches={} nested={} to ops={} single DropAllUnflushed trial; use a KVM runner for full NBD-barrier CoW sweep.",
                        cfg_toml.workload.ops,
                        cfg_toml.sweep.branches_per_barrier,
                        cfg_toml.sweep.nested_crash,
                        tcg_ops
                    );
                }
                let wl = WorkloadSpec {
                    workload_seed: cfg_toml.workload.workload_seed,
                    total_ops: tcg_ops,
                    crash_after_op: tcg_ops,
                    value_bytes: cfg_toml.workload.value_bytes,
                    trigger_writeback: cfg_toml.workload.trigger_writeback,
                };
                let crash = CrashSpec {
                    seed: cfg_toml.sweep.base_seed,
                    policy: CrashPolicy::DropAllUnflushed,
                    accel: VmAccel::TcgIcount,
                    freeze_before_flush: None,
                    fault_schedule: None,
                    nested_crash: None,
                };
                let trial = run_trial(&assets, &base_disk, target_spec, wl, crash).await?;
                if !trial.report.passed {
                    trial.write_bug_seed(&work_out.join("bug.seed"), true)?;
                    trial.write_trace_jsonl(&work_out.join("trace.jsonl"))?;
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&trial.report)?);
                } else {
                    let st = if trial.report.passed { "PASS" } else { "BUG CAUGHT" };
                    println!(
                        "[GATE TCG {st}] target={} ack={}/{} recovered={} wall={}ms",
                        trial.report.target.short_name(),
                        trial.report.acked_op_count,
                        trial.report.workload.total_ops,
                        trial.report.recovered_count,
                        trial.report.total_wall_ms
                    );
                }
                Ok(if trial.report.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(2)
                })
            }
        }
        Commands::NetSmoke { accel, seed, json } => {
            let assets = GuestAssets::from_cache_dir(&cli.cache_dir);
            assets.validate()?;
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let vm_accel = VmAccel::from(accel);
            let report = net_smoke::run_net_smoke(&assets, &base_disk, vm_accel, seed).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[NET-SMOKE {}] accel={} boot_3nodes={}ms mesh={} asym_part={} dup={} dual_cut_reboot={} total={}ms rx={} fwd={} bcast={} part_drop={} dup_frames={}",
                    if report.passed { "PASS" } else { "FAIL" },
                    report.accel,
                    report.boot_3nodes_wall_ms,
                    report.full_mesh_ok,
                    report.asymmetric_partition_ok,
                    report.duplication_ok,
                    report.dual_power_cut_reboot_ok,
                    report.total_wall_ms,
                    report.switch_stats.frames_rx,
                    report.switch_stats.frames_forwarded,
                    report.switch_stats.frames_broadcast,
                    report.switch_stats.frames_dropped_partition,
                    report.switch_stats.frames_duplicated
                );
            }
            Ok(if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}
