use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use nemesis_nbd::{BaseDisk, CrashPolicy, NbdEventKind};
use nemesis_oracle::{
    replay_seed, run_barrier_sweep, run_campaign, run_trial, shrink_crash, BugSeed, CampaignConfig,
    CrashSpec, NestedCrashSpec, ReplayMode, SweepConfig, TargetSpec, TraceRecord, WorkloadSpec,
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
}

#[derive(Clone, Copy, ValueEnum)]
enum PolicyArg {
    DropAll,
    KeepAll,
    Reorder,
    Torn,
    Prefix,
}

#[derive(Clone, Copy, ValueEnum)]
enum AccelArg {
    Kvm,
    Tcg,
}

impl From<AccelArg> for VmAccel {
    fn from(a: AccelArg) -> Self {
        match a {
            AccelArg::Kvm => VmAccel::Kvm,
            AccelArg::Tcg => VmAccel::TcgIcount,
        }
    }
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

        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u8).range(0..=100))]
        keep_prob: u8,

        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u8).range(0..=100))]
        tear_prob: u8,

        #[arg(long, value_enum, default_value = "kvm")]
        accel: AccelArg,

        #[arg(long)]
        freeze_before_flush: Option<u64>,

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

        /// Number of crash-amnesia CoW branches per live QEMU run when volatile_ops is non-empty
        #[arg(long, default_value_t = 1)]
        cow_branches: usize,

        #[arg(long, value_enum, default_value = "kvm")]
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

        #[arg(long, value_enum, default_value = "kvm")]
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

        #[arg(long)]
        json: bool,
    },

    /// Inspect a bug.seed and optional chronological trace.jsonl NBD barrier timeline
    Inspect {
        seed_file: PathBuf,

        #[arg(long)]
        trace: Option<PathBuf>,
    },
}

fn build_target(
    arg: TargetArg,
    wal_autocheckpoint: i64,
    checkpoint_every: u64,
    bootstrap_durable: bool,
    mix_deletes: bool,
    verify_checkpoint: bool,
) -> TargetSpec {
    match arg {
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
    }
}

fn build_policy(arg: PolicyArg, keep_prob: u8, tear_prob: u8) -> CrashPolicy {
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
        "NBD Summary:      writes={} fua={} flushes={} volatile_total={} kept={} dropped={} torn={}",
        seed.nbd_summary.writes,
        seed.nbd_summary.fua_writes,
        seed.nbd_summary.flushes,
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
            keep_prob,
            tear_prob,
            accel,
            freeze_before_flush,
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
            );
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
                    policy: build_policy(nested_policy, keep_prob, tear_prob),
                    seed: nested_seed,
                    run_recovery_checkpoint: nested_checkpoint,
                })
            } else {
                None
            };
            let crash = CrashSpec {
                seed,
                policy: build_policy(policy, keep_prob, tear_prob),
                accel: accel.into(),
                freeze_before_flush,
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
            );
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
            branches_per_barrier,
            include_init_barriers,
            nested_crash,
            max_nested_barriers,
            nested_checkpoint,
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
            );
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
            let cfg = SweepConfig {
                target: target_spec,
                accel: accel.into(),
                workload,
                base_seed,
                branches_per_barrier,
                include_init_barriers,
                nested_crash,
                max_nested_barriers_per_cut: max_nested_barriers,
                nested_recovery_checkpoint: nested_checkpoint,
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

        Commands::Replay {
            seed_file,
            exact_disk,
            json,
        } => {
            assets.validate()?;
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let mode = if exact_disk {
                ReplayMode::ExactDisk
            } else {
                ReplayMode::FullEndToEnd
            };
            let res = replay_seed(&assets, &base_disk, &seed_file, mode)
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
