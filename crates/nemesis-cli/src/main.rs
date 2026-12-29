mod dx;
mod net_smoke;
mod pack;
mod scan;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use nemesis_nbd::{
    BaseDisk, CrashPolicy, NbdErrKind, NbdEventKind, NbdFaultRule, NbdFaultSchedule, Tear4kPattern,
};
use nemesis_oracle::{
    build_seed_redactor_for_file, build_seed_redactor_from_value, cap_jobs_for_memory,
    check_cluster_history_file, compute_file_sha256, format_disk_diff_human,
    preset_cluster_byo_schedule, preset_cluster_schedule, read_file_capped,
    replay_cluster_byo_seed, replay_cluster_seed, replay_http_service_seed,
    replay_http_service_seed_with_sidecars, replay_seed, replay_seed_with_overrides,
    resolve_confined_rel_path, run_barrier_sweep, run_campaign, run_cluster_byo_gate_with_redactor,
    run_cluster_hunt, run_cluster_trial, run_guided_search, run_http_service_gate, run_seed_diff,
    run_trial, shrink_crash, verify_fix_bug_seed, verify_fix_cluster_byo_seed,
    verify_fix_cluster_seed, verify_fix_http_service_seed, write_check_md_atomic,
    write_diff_json_atomic, write_verdict_json_atomic, ArtifactPaths, BugSeed, CampaignConfig,
    ClusterByoConfig, ClusterByoFaultSchedule, ClusterByoSeed, ClusterFaultSchedule,
    ClusterHuntConfig, ClusterNodeSpec,
    ClusterReplayMode, ClusterSeed, ClusterTargetSpec, ClusterTopologySpec, ClusterTrialConfig,
    ClusterWorkloadSpec, CoverageProof, CoverageRequirements, CrashSpec, DiffOptions, FsType,
    GuidedSearchConfig, HistoryOp, HttpGateConfig, HttpGateReport, HttpLedgerWorkloadSpec,
    HttpServiceSeed, HttpServiceSpec, NestedCrashSpec, Redactor, ReplayMode, SearchMode,
    SweepConfig, TargetSpec, TraceRecord, TrialVerdict, VerifyFixConfig, WorkloadSpec,
    MAX_VERIFY_WINDOW_BARRIERS, MIN_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION,
};
use nemesis_vm::{GuestAssets, KvSyncMode, VmAccel};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "nemesis",
    version,
    about = "Local-first, open-source chaos & crash-consistency engine in real Linux microVMs",
    after_help = "Advanced & plumbing commands (all supported; run `nemesis <cmd> --help`):\n  cluster      Multi-node distributed chaos trial with Porcupine linearizability\n  doctor       Check host QEMU, /dev/kvm, guest assets, and binary compatibility\n  scan         Statically inspect a repo's persistence surface (`--json`)\n  run          Single low-level crash-consistency trial\n  campaign     Multi-seed randomized crash campaign\n  sweep        Exhaustive NBD-barrier CoW branching sweep\n  search       UCB1 guided NBD fault optimizer\n  inspect      Inspect any bug.seed, http_service_seed, or cluster.seed (+ `--trace`)\n  pack         Pack a Linux binary/adapter directory into an ext4 tools.img\n  skill        Print bundled coding-agent playbooks (`SKILL.md`)\n  net-smoke    3-node userspace L2 switch smoke test\n\nQuickstart:\n  nemesis demo         5-second crash-loss catch, <1s replay, fix proof & HTML report\n  nemesis doctor       Verify QEMU, /dev/kvm, and pinned guest assets"
)]
struct Cli {
    /// Path to .nemesis-cache containing guest/vmlinuz-virt, initramfs.cpio, base-ext4-32m.img (defaults to $NEMESIS_CACHE_DIR or .nemesis-cache)
    #[arg(long, global = true)]
    cache_dir: Option<PathBuf>,

    /// Write a compact, redacted verification verdict (`<= 6144 B`, Line-1 `pass` / `fail: ...`) atomically to this path
    #[arg(long, global = true)]
    check_out: Option<PathBuf>,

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
    #[value(alias = "torn-4k")]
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
enum FsArg {
    Ext4,
    Xfs,
}

impl From<FsArg> for FsType {
    fn from(f: FsArg) -> Self {
        match f {
            FsArg::Ext4 => FsType::Ext4,
            FsArg::Xfs => FsType::Xfs,
        }
    }
}

fn load_base_disk_for_fs(assets: &GuestAssets, fs_type: FsType) -> Result<BaseDisk> {
    match fs_type {
        FsType::Ext4 => BaseDisk::from_file(&assets.base_ext4),
        FsType::Xfs => {
            assets.validate_xfs()?;
            BaseDisk::from_file(&assets.base_xfs)
        }
    }
}

fn parse_search_modes(raw: &str) -> Result<Vec<SearchMode>> {
    let mut out = Vec::new();
    for tok in raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        match tok.to_ascii_lowercase().as_str() {
            "all" => return Ok(SearchMode::all()),
            "cow" => out.push(SearchMode::Cow),
            "eio" => {
                out.push(SearchMode::WriteEio);
                out.push(SearchMode::FlushEio);
                out.push(SearchMode::ReadEio);
            }
            "write-eio" | "write_eio" => out.push(SearchMode::WriteEio),
            "flush-eio" | "flush_eio" => out.push(SearchMode::FlushEio),
            "read-eio" | "read_eio" => out.push(SearchMode::ReadEio),
            "enospc" => out.push(SearchMode::Enospc),
            other => bail!(
                "invalid --modes entry {other:?} (expected all, cow, eio, write-eio, flush-eio, read-eio, enospc)"
            ),
        }
    }
    if out.is_empty() {
        return Ok(SearchMode::all());
    }
    Ok(out)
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
    TcgFast,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReplayAccelArg {
    /// Auto-detect KVM if /dev/kvm is R/W, else deterministic TCG (portable across laptops & free CI).
    Auto,
    /// Force KVM hardware acceleration.
    Kvm,
    /// Force deterministic single-vCPU TCG icount.
    Tcg,
    /// Force multi-threaded TCG (faster non-KVM replay for heavy containers).
    TcgFast,
    /// Strictly use whatever `crash.accel` was recorded inside bug.seed.
    Seed,
}

impl ReplayAccelArg {
    fn to_override(self) -> Option<VmAccel> {
        match self {
            ReplayAccelArg::Auto => Some(AccelArg::Auto.into()),
            ReplayAccelArg::Kvm => Some(VmAccel::Kvm),
            ReplayAccelArg::Tcg => Some(VmAccel::TcgIcount),
            ReplayAccelArg::TcgFast => Some(VmAccel::TcgFast),
            ReplayAccelArg::Seed => None,
        }
    }

    /// HTTP/container replay resolver: uses KVM if available, else `TcgFast` on non-KVM CI
    /// so heavy container / Postgres 18 seeds replay cleanly without stalling in single-vCPU icount.
    fn to_override_for_http(self) -> Option<VmAccel> {
        match self {
            ReplayAccelArg::Auto => Some(resolve_gate_accel(AccelArg::Auto)),
            other => other.to_override(),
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
            AccelArg::TcgFast => VmAccel::TcgFast,
        }
    }
}

/// Gate-mode accelerator resolver: uses KVM when available, else `TcgFast` (2.1x faster on non-KVM CI)
/// unless the user explicitly asked for deterministic `--accel tcg`.
fn resolve_gate_accel(a: AccelArg) -> VmAccel {
    match a {
        AccelArg::Auto => {
            if detect_kvm_available() {
                VmAccel::Kvm
            } else {
                VmAccel::TcgFast
            }
        }
        other => other.into(),
    }
}

fn resolve_default_cache_dir() -> PathBuf {
    if let Some(env_dir) = std::env::var_os("NEMESIS_CACHE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_dir);
    }
    let local = PathBuf::from(".nemesis-cache");
    if local.join("guest/vmlinuz-virt").is_file() {
        return local;
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home_cache = PathBuf::from(home).join(".nemesis-cache");
        if home_cache.join("guest/vmlinuz-virt").is_file() {
            return home_cache;
        }
    }
    local
}

fn parse_env_overrides(raw: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(raw.len());
    for (idx, item) in raw.iter().enumerate() {
        let Some((k, v)) = item.split_once('=') else {
            bail!(
                "invalid --env #{}: expected KEY=VAL (raw value suppressed for secret safety)",
                idx + 1
            );
        };
        if k.trim().is_empty() || k.contains('\0') || v.contains('\0') {
            bail!(
                "invalid --env #{} (key {:?}): key must be non-empty and values cannot contain NUL",
                idx + 1,
                k.trim()
            );
        }
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

/// Apply a `--target` override on `nemesis verify-fix` strictly preserving the seed's
/// variant and all workload/oracle knobs (`checkpoint_every`, `wal_autocheckpoint`,
/// `mix_deletes`, `verify_checkpoint`, `bootstrap_durable`, pack `adapter`/`config_json`/`memory_mb`).
fn apply_target_override(
    seed_target: &TargetSpec,
    arg: TargetArg,
    tools_img_override: Option<(&Path, String)>,
) -> Result<TargetSpec> {
    let mut patched = seed_target.clone();
    match (&mut patched, arg) {
        (TargetSpec::Kv { mode }, TargetArg::KvNaive) => *mode = KvSyncMode::NaiveNoFsync,
        (TargetSpec::Kv { mode }, TargetArg::KvNoDirFsync) => *mode = KvSyncMode::NoDirFsync,
        (TargetSpec::Kv { mode }, TargetArg::KvFullFsync) => *mode = KvSyncMode::FullFsync,
        (TargetSpec::SqliteWal { synchronous, .. }, TargetArg::SqliteWalOff) => {
            *synchronous = "OFF".to_string();
        }
        (TargetSpec::SqliteWal { synchronous, .. }, TargetArg::SqliteWalNormal) => {
            *synchronous = "NORMAL".to_string();
        }
        (TargetSpec::SqliteWal { synchronous, .. }, TargetArg::SqliteWalFull) => {
            *synchronous = "FULL".to_string();
        }
        (TargetSpec::DuckdbWal { fsync_mode, .. }, TargetArg::DuckdbWalNone) => {
            *fsync_mode = "NONE".to_string();
        }
        (TargetSpec::DuckdbWal { fsync_mode, .. }, TargetArg::DuckdbWalStandard) => {
            *fsync_mode = "STANDARD".to_string();
        }
        (TargetSpec::DuckdbWal { fsync_mode, .. }, TargetArg::DuckdbWalFull) => {
            *fsync_mode = "FULL".to_string();
        }
        (
            TargetSpec::GenericPack {
                tools_img,
                tools_sha256,
                ..
            },
            TargetArg::Pack,
        ) => {
            let (p, sha) = tools_img_override.ok_or_else(|| {
                anyhow::anyhow!(
                    "--target pack on verify-fix requires --tools-img <path> or --pack-dir <dir>"
                )
            })?;
            *tools_img = p.display().to_string();
            *tools_sha256 = Some(sha);
        }
        _ => {
            bail!(
                "TARGET_VARIANT_MISMATCH: --target override cannot change seed target kind ({}); only durability mode or pack artifact may change",
                seed_target.short_name()
            );
        }
    }
    Ok(patched)
}

fn parse_sidecar_overrides(raw: &[String], cache_dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    for item in raw {
        let Some((name, spec)) = item.split_once('=') else {
            bail!("invalid --sidecar {item:?}: expected NAME=PATH_OR_OCI_SPEC");
        };
        pack::validate_target_name(name)?;
        let spec_path = Path::new(spec);
        let erofs = if spec_path.is_file()
            && spec_path.extension().and_then(|e| e.to_str()) == Some("erofs")
        {
            spec_path.to_path_buf()
        } else {
            let imported = pack::resolve_oci_spec(cache_dir, None, spec).with_context(|| {
                format!("failed resolving --sidecar {name}={spec}")
            })?;
            imported.erofs_path
        };
        out.insert(name.to_string(), erofs);
    }
    Ok(out)
}

fn build_http_service_redactor(svc: &HttpServiceSpec) -> Redactor {
    let mut r = Redactor::new();
    r.ingest_kv_map(&svc.env);
    r.ingest_kv_map(&svc.headers);
    r.ingest_args(&svc.args);
    for sc in &svc.sidecars {
        r.ingest_kv_map(&sc.env);
        r.ingest_args(&sc.args);
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn resolve_cluster_byo_from_toml(
    assets: &GuestAssets,
    cache_dir: &Path,
    cfg_dir: &Path,
    work_out: &Path,
    cl_toml: pack::TomlCluster,
    workload: pack::TomlWorkload,
    properties: nemesis_oracle::PropertyConfig,
    strict_properties: bool,
    canonical_config_sha256: String,
    accel: VmAccel,
    fs_override: Option<FsType>,
    vcpus_override: Option<u8>,
    env_overrides_raw: &[String],
    parsed_env_overrides: &[(String, String)],
    allow_empty_schedule_for_hunt: bool,
) -> Result<(ClusterByoConfig, Arc<BaseDisk>, Redactor)> {
    pack::validate_target_name(&cl_toml.name)?;
    if workload.webhook.is_some() {
        bail!("[cluster] does not support [workload.webhook]; use [workload.byo] or [workload.fuzz]");
    }
    let (mut byo_spec, mut fuzz_spec) = match (workload.byo, workload.fuzz) {
        (Some(b), None) => (Some(b), None),
        (None, Some(f)) => {
            f.validate()?;
            (None, Some(f))
        }
        (Some(_), Some(_)) => {
            bail!("[cluster] cannot combine [workload.byo] and [workload.fuzz] — choose one")
        }
        (None, None) => {
            bail!("[cluster] requires either [workload.byo] or [workload.fuzz]")
        }
    };
    if cl_toml.preset.is_some() && !cl_toml.faults.is_empty() {
        bail!("[cluster] cannot set both `preset` and `[[cluster.faults]]`");
    }
    let expanded_nodes = pack::expand_toml_cluster_nodes(&cl_toml)?;
    let server_ids: Vec<u8> = expanded_nodes.iter().map(|n| n.id).collect();
    let server_id_set: BTreeSet<u8> = server_ids.iter().copied().collect();
    let client_node = match cl_toml.client_node {
        Some(cid) => {
            anyhow::ensure!(
                (1..=254).contains(&cid) && !server_id_set.contains(&cid),
                "[cluster].client_node {cid} must be in 1..=254 and distinct from server node IDs {server_ids:?}"
            );
            cid
        }
        None => (10u8..=254)
            .chain(1u8..10)
            .find(|id| !server_id_set.contains(id))
            .ok_or_else(|| anyhow::anyhow!("no free client_node id available"))?,
    };

    fs::create_dir_all(work_out)?;
    let mut bin_pack_cache: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut resolved_nodes: Vec<ClusterNodeSpec> = Vec::with_capacity(expanded_nodes.len());
    let mut needs_large_disk = false;

    for en in &expanded_nodes {
        let eff_vcpus = vcpus_override.or(en.vcpus).unwrap_or(1);
        anyhow::ensure!(
            (1..=4).contains(&eff_vcpus),
            "[[cluster.nodes]] ({}) vcpus must be in 1..=4",
            en.name
        );
        if fuzz_spec.is_some() && !en.port.is_some_and(|p| p > 0) {
            bail!(
                "[[cluster.nodes]] ({}) must set `port` when using [workload.fuzz]",
                en.name
            );
        }
        let mut node_env =
            pack::expand_env_placeholders_with_overrides(&en.env, parsed_env_overrides)?;
        for (k, v) in parsed_env_overrides {
            node_env.insert(k.clone(), v.clone());
        }
        let mut node_mocks = Vec::with_capacity(en.mocks.len());
        for m in &en.mocks {
            node_mocks.push(pack::expand_toml_mock_server(m)?);
        }
        let node_spec = match (&en.binary, &en.pack_dir, &en.image) {
            (Some(bin_rel), None, None) => {
                let bin_host = resolve_confined_rel_path(cfg_dir, bin_rel)?;
                dx::assert_binary_microvm_compatible(&bin_host)?;
                let cache_key = format!("bin:{}", bin_host.display());
                let (tools_img, sha) = if let Some(cached) = bin_pack_cache.get(&cache_key) {
                    cached.clone()
                } else {
                    let out_img = work_out.join(format!("{}-{}.tools.img", cl_toml.name, en.name));
                    let (tp, sha, _, _) = pack::build_service_and_scripts_pack(
                        cache_dir,
                        Some(&bin_host),
                        None,
                        None,
                        &out_img,
                        en.size_mb,
                    )?;
                    let pair = (tp.to_string_lossy().into_owned(), sha);
                    bin_pack_cache.insert(cache_key, pair.clone());
                    pair
                };
                ClusterNodeSpec {
                    id: en.id,
                    name: en.name.clone(),
                    tools_img,
                    tools_sha256: Some(sha),
                    erofs_img: None,
                    erofs_sha256: None,
                    program: "bin/app".to_string(),
                    args: en.args.clone(),
                    env: node_env,
                    working_dir: String::new(),
                    user: String::new(),
                    data_mounts: Vec::new(),
                    port: en.port,
                    health: en.health.clone(),
                    ready_cmd: en.ready_cmd.clone(),
                    ready_timeout_ms: en.ready_timeout_ms,
                    memory_mb: en.memory_mb.unwrap_or(256),
                    vcpus: eff_vcpus,
                    monotonic_offset_ms: en.monotonic_offset_ms,
                    mocks: node_mocks,
                }
            }
            (None, Some(dir_rel), None) => {
                let pack_src = resolve_confined_rel_path(cfg_dir, dir_rel)?;
                let prog_str = en.program.clone().unwrap_or_else(|| "bin/app".to_string());
                let prog_host = resolve_confined_rel_path(&pack_src, &prog_str)?;
                if prog_host.is_file() {
                    dx::assert_binary_microvm_compatible(&prog_host)?;
                }
                let cache_key = format!("pack:{}", pack_src.display());
                let (tools_img, sha) = if let Some(cached) = bin_pack_cache.get(&cache_key) {
                    cached.clone()
                } else {
                    let out_img = work_out.join(format!("{}-{}.tools.img", cl_toml.name, en.name));
                    let (tp, sha, _, _) = pack::build_service_and_scripts_pack(
                        cache_dir,
                        None,
                        Some(&pack_src),
                        None,
                        &out_img,
                        en.size_mb,
                    )?;
                    let pair = (tp.to_string_lossy().into_owned(), sha);
                    bin_pack_cache.insert(cache_key, pair.clone());
                    pair
                };
                ClusterNodeSpec {
                    id: en.id,
                    name: en.name.clone(),
                    tools_img,
                    tools_sha256: Some(sha),
                    erofs_img: None,
                    erofs_sha256: None,
                    program: prog_str,
                    args: en.args.clone(),
                    env: node_env,
                    working_dir: String::new(),
                    user: String::new(),
                    data_mounts: Vec::new(),
                    port: en.port,
                    health: en.health.clone(),
                    ready_cmd: en.ready_cmd.clone(),
                    ready_timeout_ms: en.ready_timeout_ms,
                    memory_mb: en.memory_mb.unwrap_or(256),
                    vcpus: eff_vcpus,
                    monotonic_offset_ms: en.monotonic_offset_ms,
                    mocks: node_mocks,
                }
            }
            (None, None, Some(img_spec)) => {
                let imported = pack::resolve_oci_spec(cache_dir, Some(cfg_dir), img_spec)
                    .with_context(|| {
                        format!("failed resolving OCI image for cluster node {:?}", en.name)
                    })?;
                let merged = pack::merge_oci_container_config_opts(
                    &imported,
                    en.program.as_deref(),
                    &en.args,
                    &node_env,
                    en.working_dir.as_deref(),
                    en.user.as_deref(),
                    &en.data_mounts,
                    false,
                )?;
                if pack::is_db_container_merged(&en.name, Some(img_spec), &merged) {
                    needs_large_disk = true;
                }
                ClusterNodeSpec {
                    id: en.id,
                    name: en.name.clone(),
                    tools_img: String::new(),
                    tools_sha256: None,
                    erofs_img: Some(merged.erofs_img),
                    erofs_sha256: Some(merged.erofs_sha256),
                    program: merged.program,
                    args: merged.args,
                    env: merged.env,
                    working_dir: merged.working_dir,
                    user: merged.user,
                    data_mounts: merged.data_mounts,
                    port: en.port,
                    health: en.health.clone(),
                    ready_cmd: en.ready_cmd.clone(),
                    ready_timeout_ms: en.ready_timeout_ms,
                    memory_mb: en.memory_mb.unwrap_or(512),
                    vcpus: eff_vcpus,
                    monotonic_offset_ms: en.monotonic_offset_ms,
                    mocks: node_mocks,
                }
            }
            _ => bail!(
                "[[cluster.nodes]] ({}) must set exactly one of `binary`, `pack_dir`, or `image`",
                en.name
            ),
        };
        resolved_nodes.push(node_spec);
    }

    let (client_tools_img, client_tools_sha256, byo_scripts_sha256) = if let Some(rel_sdir) =
        byo_spec.as_ref().and_then(|b| b.scripts_dir.as_deref())
    {
        let sdir = resolve_confined_rel_path(cfg_dir, rel_sdir)?;
        let out_img = work_out.join(format!("{}-client-scripts.tools.img", cl_toml.name));
        let (tp, tsha, ssha, _) =
            pack::build_service_and_scripts_pack(cache_dir, None, None, Some(&sdir), &out_img, None)?;
        (Some(tp.to_string_lossy().into_owned()), Some(tsha), ssha)
    } else {
        (None, None, None)
    };

    let (client_erofs_img, client_erofs_sha256, client_wd, client_user) =
        if let Some(cimg) = cl_toml.client_image.as_deref() {
            let imported = pack::resolve_oci_spec(cache_dir, Some(cfg_dir), cimg)
                .with_context(|| format!("failed resolving [cluster].client_image {cimg:?}"))?;
            (
                Some(imported.erofs_path.to_string_lossy().into_owned()),
                Some(imported.erofs_sha256),
                cl_toml
                    .client_working_dir
                    .clone()
                    .unwrap_or(imported.meta.working_dir),
                cl_toml.client_user.clone().unwrap_or(imported.meta.user),
            )
        } else {
            (
                None,
                None,
                cl_toml.client_working_dir.clone().unwrap_or_default(),
                cl_toml.client_user.clone().unwrap_or_default(),
            )
        };

    if let Some(b) = byo_spec.as_mut() {
        b.env = pack::expand_env_placeholders_with_overrides(&b.env, parsed_env_overrides)?;
        for (k, v) in parsed_env_overrides {
            b.env.insert(k.clone(), v.clone());
        }
    }
    if let Some(f) = fuzz_spec.as_mut() {
        f.headers =
            pack::expand_env_placeholders_with_overrides(&f.headers, parsed_env_overrides)?;
    }

    let net_seed = cl_toml.net_seed.unwrap_or(42);
    let fault_schedule = if allow_empty_schedule_for_hunt {
        ClusterByoFaultSchedule {
            net_seed,
            faults: Vec::new(),
        }
    } else if let Some(preset_name) = cl_toml.preset.as_deref() {
        preset_cluster_byo_schedule(preset_name, net_seed, &server_ids)?
    } else {
        ClusterByoFaultSchedule {
            net_seed,
            faults: cl_toml.faults,
        }
    };

    let cl_fs = fs_override.unwrap_or(cl_toml.fs);
    if cl_fs == FsType::Xfs {
        assets.validate_xfs()?;
    }
    let data_disk_img_path: Option<String> = match cl_toml.data_disk_size.as_deref() {
        Some("256m") | Some("256M") => {
            if cl_fs == FsType::Xfs {
                bail!(
                    "data_disk_size=\"256m\" selects base-ext4-256m.img and cannot be combined with fs=\"xfs\"; omit data_disk_size or supply a custom XFS image path"
                );
            }
            let p = assets.base_ext4_256m().ok_or_else(|| {
                anyhow::anyhow!(
                    "data_disk_size=\"256m\" requires guest/base-ext4-256m.img — run `./scripts/build-guest.sh`"
                )
            })?;
            Some(p.to_string_lossy().into_owned())
        }
        Some("32m") | Some("32M") | None => {
            if cl_fs == FsType::Ext4 && needs_large_disk {
                assets
                    .base_ext4_256m()
                    .map(|p| p.to_string_lossy().into_owned())
            } else {
                None
            }
        }
        Some(custom_path) => {
            let p = resolve_confined_rel_path(cfg_dir, custom_path)?;
            Some(p.to_string_lossy().into_owned())
        }
    };

    let cl_base_disk = if cl_fs == FsType::Xfs {
        Arc::new(load_base_disk_for_fs(assets, FsType::Xfs)?)
    } else {
        Arc::new(BaseDisk::from_file(&assets.base_ext4)?)
    };

    let cl_cfg = ClusterByoConfig {
        name: cl_toml.name,
        nodes: resolved_nodes,
        client_node,
        client_memory_mb: cl_toml
            .client_memory_mb
            .unwrap_or(if client_erofs_img.is_some() { 384 } else { 192 }),
        client_tools_img,
        client_tools_sha256,
        client_erofs_img,
        client_erofs_sha256,
        client_working_dir: client_wd,
        client_user,
        settle_ms: cl_toml.settle_ms.unwrap_or(2_000),
        data_disk_img: data_disk_img_path,
        byo: byo_spec,
        fuzz: fuzz_spec,
        byo_scripts_sha256,
        fault_schedule,
        properties,
        strict_properties,
        accel,
        fs_type: cl_fs,
        config_sha256: Some(canonical_config_sha256),
        out_dir: Some(work_out.to_path_buf()),
        min_committed_ops_override: None,
    };

    let mut cl_redactor = Redactor::new();
    cl_redactor.ingest_raw_cli_env(env_overrides_raw);
    for n in &cl_cfg.nodes {
        cl_redactor.ingest_kv_map(&n.env);
        cl_redactor.ingest_args(&n.args);
        if let Some(rc) = &n.ready_cmd {
            cl_redactor.ingest_args(rc);
        }
        for m in &n.mocks {
            for r in &m.rules {
                cl_redactor.ingest_kv_map(&r.headers);
                cl_redactor.ingest_kv_map(&r.response_headers);
                cl_redactor.ingest_kv_map(&r.json_match);
            }
        }
    }
    if let Some(b) = &cl_cfg.byo {
        cl_redactor.ingest_kv_map(&b.env);
        cl_redactor.ingest_args(&b.workload_cmd);
        cl_redactor.ingest_args(&b.verify_cmd);
    }
    if let Some(f) = &cl_cfg.fuzz {
        cl_redactor.ingest_kv_map(&f.headers);
    }

    Ok((cl_cfg, cl_base_disk, cl_redactor))
}

fn print_scrubbed_json<T: serde::Serialize>(val: &T, redactor: &Redactor) -> Result<()> {
    let mut v = serde_json::to_value(val)?;
    redactor.scrub_json_value(&mut v);
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

fn emit_check_md_if_requested(
    check_out: Option<&Path>,
    verdict: &TrialVerdict,
    redactor: &Redactor,
) -> Result<()> {
    if let Some(p) = check_out {
        write_check_md_atomic(p, verdict, redactor)?;
    }
    Ok(())
}

fn default_parallel_jobs() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    (cpus / 2).clamp(1, 6)
}

#[derive(Subcommand)]
enum Commands {
    /// Run a 5-second zero-setup demo: catch a real power-cut bug, replay in <1s, prove the fix, and render report.html
    #[command(display_order = 1)]
    Demo {
        /// Data filesystem (`ext4` or `xfs`)
        #[arg(long, value_enum, default_value = "ext4")]
        fs: FsArg,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        /// Output directory for `bug.seed`, `diff.json`, `trace.jsonl`, and `report.html`
        #[arg(long, default_value = "nemesis-demo-out")]
        out: PathBuf,

        #[arg(long)]
        json: bool,
    },

    /// Execute a single live crash-consistency trial
    #[command(hide = true)]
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

        /// Tear pattern when `--policy torn4k` is selected
        #[arg(long, value_enum, default_value = "random")]
        tear4k_pattern: Tear4kPatternArg,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        /// Data filesystem mounted on `/mnt/data` (`ext4` default, or rootless `xfs`)
        #[arg(long, value_enum, default_value = "ext4")]
        fs: FsArg,

        #[arg(long)]
        freeze_before_flush: Option<u64>,

        /// Inject a live block I/O error (`--io-error`) on 1-based NBD_CMD_WRITE #N
        #[arg(long)]
        fail_write_at: Option<u64>,

        /// Inject a live block I/O error (`--io-error`) on 1-based NBD_CMD_FLUSH #N
        #[arg(long)]
        fail_flush_at: Option<u64>,

        /// Inject a live block I/O error (`--io-error`) on 1-based NBD_CMD_READ #N (zero payload bytes on error)
        #[arg(long)]
        fail_read_at: Option<u64>,

        /// Causal NBD fault rule JSON (repeatable, e.g. `'{"matcher":{"match":"write_shape","after_marker":"op:2","min_len":4096,"nth":1},"error":"eio","count":1,"sticky":false}'`)
        #[arg(long = "fault-rule", value_name = "JSON")]
        fault_rules: Vec<String>,

        /// Continue issuing remaining workload ops after a live NBD EIO/ENOSPC fault (treating failed ops as ambiguous)
        #[arg(long)]
        continue_after_fault: bool,

        /// Error code for live `--fail-write-at` / `--fail-flush-at` injection
        #[arg(long, value_enum, default_value = "eio")]
        io_error: IoErrArg,

        /// Keep failing all subsequent writes/flushes once live I/O error triggers
        #[arg(long)]
        io_error_sticky: bool,

        /// Fill `/mnt/data` via `fallocate` spacer after 0-based op N (`0` = right after open) to inject true Linux `-ENOSPC`
        #[arg(long)]
        fill_disk_after_op: Option<u64>,

        /// Free bytes left on `/mnt/data` when `--fill-disk-after-op` triggers
        #[arg(long, default_value_t = 4096)]
        fill_disk_leave_bytes: u64,

        /// Unlink the ENOSPC filler file before power-cut/reboot so recovery boots with free space
        #[arg(long, default_value_t = false)]
        release_disk_before_crash: bool,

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
    #[command(hide = true)]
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

        /// Data filesystem mounted on `/mnt/data` (`ext4` or `xfs`)
        #[arg(long, value_enum, default_value = "ext4")]
        fs: FsArg,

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
    #[command(hide = true)]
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

        /// Data filesystem mounted on `/mnt/data` (`ext4` or `xfs`)
        #[arg(long, value_enum, default_value = "ext4")]
        fs: FsArg,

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
    #[command(hide = true)]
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

        /// Maximum VM boots evaluated by multi-modal cost-aware UCB1 scheduler
        #[arg(long, default_value_t = 40)]
        budget: usize,

        /// Fault modalities to enable (comma-separated: `all`, `cow`, `write-eio`, `flush-eio`, `read-eio`, `enospc`)
        #[arg(long, default_value = "all")]
        modes: String,

        /// Maximum percentage (`0..=100`) of boot budget allocated to 2-boot live EIO/ENOSPC probes (default 45%)
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u8).range(0..=100))]
        live_budget_pct: u8,

        /// Continue workload after transient live EIO/ENOSPC faults during search probes (default true)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        continue_after_fault: bool,

        /// Restrict torn-write arms strictly to 4 KiB-page-atomic `TornWrite4K`
        #[arg(long)]
        torn_4k: bool,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        /// Data filesystem mounted on `/mnt/data` (`ext4` or `xfs`)
        #[arg(long, value_enum, default_value = "ext4")]
        fs: FsArg,

        #[arg(long)]
        stop_on_fail: bool,

        #[arg(long)]
        no_writeback: bool,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Deterministically replay a local or `https://` bug.seed, http_service_seed, or cluster.seed in <1s
    #[command(display_order = 5)]
    Replay {
        /// Local seed path or `https://` URL to a `.seed` file (auto-fetches sibling `.cow.json` when present)
        seed_file: String,

        /// Replay bit-identical crashed disk(s) directly from CoW patch sidecar (<2s, 100% deterministic)
        #[arg(long, alias = "exact-disks")]
        exact_disk: bool,

        /// For cluster seeds: offline zero-VM Porcupine linearizability check on a saved cluster-history.jsonl (<5ms)
        #[arg(long)]
        check_history: bool,

        /// For live cluster seeds: max retry attempts on KVM scheduling jitter
        #[arg(long, default_value_t = 1)]
        retries: usize,

        /// QEMU acceleration override (`auto` works on BOTH KVM and free TCG CI runners; `seed` uses recorded accel)
        #[arg(long, value_enum, default_value = "auto")]
        accel: ReplayAccelArg,

        /// Verify-fix mode (HTTP seeds): replace the recorded service binary with a patched binary (`exit 0` = fix verified, `exit 2` = bug still reproduces)
        #[arg(long)]
        binary: Option<PathBuf>,

        /// Verify-fix mode (HTTP OCI container seeds): replace the recorded container with a tarball, `oci:<tag>`, or `docker://<ref>`
        #[arg(long)]
        image: Option<String>,

        /// Inject or override runtime environment variables (`KEY=VAL`) during `http_service_seed` replay (for redacted secrets or patched config)
        #[arg(long = "env", value_name = "KEY=VAL")]
        env_overrides: Vec<String>,

        /// Override a recorded sidecar EROFS or OCI image (`NAME=/path/to.erofs` or `NAME=oci:<tag>`) during `http_service_seed` replay
        #[arg(long = "sidecar", value_name = "NAME=PATH")]
        sidecars: Vec<String>,

        #[arg(long)]
        json: bool,
    },

    /// Hash-locked anti-cheat fix verifier over 100% of the causal barrier window (`exit 0` = fixed, `2` = still buggy)
    #[command(display_order = 6)]
    VerifyFix {
        seed_file: PathBuf,

        /// Candidate patched static/musl Linux binary (for HTTP or cluster BYO binary seeds)
        #[arg(long)]
        binary: Option<PathBuf>,

        /// Candidate patched OCI container tarball, `oci:<tag>`, or `docker://<ref>` (for HTTP or cluster OCI seeds)
        #[arg(long)]
        image: Option<String>,

        /// Candidate patched multi-file directory packed into `/mnt/tools/`
        #[arg(long)]
        pack_dir: Option<PathBuf>,

        /// Candidate patched read-only ext4 `tools.img` (for `GenericPack` BugSeeds)
        #[arg(long)]
        tools_img: Option<PathBuf>,

        /// Candidate built-in target override (e.g. verifying `kv-no-dir-fsync` bug fixed by `kv-full-fsync`)
        #[arg(long, value_enum)]
        target: Option<TargetArg>,

        /// Path to `nemesis.toml` for canonical invariant config SHA-256 verification (`CONFIG_HASH_MISMATCH` -> exit 1)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Pin the expected SHA-256 of `seed_file` externally (`SEED_SHA_MISMATCH` -> exit 1)
        #[arg(long)]
        expect_seed_sha256: Option<String>,

        /// Runtime secret env (`KEY=VAL`): accepted ONLY for keys in `seed.needs_env` unless `--allow-env-fix` is set
        #[arg(long = "env", value_name = "KEY=VAL")]
        env_overrides: Vec<String>,

        /// Explicitly permit non-secret `--env` overrides as the fix (stamps `env_override_fix_enabled` in TrialVerdict)
        #[arg(long)]
        allow_env_fix: bool,

        /// Override a recorded sidecar EROFS/OCI image (`NAME=PATH_OR_OCI_SPEC`)
        #[arg(long = "sidecar", value_name = "NAME=PATH")]
        sidecars: Vec<String>,

        /// Accelerator override (`auto`, `kvm`, `tcg`, `tcg-fast`, `seed`)
        #[arg(long, value_enum, default_value = "auto")]
        accel: ReplayAccelArg,

        /// Parallel KVM recovery VM worker pool size
        #[arg(long)]
        jobs: Option<usize>,

        /// Maximum causal-window barriers evaluated before refusing to subsample (`Inconclusive`, exit 3)
        #[arg(long, default_value_t = MAX_VERIFY_WINDOW_BARRIERS)]
        max_window_barriers: usize,

        /// Unconditionally rejected on verify-fix (write-path fixes require live Boot-1 + causal window)
        #[arg(long, alias = "exact-disks")]
        exact_disk: bool,

        /// Optional directory to save `verdict.json` and report JSON
        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Inspect a local or `https://` bug.seed, http_service_seed, or cluster.seed and optional chronological trace timeline
    #[command(hide = true)]
    Inspect {
        /// Seed file path or `https://` URL (works before or after `--trace`)
        seed_file: Option<String>,

        /// Print chronological fault/operation/NBD barrier timeline (auto-discovers sibling trace.jsonl or history when omitted, or pass `--trace=<PATH>` / `--trace <PATH>`)
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        trace: Option<String>,
    },

    /// Pack any Linux binary + adapter directory into a rootless, byte-reproducible read-only ext4 tools.img
    #[command(hide = true)]
    Pack {
        src_dir: PathBuf,

        #[arg(long)]
        out: PathBuf,

        #[arg(long)]
        size_mb: Option<u64>,
    },

    /// Rootlessly pull (`--pull <ref>`) or convert a `docker save` / `oci-archive` tarball into a deterministic cached EROFS image
    #[command(display_order = 9)]
    OciImport {
        /// Path to `.tar` OCI/Docker archive; omit or pass `-` to stream directly from stdin (`docker save app | nemesis oci-import`)
        input: Option<PathBuf>,

        /// Rootlessly pull a public `linux/amd64` OCI image via `curl` with zero Docker daemon (e.g. `alpine:3.20`, `postgres:16-alpine`, `ghcr.io/org/app:v1`)
        #[arg(long, value_name = "IMAGE_REF")]
        pull: Option<String>,

        /// Save a lightweight tag pointer in `.nemesis-cache/oci/tags/<name>.json` (usable via `image = "oci:<name>"` in nemesis.toml)
        #[arg(long)]
        name: Option<String>,

        /// Optional path to write a tiny `.oci.json` pointer file
        #[arg(long)]
        out: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Run a crash-consistency and chaos verification gate from `nemesis.toml` (auto-detects KVM vs TCG)
    #[command(display_order = 3)]
    Gate {
        #[arg(default_value = "nemesis.toml")]
        config_file: PathBuf,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        /// Guest vCPU count override (`1..=4`, unlocks multi-core Go/Tokio concurrency on KVM)
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=4))]
        vcpus: Option<u8>,

        /// Override the target filesystem (`ext4` or `xfs`) without editing `nemesis.toml`
        #[arg(long, value_enum)]
        fs: Option<FsArg>,

        /// Enable live block-layer `-EIO` injection without editing `nemesis.toml` (preserves `config_sha256` lock for `verify-fix`)
        #[arg(long)]
        disk_eio: bool,

        /// Enable true guest `-ENOSPC` full-disk injection without editing `nemesis.toml` (preserves `config_sha256` lock for `verify-fix`)
        #[arg(long)]
        enospc: bool,

        /// When `--enospc` (or `[faults].enospc`) is active, release the filler file before crash so recovery boots with free space
        #[arg(long)]
        enospc_release_before_crash: bool,

        /// v0.5 Clock chaos: step guest `CLOCK_REALTIME` mid-workload by signed milliseconds (e.g. `--clock-step -30000`)
        #[arg(long, allow_hyphen_values = true)]
        clock_step: Option<i64>,

        /// v0.5 CPU freeze: freeze target cgroup v2 (`cgroup.freeze`, zero signals) mid-workload for N ms
        #[arg(long)]
        cpu_freeze_ms: Option<u64>,

        /// v0.5 CPU throttle: starve target cgroup v2 to `1..=100` percent CPU via `cpu.max`
        #[arg(long)]
        cpu_throttle_pct: Option<u8>,

        /// v0.5 Memory pressure: set `memory.high` to N% of unreclaimable baseline RAM
        #[arg(long)]
        mem_pressure_pct: Option<u8>,

        /// v0.5 OOMKill: trigger guest cgroup v2 OOMKill (`memory.max`) and verify post-OOM recovery
        #[arg(long)]
        oom_kill: bool,

        /// v0.5 Gray failure: inject pre-commit slow-disk NBD latency (ms) during workload
        #[arg(long)]
        slow_disk_ms: Option<u64>,

        /// Treat unmet `sometimes` / `reachable` property assertions as hard `Fail` (exit 2) instead of `Inconclusive` (exit 3)
        #[arg(long)]
        strict_properties: bool,

        /// Write a self-contained offline interactive HTML timeline report (`report.html`)
        #[arg(long)]
        report_out: Option<PathBuf>,

        #[arg(long)]
        jobs: Option<usize>,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        /// Write a Markdown PR summary report (e.g. `--markdown "$GITHUB_STEP_SUMMARY"`)
        #[arg(long)]
        markdown: Option<PathBuf>,

        /// Inject runtime environment variables (`KEY=VAL`) into `[service]` (secret-redacted; never commit secrets in `nemesis.toml`)
        #[arg(long = "env", value_name = "KEY=VAL")]
        env_overrides: Vec<String>,

        #[arg(long)]
        json: bool,
    },

    /// Run a multi-node rootless distributed cluster chaos trial with Porcupine linearizability verification
    #[command(hide = true)]
    Cluster {
        #[arg(long)]
        tools_img: PathBuf,

        #[arg(long, default_value = "cluster-target")]
        name: String,

        #[arg(long, default_value = "bin/nemesis-adapter")]
        adapter: String,

        #[arg(long, default_value = "bin/nemesis-adapter")]
        client_adapter: String,

        #[arg(long, default_value = "")]
        server_config: String,

        /// Number of server nodes (`1..=5`, default 3 -> 10.77.0.1..=3 + Client VM 10.77.0.10)
        #[arg(long, default_value_t = 3)]
        nodes: u8,

        #[arg(long, default_value_t = 256)]
        server_memory_mb: u32,

        /// Guest vCPU count per server node (`1..=4`, default 1)
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=4))]
        vcpus: u8,

        /// Optional ext4 data disk image override (e.g. `.nemesis-cache/guest/base-ext4-256m.img` for etcd 64 MiB WAL)
        #[arg(long)]
        data_disk_img: Option<PathBuf>,

        #[arg(long, default_value_t = 30)]
        ops: usize,

        #[arg(long, default_value_t = 3)]
        clients: usize,

        #[arg(long, default_value_t = 3)]
        keys: usize,

        #[arg(long, default_value_t = 45)]
        write_pct: u8,

        #[arg(long, default_value_t = 0)]
        cas_pct: u8,

        #[arg(long, default_value_t = 2500)]
        op_timeout_ms: u64,

        #[arg(long, default_value_t = 2000)]
        settle_ms: u64,

        /// Built-in chaos preset (`none`, `split-brain`, `asym-partition`, `power-cut-leader`, `partition-and-cut`, `fsyncgate-eio`, `clock-skew`, `gc-pause-leader`, `vm-pause-leader`, `slow-disk-leader`, `gray-link-quorum`, `oom-node`, `tcp-rst-storm`)
        #[arg(long, default_value = "split-brain")]
        preset: String,

        /// Optional JSON file containing a custom `ClusterFaultSchedule` (overrides `--preset`)
        #[arg(long)]
        schedule_file: Option<PathBuf>,

        #[arg(long, default_value_t = 42)]
        seed: u64,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        /// Data filesystem mounted on `/mnt/data` (`ext4` or `xfs`)
        #[arg(long, value_enum, default_value = "ext4")]
        fs: FsArg,

        #[arg(long)]
        run_pack_verify: bool,

        #[arg(long)]
        out_dir: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Adaptive multiverse chaos hunt: single-node CoW VM forks (`[service]`) or cold-boot multi-node cluster UCB1 (`[cluster]`)
    #[command(display_order = 4)]
    Hunt {
        /// Optional `nemesis.toml` configuration (`[service]` or `[cluster]`, plus `[properties]`, `[multiverse]`, and fs)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Target label for built-in hunt mode (default `kv-full-fsync`, or `kv-naive`)
        #[arg(long, default_value = "kv-full-fsync")]
        target: String,

        /// Number of chaos branches to explore (default: 9 for single-node, 8 for `[cluster]`, or `[multiverse].max_branches`)
        #[arg(long)]
        branches: Option<usize>,

        /// Maximum parallel branches (`1..=8`; default: 4 single-node, 1 `[cluster]`, or `[multiverse].jobs`)
        #[arg(long)]
        jobs: Option<usize>,

        /// Guest vCPU count (`1..=4`, default 1 or `[service].vcpus`)
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=4))]
        vcpus: Option<u8>,

        /// Deterministic base seed
        #[arg(long, default_value_t = 5050)]
        seed: u64,

        #[arg(long, value_enum, default_value = "auto")]
        accel: AccelArg,

        /// Filesystem override (`ext4` or `xfs`; defaults to `[service].fs` in nemesis.toml or `ext4`)
        #[arg(long, value_enum)]
        fs: Option<FsArg>,

        /// Override or inject secret environment variables (`KEY=VAL`, repeatable; resolves `${ENV}` placeholders)
        #[arg(long = "env", value_name = "KEY=VAL")]
        env_overrides: Vec<String>,

        /// Treat unmet `sometimes` / `reachable` properties as hard `Fail` (exit 2)
        #[arg(long)]
        strict_properties: bool,

        /// Output directory for `multiverse.json`, `properties.json`, `verdict.json`, `check.md`, and `hunt.html`
        #[arg(long, default_value = "nemesis-hunt-out")]
        out: PathBuf,

        /// Explicit output path for the offline interactive HTML Multiverse DAG & Causal Swimlane report
        #[arg(long)]
        report_out: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Compare clean vs crashed `/mnt/data` files, SHA-256 digests, 4 KiB pages, and FIEMAP extents for any seed
    #[command(display_order = 7)]
    Diff {
        /// Local seed path or `https://` URL (`bug.seed`, `http_service_seed`, `cluster.seed`, or `cluster_byo_seed`)
        seed_file: String,

        /// QEMU acceleration override (`auto`, `kvm`, `tcg`, `tcg-fast`, `seed`)
        #[arg(long, value_enum, default_value = "auto")]
        accel: ReplayAccelArg,

        /// Optional `nemesis.toml` config path so secret env/headers/args are ingested into the redactor even when `bug.seed` was pre-redacted
        #[arg(long)]
        config: Option<PathBuf>,

        /// Skip clean baseline run and inspect only the crashed disk against empty base disk
        #[arg(long)]
        crashed_only: bool,

        /// Optional directory to write redacted `diff.json` (and update `report.html` if artifacts exist)
        #[arg(long)]
        out_dir: Option<PathBuf>,

        /// Optional explicit output path for an offline HTML report containing the disk diff panel
        #[arg(long)]
        report_out: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Generate a zero-CDN offline interactive HTML Multiverse DAG & Causal Swimlane report from any Nemesis output directory
    #[command(display_order = 8)]
    Report {
        /// Nemesis output directory containing `verdict.json`, `trace.jsonl`, `multiverse.json`, or `properties.json`
        out_dir: PathBuf,

        /// Output HTML path (defaults to `<out_dir>/report.html`)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Check host environment (QEMU, /dev/kvm vs TCG, pinned guest cache, VM snapshots, and optional ELF static/musl binary pre-flight)
    #[command(hide = true)]
    Doctor {
        /// Optional Linux binary to inspect for musl/static compatibility before microVM boot
        #[arg(long)]
        binary: Option<PathBuf>,

        #[arg(long)]
        json: bool,
    },

    /// Statically scan a repository's persistence surface (manifests, Dockerfiles, storage signals, sync sites, external env hints) in <200ms (`<= 2048 B` JSON)
    #[command(hide = true)]
    Scan {
        /// Target repository directory to scan (positional or `--dir`, defaults to `.`)
        #[arg(value_name = "DIR")]
        dir_pos: Option<PathBuf>,

        /// Target repository directory to scan (alternative to positional `[DIR]`)
        #[arg(long)]
        dir: Option<PathBuf>,

        /// Emit compact machine-readable JSON (`<= 2048 B`)
        #[arg(long)]
        json: bool,
    },

    /// Print the bundled coding-agent playbooks (`SKILL.md`) path and router
    #[command(hide = true)]
    Skill {
        /// Print only the resolved file path to `SKILL.md`
        #[arg(long)]
        path: bool,
    },

    /// Scaffold a starter `nemesis.toml`, workload/verify scripts, and GitHub Actions workflow for your repo
    #[command(display_order = 2)]
    Init {
        /// Force static-binary starter (`--http` kept as back-compat alias for binary mode)
        #[arg(long)]
        http: bool,

        /// Force OCI container starter (`[service].image` + `[workload.byo]`)
        #[arg(long)]
        container: bool,

        #[arg(long, default_value = "my-backend")]
        name: String,

        #[arg(long)]
        binary: Option<PathBuf>,

        /// Service HTTP port (defaults to Dockerfile `EXPOSE` port or `8080`)
        #[arg(long)]
        port: Option<u16>,

        #[arg(long, default_value = ".")]
        dir: PathBuf,

        #[arg(long)]
        force: bool,
    },

    /// Boot a live 3-node rootless microVM cluster on `nemesis-net` and verify L2 switching, asymmetric partition, duplication, and dual-node power-cut reboot
    #[command(hide = true)]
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
            anyhow::ensure!(
                pack_args.memory_mb >= 64,
                "--memory-mb must be >= 64 (got {})",
                pack_args.memory_mb
            );
            let adapter_path = Path::new(&pack_args.adapter);
            anyhow::ensure!(
                !pack_args.adapter.trim().is_empty()
                    && !adapter_path.is_absolute()
                    && adapter_path
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "invalid --adapter {:?}: must be a relative path inside /mnt/tools without '..'",
                pack_args.adapter
            );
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

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

fn write_stdout_ignore_broken_pipe(text: &str) -> Result<()> {
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    match handle.write_all(text.as_bytes()).and_then(|()| handle.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

const MAX_INSPECT_SEED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INSPECT_TRACE_LINE_BYTES: usize = 64 * 1024;
const MAX_INSPECT_TRACE_LINES: usize = 500;

fn truncate_preview(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn resolve_inspect_args(
    seed_file: Option<String>,
    trace: Option<String>,
) -> Result<(String, Option<String>)> {
    match (seed_file, trace) {
        (Some(sf), tr) => Ok((sf, tr)),
        // Support `nemesis inspect --trace <seed_file>` where Clap consumed <seed_file> as --trace's optional value.
        (None, Some(tr)) if !tr.is_empty() => Ok((tr, Some(String::new()))),
        _ => bail!(
            "missing <SEED_FILE>: usage `nemesis inspect <SEED_FILE> [--trace[=<PATH>]]`"
        ),
    }
}

fn print_generic_trace_jsonl(
    w: &mut impl std::io::Write,
    tf: &Path,
    redactor: &Redactor,
) -> Result<()> {
    use std::io::BufRead as _;
    writeln!(w, "\n=== Chronological Trace Timeline ({}) ===", tf.display())?;
    let f = fs::File::open(tf)
        .with_context(|| format!("failed reading trace file {}", tf.display()))?;
    let mut reader = std::io::BufReader::new(f);
    let mut shown = 0usize;
    let mut truncated_more = false;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("failed reading trace file {}", tf.display()))?;
        if n == 0 {
            break;
        }
        let line_str = String::from_utf8_lossy(&buf[..buf.len().min(MAX_INSPECT_TRACE_LINE_BYTES)]);
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }
        if shown >= MAX_INSPECT_TRACE_LINES {
            truncated_more = true;
            break;
        }
        if let Ok(mut scrubbed) = serde_json::from_str::<serde_json::Value>(trimmed) {
            redactor.scrub_json_value(&mut scrubbed);
            let rec = scrubbed
                .get("record")
                .or_else(|| scrubbed.get("kind"))
                .and_then(|v| v.as_str())
                .unwrap_or("event");
            let seq = scrubbed
                .get("event")
                .and_then(|ev| ev.get("seq"))
                .and_then(|s| s.as_u64())
                .or_else(|| scrubbed.get("seq").and_then(|s| s.as_u64()));
            let sub = scrubbed
                .get("event")
                .and_then(|ev| {
                    ev.get("event")
                        .or_else(|| ev.get("kind"))
                        .and_then(|k| k.as_str())
                })
                .unwrap_or("");
            let compact = serde_json::to_string(&scrubbed).unwrap_or_default();
            let preview = truncate_preview(&redactor.scrub_untrusted_output(&compact), 200);
            let seq_tag = seq.map(|s| format!("#{s:<4}")).unwrap_or_else(|| "     ".into());
            let raw_label = if sub.is_empty() {
                rec.to_string()
            } else {
                format!("{rec}:{sub}")
            };
            let label = truncate_preview(&redactor.scrub_untrusted_output(&raw_label), 32);
            writeln!(w, "  [{seq_tag} {label:<18}] {preview}")?;
            shown += 1;
        } else {
            let safe = truncate_preview(&redactor.scrub_untrusted_output(trimmed), 200);
            writeln!(w, "  [RAW  ] {safe}")?;
            shown += 1;
        }
    }
    if truncated_more {
        writeln!(
            w,
            "  ... (additional trace lines beyond {MAX_INSPECT_TRACE_LINES} omitted)"
        )?;
    }
    Ok(())
}

/// Returns `(want_trace, is_explicit_path, resolved_trace_path)`.
/// Auto-discovered sibling `trace.jsonl` is strictly confined to `seed_dir` via
/// [`resolve_confined_rel_path`] so symlinks inside untrusted artifact directories cannot escape.
fn resolve_explicit_or_sibling_trace(
    seed_file: &Path,
    trace_arg: Option<&Path>,
) -> Result<(bool, bool, Option<PathBuf>)> {
    let Some(tf) = trace_arg else {
        return Ok((false, false, None));
    };
    if !tf.as_os_str().is_empty() {
        return Ok((true, true, Some(tf.to_path_buf())));
    }
    let seed_dir = seed_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_sib = seed_dir.join("trace.jsonl");
    if raw_sib.exists() || fs::symlink_metadata(&raw_sib).is_ok() {
        let confined = resolve_confined_rel_path(seed_dir, "trace.jsonl")?;
        return Ok((true, false, confined.is_file().then_some(confined)));
    }
    Ok((true, false, None))
}

fn inspect_seed(seed_file: &Path, trace_file: Option<&Path>) -> Result<()> {
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let res = inspect_seed_to_writer(&mut out, seed_file, trace_file)
        .and_then(|()| out.flush().map_err(anyhow::Error::from));
    match res {
        Ok(()) => Ok(()),
        Err(e) if is_broken_pipe(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn inspect_seed_to_writer(
    w: &mut impl std::io::Write,
    seed_file: &Path,
    trace_file: Option<&Path>,
) -> Result<()> {
    use std::io::BufRead as _;
    let raw = read_file_capped(seed_file, MAX_INSPECT_SEED_BYTES)?;
    let size_bytes = raw.len();
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let redactor = build_seed_redactor_from_value(&val, &Redactor::new());
    let scrub_dbg = |s: String| redactor.scrub_untrusted_output(&s);
    let seed_dir = seed_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (want_trace, is_explicit_trace, resolved_trace) =
        resolve_explicit_or_sibling_trace(seed_file, trace_file)?;
    match val.get("kind").and_then(|k| k.as_str()) {
        Some("http_service_seed") => {
            let seed: HttpServiceSeed = serde_json::from_value(val)?;
            if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version) {
                bail!(
                    "unsupported http_service_seed schema_version {} (supported {}..={})",
                    seed.schema_version,
                    MIN_SUPPORTED_SCHEMA_VERSION,
                    SCHEMA_VERSION
                );
            }
            writeln!(
                w,
                "=== Nemesis HTTP Service Seed ({size_bytes} bytes, schema v{}) ===",
                seed.schema_version
            )?;
            writeln!(
                w,
                "Service:          {} (program={}, port={:?}, oneshot={}, mem={}MiB)",
                redactor.scrub_untrusted_output(&seed.service.name),
                redactor.scrub_untrusted_output(&seed.service.program),
                seed.service.port,
                seed.service.oneshot,
                seed.service.memory_mb
            )?;
            if let Some(erofs) = &seed.service.erofs_img {
                writeln!(
                    w,
                    "Container EROFS:  {} (mounts={})",
                    redactor.scrub_untrusted_output(erofs),
                    scrub_dbg(format!("{:?}", seed.service.data_mounts))
                )?;
            } else {
                writeln!(
                    w,
                    "Tools Image:      {}",
                    redactor.scrub_untrusted_output(&seed.service.tools_img)
                )?;
            }
            if !seed.service.sidecars.is_empty() {
                let sc_names: Vec<String> = seed
                    .service
                    .sidecars
                    .iter()
                    .map(|s| redactor.scrub_untrusted_output(&s.name))
                    .collect();
                writeln!(w, "Sidecars:         {:?}", sc_names)?;
            }
            if let Some(byo) = &seed.byo {
                writeln!(
                    w,
                    "BYO Workload:     exec_in={} workload_cmd={} verify_cmd={}",
                    scrub_dbg(format!("{:?}", byo.exec_in)),
                    scrub_dbg(format!("{:?}", byo.workload_cmd)),
                    scrub_dbg(format!("{:?}", byo.verify_cmd))
                )?;
                if let Some(ssha) = &seed.byo_scripts_sha256 {
                    writeln!(w, "BYO Scripts SHA:  {ssha}")?;
                }
            } else if let Some(fuzz) = &seed.fuzz {
                writeln!(
                    w,
                    "Fuzz Workload:    driver={:?} ops={} concurrency={} key_space={} path={} profile={:?} seed={}",
                    fuzz.driver,
                    fuzz.ops,
                    fuzz.concurrency,
                    fuzz.key_space,
                    scrub_dbg(format!("{:?}", fuzz.path_template)),
                    fuzz.payload_profile,
                    fuzz.seed
                )?;
            } else if let Some(wh) = &seed.webhook {
                writeln!(
                    w,
                    "Webhook Workload: ops={} mutate={} list={} match_field={}",
                    seed.workload.ops,
                    scrub_dbg(format!("{:?}", wh.mutate)),
                    scrub_dbg(format!("{:?}", wh.list)),
                    scrub_dbg(format!("{:?}", wh.match_field))
                )?;
            } else {
                writeln!(
                    w,
                    "Workload:         ops={} accounts={} initial_balance={} seed={}",
                    seed.workload.ops,
                    seed.workload.accounts.len(),
                    seed.workload.initial_balance,
                    seed.workload.workload_seed
                )?;
            }
            writeln!(
                w,
                "Faults:           power_cut={} network_chaos={} torn_4k={} recovery_crash={} enospc={} disk_eio={} branches={} base_seed={}",
                seed.faults.power_cut,
                seed.faults.network_chaos,
                seed.faults.torn_4k,
                seed.faults.recovery_crash,
                seed.faults.enospc,
                seed.faults.disk_eio,
                seed.faults.branches_per_barrier,
                seed.faults.base_seed
            )?;
            writeln!(
                w,
                "Expected Failure: {:?} (phase={}, barrier_flush={:?})",
                seed.expected_failure.violation_kinds,
                redactor.scrub_untrusted_output(&seed.expected_failure.phase),
                seed.expected_failure.failing_barrier_flush
            )?;
            writeln!(w, "Failure Digest:   {}", seed.expected_failure.digest_sha256)?;
            writeln!(w, "Base Disk SHA:    {}", seed.base_disk_sha256)?;
            if !seed.needs_env.is_empty() {
                writeln!(
                    w,
                    "Needs Env:        {:?} (supply via `--env KEY=VAL` on live replay)",
                    seed.needs_env
                )?;
            }
            if let Some(rk) = &seed.post_crash_replay_key {
                writeln!(
                    w,
                    "Post-Crash Retry: {}",
                    redactor.scrub_untrusted_output(rk)
                )?;
            }
            if let Some(cow) = &seed.exact_disk_patch_file {
                let n_att = if !seed.exact_disk_byo_receipts.is_empty() {
                    seed.exact_disk_byo_receipts.len()
                } else if !seed.exact_disk_fuzz_history.is_empty() {
                    seed.exact_disk_fuzz_history.len()
                } else if !seed.exact_disk_webhook_attempts.is_empty() {
                    seed.exact_disk_webhook_attempts.len()
                } else {
                    seed.exact_disk_attempts.len()
                };
                writeln!(
                    w,
                    "Exact Disk Patch: {} ({n_att} attempts/receipts)",
                    redactor.scrub_untrusted_output(cow)
                )?;
            }
            if want_trace {
                writeln!(w, "\n=== HTTP Service Causal Trace ===")?;
                if let Some(anc) = &seed.expected_failure.barrier_anchor {
                    writeln!(
                        w,
                        "  [ANCHOR  ] marker={} class={:?} extent_hash={:?}",
                        scrub_dbg(format!("{:?}", anc.op_marker_id)),
                        anc.barrier_class,
                        anc.extent_hash
                    )?;
                }
                if let Some(ms) = seed.faults.clock_step_ms {
                    writeln!(w, "  [CHAOS   ] clock_step_ms={ms:+}")?;
                }
                if let Some(ms) = seed.faults.cpu_freeze_ms {
                    writeln!(w, "  [CHAOS   ] cpu_freeze_ms={ms}")?;
                }
                if let Some(ms) = seed.faults.vm_pause_ms {
                    writeln!(w, "  [CHAOS   ] vm_pause_ms={ms}")?;
                }
                if let Some(pct) = seed.faults.cpu_throttle_pct {
                    writeln!(w, "  [CHAOS   ] cpu_throttle_pct={pct}%")?;
                }
                if let Some(ms) = seed.faults.thread_jitter_ms {
                    writeln!(w, "  [CHAOS   ] thread_jitter_ms={ms}")?;
                }
                if let Some(pct) = seed.faults.memory_pressure_pct {
                    writeln!(w, "  [CHAOS   ] memory_pressure_pct={pct}%")?;
                }
                if seed.faults.oom_kill {
                    writeln!(
                        w,
                        "  [CHAOS   ] oom_kill=true headroom_mb={:?} oom_group={}",
                        seed.faults.oom_headroom_mb, seed.faults.oom_group
                    )?;
                }
                if let Some(ms) = seed.faults.slow_disk_ms {
                    writeln!(w, "  [CHAOS   ] slow_disk_ms={ms}")?;
                }
                if seed.faults.recovery_crash {
                    writeln!(
                        w,
                        "  [CHAOS   ] recovery_crash=true torn_recovery={}",
                        seed.faults.recovery_crash_torn
                    )?;
                }
                if let Some(sched) = &seed.faults.nbd_fault_schedule {
                    for (idx, rule) in sched.rules.iter().enumerate() {
                        writeln!(
                            w,
                            "  [NBD RULE] #{idx} matcher={} action={:?} err={:?} count={} label={}",
                            scrub_dbg(format!("{:?}", rule.matcher)),
                            rule.action,
                            rule.error,
                            rule.count,
                            scrub_dbg(format!("{:?}", rule.label))
                        )?;
                    }
                }
                if !seed.exact_disk_attempts.is_empty() {
                    writeln!(
                        w,
                        "  Recorded Ledger Attempts ({}):",
                        seed.exact_disk_attempts.len()
                    )?;
                    for a in &seed.exact_disk_attempts {
                        writeln!(
                            w,
                            "    [TX #{:<3}] key={} {}->{} amt={} outcome={}",
                            a.attempt_id,
                            redactor.scrub_untrusted_output(&a.idempotency_key),
                            redactor.scrub_untrusted_output(&a.from_account),
                            redactor.scrub_untrusted_output(&a.to_account),
                            a.amount,
                            scrub_dbg(format!("{:?}", a.outcome))
                        )?;
                    }
                }
                if !seed.exact_disk_webhook_attempts.is_empty() {
                    writeln!(
                        w,
                        "  Recorded Webhook Attempts ({}):",
                        seed.exact_disk_webhook_attempts.len()
                    )?;
                    for a in &seed.exact_disk_webhook_attempts {
                        writeln!(
                            w,
                            "    [WH #{:<3}] event={} seq={} outcome={}",
                            a.attempt_id,
                            redactor.scrub_untrusted_output(&a.event_id),
                            a.seq,
                            scrub_dbg(format!("{:?}", a.outcome))
                        )?;
                    }
                }
                if !seed.exact_disk_fuzz_history.is_empty() {
                    writeln!(
                        w,
                        "  Recorded Fuzz Operations ({}):",
                        seed.exact_disk_fuzz_history.len()
                    )?;
                    for h in &seed.exact_disk_fuzz_history {
                        writeln!(
                            w,
                            "    [OP #{:<3}] client={} [{}, {}] {} -> {}",
                            h.op_id,
                            h.client_id,
                            h.invoke_ns,
                            h.return_ns,
                            scrub_dbg(format!("{:?}", h.op)),
                            scrub_dbg(format!("{:?}", h.outcome))
                        )?;
                    }
                }
                if !seed.exact_disk_byo_receipts.is_empty()
                    || !seed.exact_disk_byo_ambiguous.is_empty()
                {
                    writeln!(
                        w,
                        "  Recorded BYO Receipts ({} committed, {} ambiguous):",
                        seed.exact_disk_byo_receipts.len(),
                        seed.exact_disk_byo_ambiguous.len()
                    )?;
                    for r in &seed.exact_disk_byo_receipts {
                        writeln!(
                            w,
                            "    [RCPT #{:<2}] id={} trace=[{}..={}]",
                            r.op_ordinal,
                            redactor.scrub_untrusted_output(&r.id),
                            r.trace_before,
                            r.trace_seq
                        )?;
                    }
                    for a in &seed.exact_disk_byo_ambiguous {
                        writeln!(
                            w,
                            "    [AMBG #{:<2}] id={} trace=[{}..={}]",
                            a.op_ordinal,
                            redactor.scrub_untrusted_output(&a.id),
                            a.trace_before,
                            a.trace_seq
                        )?;
                    }
                }
                if !seed.exact_disk_mock_effects.is_empty() {
                    writeln!(
                        w,
                        "  Recorded Mock Side Effects ({}):",
                        seed.exact_disk_mock_effects.len()
                    )?;
                    for m in &seed.exact_disk_mock_effects {
                        writeln!(
                            w,
                            "    [MOCK #{:<2}] mock={} {} {} committed={} fault={}",
                            m.seq,
                            redactor.scrub_untrusted_output(&m.mock),
                            redactor.scrub_untrusted_output(&m.method),
                            redactor.scrub_untrusted_output(&m.path),
                            m.committed,
                            m.fault_fired
                        )?;
                    }
                }
                if let Some(tf) = resolved_trace.as_deref() {
                    print_generic_trace_jsonl(w, tf, &redactor)?;
                }
            }
            return Ok(());
        }
        Some("cluster_seed") => {
            let seed: ClusterSeed = serde_json::from_value(val)?;
            if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version) {
                bail!(
                    "unsupported cluster_seed schema_version {} (supported {}..={})",
                    seed.schema_version,
                    MIN_SUPPORTED_SCHEMA_VERSION,
                    SCHEMA_VERSION
                );
            }
            writeln!(
                w,
                "=== Nemesis Cluster Seed ({size_bytes} bytes, schema v{}) ===",
                seed.schema_version
            )?;
            writeln!(
                w,
                "Target:           {} (nodes={:?}, client={}, accel={:?}, fs={:?})",
                redactor.scrub_untrusted_output(&seed.target.name),
                seed.topology.server_nodes,
                seed.topology.client_node,
                seed.accel,
                seed.fs_type
            )?;
            writeln!(
                w,
                "Tools Image:      {}",
                redactor.scrub_untrusted_output(&seed.target.tools_img)
            )?;
            writeln!(
                w,
                "Workload:         seed={} ops={} clients={} keys={} write_pct={} cas_pct={}",
                seed.workload.workload_seed,
                seed.workload.total_ops,
                seed.workload.num_clients,
                seed.workload.key_space,
                seed.workload.write_pct,
                seed.workload.cas_pct
            )?;
            writeln!(
                w,
                "Fault Schedule:   net_seed={} faults={}",
                seed.fault_schedule.net_seed,
                seed.fault_schedule.faults.len()
            )?;
            writeln!(
                w,
                "Expected Failure: {:?} (key={}, witness_ops={:?})",
                seed.expected_failure.violation_kinds,
                scrub_dbg(format!("{:?}", seed.expected_failure.offending_key)),
                seed.expected_failure.witness_op_ids
            )?;
            writeln!(w, "Failure Digest:   {}", seed.expected_failure.digest_sha256)?;
            writeln!(
                w,
                "Summary:          attempted={} ok={} indet={} err={} wall={}ms",
                seed.summary.ops_attempted,
                seed.summary.ops_ok,
                seed.summary.ops_indeterminate,
                seed.summary.ops_err,
                seed.summary.total_wall_ms
            )?;
            writeln!(w, "Base Disk SHA:    {}", seed.base_disk_sha256)?;
            if let Some(hist) = &seed.recorded_history_file {
                writeln!(
                    w,
                    "History File:     {}",
                    redactor.scrub_untrusted_output(hist)
                )?;
            }
            if let Some(disks) = &seed.exact_disks_patch_file {
                writeln!(
                    w,
                    "Exact Disks:      {}",
                    redactor.scrub_untrusted_output(disks)
                )?;
            }
            if want_trace {
                writeln!(w, "\n=== Cluster Fault & Operation Timeline ===")?;
                for (idx, sf) in seed.fault_schedule.faults.iter().enumerate() {
                    writeln!(
                        w,
                        "  [FAULT #{idx:<2}] trigger={} -> action={}",
                        scrub_dbg(format!("{:?}", sf.trigger)),
                        scrub_dbg(format!("{:?}", sf.action))
                    )?;
                }
                // For cluster_seed, prefer explicit `--trace=<PATH>`, otherwise `recorded_history_file`
                // (propagating confinement errors), falling back to sibling `trace.jsonl`.
                let hist_path = if is_explicit_trace {
                    resolved_trace.clone()
                } else if let Some(rel) = seed.recorded_history_file.as_deref() {
                    let confined = resolve_confined_rel_path(seed_dir, rel)?;
                    if confined.is_file() {
                        Some(confined)
                    } else {
                        resolved_trace.clone()
                    }
                } else {
                    resolved_trace.clone()
                };
                if let Some(hp) = hist_path {
                    let f = fs::File::open(&hp)
                        .with_context(|| format!("failed reading {}", hp.display()))?;
                    let mut reader = std::io::BufReader::new(f);
                    let mut ops: Vec<HistoryOp> = Vec::new();
                    let mut raw_fallback_lines: Vec<String> = Vec::new();
                    let mut more_ops = false;
                    let mut buf = Vec::new();
                    loop {
                        buf.clear();
                        let n = reader
                            .read_until(b'\n', &mut buf)
                            .with_context(|| format!("failed reading {}", hp.display()))?;
                        if n == 0 {
                            break;
                        }
                        let line_s = String::from_utf8_lossy(
                            &buf[..buf.len().min(MAX_INSPECT_TRACE_LINE_BYTES)],
                        );
                        let trimmed = line_s.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(op) = serde_json::from_str::<HistoryOp>(trimmed) {
                            if ops.len() < 200 {
                                ops.push(op);
                            } else {
                                more_ops = true;
                                break;
                            }
                        } else if raw_fallback_lines.len() < MAX_INSPECT_TRACE_LINES {
                            raw_fallback_lines.push(trimmed.to_string());
                        }
                    }
                    if !ops.is_empty() {
                        let witness: BTreeSet<u64> = seed
                            .expected_failure
                            .witness_op_ids
                            .iter()
                            .copied()
                            .collect();
                        writeln!(
                            w,
                            "\n  Recorded Cluster History ({}{} ops from {}):",
                            ops.len(),
                            if more_ops { "+" } else { "" },
                            hp.display()
                        )?;
                        for op in &ops {
                            let mark = if witness.contains(&op.op_id) {
                                " *WITNESS*"
                            } else {
                                ""
                            };
                            writeln!(
                                w,
                                "    [OP #{:<3}] c={} n={} [{}, {}] {} -> {}{mark}",
                                op.op_id,
                                op.client_id,
                                op.target_node,
                                op.invoke_ns,
                                op.return_ns,
                                scrub_dbg(format!("{:?}", op.op)),
                                scrub_dbg(format!("{:?}", op.outcome))
                            )?;
                        }
                        if more_ops {
                            writeln!(w, "    ... (additional ops beyond 200 omitted)")?;
                        }
                    } else if !raw_fallback_lines.is_empty() {
                        writeln!(
                            w,
                            "\n=== Chronological Trace Timeline ({}) ===",
                            hp.display()
                        )?;
                        for ln in &raw_fallback_lines {
                            let safe = truncate_preview(&redactor.scrub_untrusted_output(ln), 200);
                            writeln!(w, "  [EVENT ] {safe}")?;
                        }
                    }
                }
            }
            return Ok(());
        }
        Some("cluster_byo_seed") => {
            let seed: ClusterByoSeed = serde_json::from_value(val)?;
            if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version) {
                bail!(
                    "unsupported cluster_byo_seed schema_version {} (supported {}..={})",
                    seed.schema_version,
                    MIN_SUPPORTED_SCHEMA_VERSION,
                    SCHEMA_VERSION
                );
            }
            let node_summary: Vec<String> = seed
                .nodes
                .iter()
                .map(|n| {
                    format!(
                        "{} (id={}, ip=10.77.0.{})",
                        redactor.scrub_untrusted_output(&n.name),
                        n.id,
                        n.id
                    )
                })
                .collect();
            writeln!(
                w,
                "=== Nemesis Cluster BYO Seed ({size_bytes} bytes, schema v{}) ===",
                seed.schema_version
            )?;
            writeln!(
                w,
                "Cluster:          {} (client={}, accel={:?}, fs={:?})",
                redactor.scrub_untrusted_output(&seed.name),
                seed.client_node,
                seed.accel,
                seed.fs_type
            )?;
            writeln!(w, "Nodes ({}):       {}", seed.nodes.len(), node_summary.join(", "))?;
            if let Some(byo) = &seed.byo {
                writeln!(
                    w,
                    "BYO Workload:     workload={} verify={}",
                    scrub_dbg(format!("{:?}", byo.workload_cmd)),
                    scrub_dbg(format!("{:?}", byo.verify_cmd))
                )?;
            } else if let Some(fuzz) = &seed.fuzz {
                writeln!(
                    w,
                    "Fuzz Workload:    driver={} ops={} concurrency={} key_space={} history_ops={}",
                    redactor.scrub_untrusted_output(&fuzz.driver),
                    fuzz.ops,
                    fuzz.concurrency,
                    fuzz.key_space,
                    seed.fuzz_history.len()
                )?;
            }
            writeln!(
                w,
                "Fault Schedule:   net_seed={} faults={}",
                seed.fault_schedule.net_seed,
                seed.fault_schedule.faults.len()
            )?;
            writeln!(
                w,
                "Expected Failure: {:?} (digest={})",
                seed.expected_failure.violation_kinds, seed.expected_failure.digest_sha256
            )?;
            writeln!(
                w,
                "Summary:          receipts={} ambiguous={} fuzz_ops={}/{} markers={} faults_executed={} wall={}ms",
                seed.summary.receipts_captured,
                seed.summary.ambiguous_captured,
                seed.summary.fuzz_ops_committed,
                seed.summary.fuzz_ops_executed,
                seed.summary.markers_seen,
                seed.summary.faults_executed,
                seed.summary.total_wall_ms
            )?;
            writeln!(w, "Base Disk SHA:    {}", seed.base_disk_sha256)?;
            if let Some(disks) = &seed.exact_disks_patch_file {
                writeln!(
                    w,
                    "Exact Disks:      {}",
                    redactor.scrub_untrusted_output(disks)
                )?;
            }
            if !seed.needs_env.is_empty() {
                writeln!(w, "Needs Env:        {:?}", seed.needs_env)?;
            }
            if want_trace {
                writeln!(w, "\n=== Cluster BYO Fault & Receipt Timeline ===")?;
                for n in &seed.nodes {
                    writeln!(
                        w,
                        "  [NODE #{:<2}] name={} ip=10.77.0.{} port={:?} monotonic_offset_ms={:?}",
                        n.id,
                        redactor.scrub_untrusted_output(&n.name),
                        n.id,
                        n.port,
                        n.monotonic_offset_ms
                    )?;
                }
                for (idx, sf) in seed.fault_schedule.faults.iter().enumerate() {
                    writeln!(
                        w,
                        "  [FAULT #{idx:<2}] trigger={} -> action={}",
                        scrub_dbg(format!("{:?}", sf.trigger)),
                        scrub_dbg(format!("{:?}", sf.action))
                    )?;
                }
                if !seed.exact_disk_byo_receipts.is_empty()
                    || !seed.exact_disk_byo_ambiguous.is_empty()
                {
                    writeln!(
                        w,
                        "  Recorded BYO Receipts ({} committed, {} ambiguous):",
                        seed.exact_disk_byo_receipts.len(),
                        seed.exact_disk_byo_ambiguous.len()
                    )?;
                    for r in &seed.exact_disk_byo_receipts {
                        writeln!(
                            w,
                            "    [RCPT #{:<2}] id={} trace=[{}..={}]",
                            r.op_ordinal,
                            redactor.scrub_untrusted_output(&r.id),
                            r.trace_before,
                            r.trace_seq
                        )?;
                    }
                    for a in &seed.exact_disk_byo_ambiguous {
                        writeln!(
                            w,
                            "    [AMBG #{:<2}] id={} trace=[{}..={}]",
                            a.op_ordinal,
                            redactor.scrub_untrusted_output(&a.id),
                            a.trace_before,
                            a.trace_seq
                        )?;
                    }
                }
                if !seed.fuzz_history.is_empty() {
                    let witness_set: BTreeSet<u64> = seed
                        .expected_failure
                        .witness_op_ids
                        .iter()
                        .copied()
                        .collect();
                    let shown = seed.fuzz_history.len().min(200);
                    writeln!(
                        w,
                        "  Recorded Fuzz History ({} ops; showing {}):",
                        seed.fuzz_history.len(),
                        shown
                    )?;
                    for h in seed.fuzz_history.iter().take(shown) {
                        let tag = if witness_set.contains(&h.op_id) {
                            " *WITNESS*"
                        } else {
                            ""
                        };
                        writeln!(
                            w,
                            "    [OP #{:<4}] c={} n={} [{:>10}..={:>10}] {} => {}{}",
                            h.op_id,
                            h.client_id,
                            h.target_node,
                            h.invoke_ns,
                            h.return_ns,
                            scrub_dbg(format!("{:?}", h.op)),
                            scrub_dbg(format!("{:?}", h.outcome)),
                            tag
                        )?;
                    }
                    if seed.fuzz_history.len() > shown {
                        writeln!(
                            w,
                            "    ... ({} additional ops omitted)",
                            seed.fuzz_history.len() - shown
                        )?;
                    }
                }
                if let Some(tf) = resolved_trace.as_deref() {
                    print_generic_trace_jsonl(w, tf, &redactor)?;
                }
            }
            return Ok(());
        }
        Some(other) => {
            bail!(
                "unsupported seed kind {:?} in {}",
                redactor.scrub_untrusted_output(other),
                seed_file.display()
            );
        }
        None => {}
    }

    let seed: BugSeed = serde_json::from_value(val)?;
    seed.validate()?;

    writeln!(
        w,
        "=== Nemesis Bug Seed ({size_bytes} bytes, schema v{}) ===",
        seed.schema_version
    )?;
    writeln!(w, "Target:           {}", scrub_dbg(format!("{:?}", seed.target)))?;
    writeln!(
        w,
        "Workload:         seed={} ops={} crash_after={} value_bytes={} writeback={}",
        seed.workload.workload_seed,
        seed.workload.total_ops,
        seed.workload.crash_after_op,
        seed.workload.value_bytes,
        seed.workload.trigger_writeback
    )?;
    writeln!(
        w,
        "Acknowledged:     total={} (workload_ops={}, in_flight_op={:?}, bootstrap_completed={})",
        seed.acknowledged_count, seed.acked_op_count, seed.in_flight_op, seed.bootstrap_completed
    )?;
    writeln!(
        w,
        "Crash:            seed={} accel={:?} fs={:?} freeze_before_flush={:?}",
        seed.crash.seed, seed.crash.accel, seed.crash.fs_type, seed.crash.freeze_before_flush
    )?;
    writeln!(w, "Crash Policy:     {:?}", seed.crash.policy)?;
    if let Some(ms) = seed.crash.clock_step_ms {
        writeln!(w, "Clock Step:       {ms:+}ms")?;
    }
    if let Some(ms) = seed.crash.vm_pause_ms {
        writeln!(w, "VM Pause:         {ms}ms")?;
    }
    if let Some(fs) = &seed.crash.fault_schedule {
        writeln!(
            w,
            "Fault Schedule:   fail_read_at={:?} fail_write_at={:?} fail_flush_at={:?} error={:?} sticky={} rules={}",
            fs.fail_read_at, fs.fail_write_at, fs.fail_flush_at, fs.error, fs.sticky, fs.rules.len()
        )?;
    }
    if let Some(op) = seed.crash.fill_disk_after_op {
        writeln!(
            w,
            "FillDisk ENOSPC:  after_op={op} leave_bytes={} release_before_crash={}",
            seed.crash.fill_disk_leave_bytes.unwrap_or(4096),
            seed.crash.release_disk_before_crash
        )?;
    }
    if let Some(nc) = &seed.crash.nested_crash {
        writeln!(
            w,
            "Nested Crash #2:  recovery_flush={} seed={} run_ckpt={} policy={:?}",
            nc.recovery_flush, nc.seed, nc.run_recovery_checkpoint, nc.policy
        )?;
    }
    writeln!(
        w,
        "Violations:       {:?} (missing={} mismatched={} integrity_ok={} mount_ok={})",
        seed.expected_failure.violation_kinds,
        seed.expected_failure.missing_key_count,
        seed.expected_failure.mismatched_key_count,
        seed.expected_failure.integrity_ok,
        seed.expected_failure.mount_ok
    )?;
    writeln!(w, "Failure Digest:   {}", seed.expected_failure.digest_sha256)?;
    writeln!(
        w,
        "NBD Summary:      writes={} fua={} flushes={} faults_injected={} volatile_total={} kept={} dropped={} torn={}",
        seed.nbd_summary.writes,
        seed.nbd_summary.fua_writes,
        seed.nbd_summary.flushes,
        seed.nbd_summary.faults_injected,
        seed.nbd_summary.volatile_ops_total,
        seed.nbd_summary.volatile_ops_kept,
        seed.nbd_summary.volatile_ops_dropped,
        seed.nbd_summary.volatile_ops_torn
    )?;
    writeln!(w, "Base Disk SHA:    {}", seed.nbd_summary.base_disk_sha256)?;
    writeln!(w, "Post-Crash SHA:   {}", seed.nbd_summary.post_crash_disk_sha256)?;
    if let Some(cow) = &seed.exact_disk_patch_file {
        writeln!(
            w,
            "Exact Disk Patch: {}",
            redactor.scrub_untrusted_output(cow)
        )?;
    }
    if !seed.highlighted_decisions.is_empty() {
        writeln!(w, "Highlighted Faulted Volatile Writes:")?;
        for d in &seed.highlighted_decisions {
            writeln!(
                w,
                "  op_seq={:<4} epoch={:<3} off=0x{:08x} len={:<6} ({} sectors) -> {:?}",
                d.op_seq, d.flush_epoch, d.offset, d.len, d.total_sectors, d.action
            )?;
        }
    }

    if let Some(tf) = resolved_trace.as_deref() {
        writeln!(w, "\n=== Chronological NBD Barrier Timeline ({}) ===", tf.display())?;
        let f = fs::File::open(tf)
            .with_context(|| format!("failed reading trace file {}", tf.display()))?;
        let mut reader = std::io::BufReader::new(f);
        let mut flush_count = 0u64;
        let mut ops_since_flush = 0u64;
        let mut bytes_since_flush = 0u64;
        let mut shown = 0usize;
        let mut truncated_more = false;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .with_context(|| format!("failed reading trace file {}", tf.display()))?;
            if n == 0 {
                break;
            }
            let line_s =
                String::from_utf8_lossy(&buf[..buf.len().min(MAX_INSPECT_TRACE_LINE_BYTES)]);
            let trimmed = line_s.trim();
            if trimmed.is_empty() {
                continue;
            }
            if shown >= MAX_INSPECT_TRACE_LINES {
                truncated_more = true;
                break;
            }
            let Ok(rec) = serde_json::from_str::<TraceRecord>(trimmed) else {
                writeln!(
                    w,
                    "  [RAW     ] {}",
                    truncate_preview(&redactor.scrub_untrusted_output(trimmed), 200)
                )?;
                shown += 1;
                continue;
            };
            match rec {
                TraceRecord::TargetReady {
                    bootstrap_completed,
                    nbd_flush_epoch,
                    ..
                } => {
                    writeln!(
                        w,
                        "  [READY   ] bootstrap_completed={bootstrap_completed} flush_epoch={nbd_flush_epoch}"
                    )?;
                    shown += 1;
                }
                TraceRecord::WorkloadAck {
                    op_index,
                    key,
                    nbd_flush_epoch,
                    nbd_pending_volatile,
                    ..
                } => {
                    writeln!(
                        w,
                        "  [ACK #{op_index:<3}] key={} flush_epoch={nbd_flush_epoch} pending_volatile={nbd_pending_volatile}",
                        redactor.scrub_untrusted_output(&key)
                    )?;
                    shown += 1;
                }
                TraceRecord::Writeback {
                    files_flushed,
                    nbd_pending_volatile,
                    ..
                } => {
                    writeln!(
                        w,
                        "  [WRBACK  ] files={files_flushed} pending_volatile={nbd_pending_volatile}"
                    )?;
                    shown += 1;
                }
                TraceRecord::FillDisk {
                    after_op,
                    leave_bytes,
                    allocated_bytes,
                    avail_bytes,
                    ..
                } => {
                    writeln!(
                        w,
                        "  [FILLDISK] after_op={after_op} leave={leave_bytes}B allocated={allocated_bytes}B avail={avail_bytes}B"
                    )?;
                    shown += 1;
                }
                TraceRecord::ReleaseDisk { avail_bytes, .. } => {
                    writeln!(w, "  [RELDISK ] avail={avail_bytes}B")?;
                    shown += 1;
                }
                TraceRecord::OpMarker {
                    marker_id,
                    op_index,
                    quiesced,
                } => {
                    writeln!(
                        w,
                        "  [MARKER  ] id={} op_index={op_index:?} quiesced={quiesced}",
                        redactor.scrub_untrusted_output(&marker_id)
                    )?;
                    shown += 1;
                }
                TraceRecord::FiemapForensics {
                    fs_type,
                    quirk_detected,
                    detail,
                } => {
                    writeln!(
                        w,
                        "  [FIEMAP  ] fs={fs_type:?} quirk={quirk_detected} detail={}",
                        redactor.scrub_untrusted_output(&detail)
                    )?;
                    shown += 1;
                }
                TraceRecord::NbdEvent { event } => match event.kind {
                    NbdEventKind::Write { len, fua, .. } => {
                        ops_since_flush += 1;
                        bytes_since_flush += len as u64;
                        if fua {
                            writeln!(w, "  [NBD FUA ] write len={len}")?;
                            shown += 1;
                        }
                    }
                    NbdEventKind::WriteZeroes { len, fua, .. } => {
                        ops_since_flush += 1;
                        bytes_since_flush += len as u64;
                        writeln!(w, "  [NBD ZERO] len={len} fua={fua}")?;
                        shown += 1;
                    }
                    NbdEventKind::Trim { len, fua, .. } => {
                        ops_since_flush += 1;
                        writeln!(w, "  [NBD TRIM] len={len} fua={fua}")?;
                        shown += 1;
                    }
                    NbdEventKind::Flush {
                        flush_epoch,
                        committed_ops,
                        committed_sectors,
                    } => {
                        flush_count += 1;
                        writeln!(
                            w,
                            "  [FLUSH #{flush_epoch:<2}] committed_ops={committed_ops} sectors={committed_sectors} (since_prev: {ops_since_flush} ops, {bytes_since_flush} B)"
                        )?;
                        ops_since_flush = 0;
                        bytes_since_flush = 0;
                        shown += 1;
                    }
                    NbdEventKind::Read { .. } => {}
                    NbdEventKind::OpMarker {
                        marker_id,
                        op_index,
                        quiesced,
                    } => {
                        writeln!(
                            w,
                            "  [NBD MRK ] id={} op_index={op_index:?} quiesced={quiesced}",
                            redactor.scrub_untrusted_output(&marker_id)
                        )?;
                        shown += 1;
                    }
                    NbdEventKind::FaultInjected {
                        cmd,
                        offset,
                        len,
                        error_code,
                        sticky,
                        rule_index,
                        label,
                        marker_id,
                    } => {
                        writeln!(
                            w,
                            "  [NBD FAULT] cmd={cmd} off=0x{offset:08x} len={len} errno={error_code} sticky={sticky} rule={rule_index:?} label={} marker={}",
                            scrub_dbg(format!("{label:?}")),
                            scrub_dbg(format!("{marker_id:?}"))
                        )?;
                        shown += 1;
                    }
                    NbdEventKind::FaultDelayed {
                        cmd,
                        offset,
                        len,
                        delay_ms,
                        kind,
                        rule_index,
                        label,
                        marker_id,
                    } => {
                        writeln!(
                            w,
                            "  [NBD DELAY] kind={kind} cmd={cmd} off=0x{offset:08x} len={len} delay_ms={delay_ms} rule={rule_index:?} label={} marker={}",
                            scrub_dbg(format!("{label:?}")),
                            scrub_dbg(format!("{marker_id:?}"))
                        )?;
                        shown += 1;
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
                        writeln!(
                            w,
                            "  [UNFLUSH ] trailing_ops={ops_since_flush} trailing_bytes={bytes_since_flush} B"
                        )?;
                    }
                    writeln!(
                        w,
                        "  [POWERCUT] acked_ops={acked_ops} barrier_cut={frozen_by_barrier} unflushed={volatile_ops_total} dropped={volatile_ops_dropped} torn={volatile_ops_torn} total_flushes={flush_count}"
                    )?;
                    shown += 1;
                }
                TraceRecord::NestedPowerCut {
                    recovery_flush_target,
                    frozen_by_barrier,
                    volatile_ops_total,
                    volatile_ops_dropped,
                    volatile_ops_torn,
                    ..
                } => {
                    writeln!(
                        w,
                        "  [NESTED#2] recovery_flush={recovery_flush_target} barrier_cut={frozen_by_barrier} unflushed={volatile_ops_total} dropped={volatile_ops_dropped} torn={volatile_ops_torn}"
                    )?;
                    shown += 1;
                }
                TraceRecord::OracleResult {
                    passed,
                    acknowledged_count,
                    recovered_count,
                    missing_keys,
                    integrity_output,
                    ..
                } => {
                    writeln!(
                        w,
                        "  [ORACLE  ] passed={passed} ack={acknowledged_count} recovered={recovered_count} missing={} integrity={}",
                        missing_keys.len(),
                        scrub_dbg(format!("{integrity_output:?}"))
                    )?;
                    shown += 1;
                }
                TraceRecord::Header { schema_version, .. } => {
                    if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema_version) {
                        bail!(
                            "unsupported trace.jsonl schema_version {schema_version} (supported {MIN_SUPPORTED_SCHEMA_VERSION}..={SCHEMA_VERSION})"
                        );
                    }
                }
            }
        }
        if truncated_more {
            writeln!(
                w,
                "  ... (additional trace records beyond {MAX_INSPECT_TRACE_LINES} omitted)"
            )?;
        }
    } else if want_trace {
        writeln!(
            w,
            "\n(no sibling trace.jsonl found alongside {}; pass --trace=<PATH> to inspect an explicit trace file)",
            seed_file.display()
        )?;
    }
    Ok(())
}

const MAX_REMOTE_SEED_BYTES: u64 = 1024 * 1024; // 1 MiB (real Nemesis seeds are <5 KB)
const MAX_REMOTE_SIDECAR_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB cap for .cow.json / history

fn is_safe_single_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_loopback_authority(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

/// Strictly parse a remote seed URL into `(scheme, parent_url, safe_filename, is_https)`,
/// enforcing `https://` (or loopback-only `http://127.0.0.1` / `localhost` / `[::1]`) and
/// deriving `parent_url` strictly within the path component so host-only URLs can never split
/// inside `scheme://` to trigger arbitrary-host SSRF.
fn parse_seed_url_parent_and_name(raw: &str) -> Result<(String, String, bool)> {
    let clean_url = raw
        .split('#')
        .next()
        .unwrap_or(raw)
        .split('?')
        .next()
        .unwrap_or(raw);
    let (scheme, after_scheme, is_https) = if let Some(rest) = clean_url.strip_prefix("https://") {
        ("https://", rest, true)
    } else if let Some(rest) = clean_url.strip_prefix("http://") {
        ("http://", rest, false)
    } else {
        bail!("unsupported remote seed scheme (expected https://)");
    };
    let (authority, path_rest) = match after_scheme.split_once('/') {
        Some((a, p)) => (a, p),
        None => (after_scheme, ""),
    };
    anyhow::ensure!(
        !authority.is_empty() && !authority.contains('@') && !authority.contains(char::is_whitespace),
        "invalid remote seed URL authority"
    );
    if !is_https && !is_loopback_authority(authority) {
        bail!(
            "refusing insecure plaintext http:// seed URL (only https:// or local loopback http://127.0.0.1 is allowed)"
        );
    }
    let parent_url = match path_rest.rsplit_once('/') {
        Some((dir_part, _)) if !dir_part.is_empty() => format!("{scheme}{authority}/{dir_part}"),
        _ => format!("{scheme}{authority}"),
    };
    let raw_name = path_rest.rsplit('/').next().unwrap_or("");
    let sanitized: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_name = if is_safe_single_filename(&sanitized) {
        sanitized
    } else {
        "remote.seed".to_string()
    };
    Ok((parent_url, safe_name, is_https))
}

fn strip_url_query_for_log(raw: &str) -> &str {
    raw.split('#')
        .next()
        .unwrap_or(raw)
        .split('?')
        .next()
        .unwrap_or(raw)
}

/// Download a remote URL into `dest` atomically with strict `curl` hardening (`--globoff`,
/// protocol/redirect pinning, `--max-redirs`, `--`) and a streaming byte cap (`max_bytes`)
/// enforced on piped stdout so chunked transfer-encoding responses can never fill disk or OOM.
fn fetch_url_capped_atomic(url: &str, dest: &Path, is_https: bool, max_bytes: u64) -> Result<()> {
    use std::io::Read as _;
    use std::process::Stdio;
    let proto = if is_https { "=https" } else { "=http" };
    // Never follow HTTP redirects on loopback plaintext `http://` URLs so a local endpoint cannot
    // 302-redirect curl to a non-loopback plaintext host (e.g. cloud metadata 169.254.169.254).
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        if is_https { "-fsSLg" } else { "-fsSg" },
        "--proto",
        proto,
        "--proto-redir",
        proto,
        "--max-redirs",
        if is_https { "5" } else { "0" },
        "--connect-timeout",
        "10",
        "--max-time",
        "30",
        "--max-filesize",
        &max_bytes.to_string(),
        "--",
    ]);
    let mut child = cmd
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning `curl` to download remote seed URL")?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("curl stdout pipe unavailable"))?;
    let mut buf = Vec::new();
    let read_res = stdout
        .by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf);
    if buf.len() as u64 > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        bail!(
            "remote download from {} exceeded maximum allowed size ({} bytes)",
            strip_url_query_for_log(url),
            max_bytes
        );
    }
    let output = child.wait_with_output()?;
    read_res?;
    if !output.status.success() {
        bail!(
            "failed downloading {} (curl exited {})",
            strip_url_query_for_log(url),
            output.status
        );
    }

    let tmp_name = format!(
        ".{}.tmp.{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("dl"),
        std::process::id()
    );
    let tmp_path = dest.with_file_name(tmp_name);
    fs::write(&tmp_path, &buf)?;
    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

/// Resolve a local seed path OR fetch a validated `https://` (or loopback `http://`) `.seed` URL
/// (plus optional sibling `.cow.json` / cluster history sidecar) into `<cache_dir>/downloads/`
/// for 1-command URL replay/inspect.
fn resolve_seed_arg_or_url(
    raw: &str,
    cache_dir: &Path,
    require_sidecar: bool,
    require_history: bool,
) -> Result<PathBuf> {
    if !(raw.starts_with("https://") || raw.starts_with("http://")) {
        return Ok(PathBuf::from(raw));
    }
    let (parent_url, safe_name, is_https) = parse_seed_url_parent_and_name(raw)?;
    let dl_dir = cache_dir.join("downloads");
    fs::create_dir_all(&dl_dir)?;
    let url_hash = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(raw.as_bytes());
        let mut hx = String::with_capacity(32);
        for b in &d[..16] {
            use std::fmt::Write as _;
            let _ = write!(&mut hx, "{b:02x}");
        }
        hx
    };
    let sub_dir = dl_dir.join(&url_hash);
    fs::create_dir_all(&sub_dir)?;
    let local_seed = sub_dir.join(&safe_name);
    fetch_url_capped_atomic(raw, &local_seed, is_https, MAX_REMOTE_SEED_BYTES)?;

    // If the downloaded seed references sibling sidecars (single-node/HTTP `.cow.json`,
    // cluster `exact_disks_patch_file`, or `recorded_history_file`), fetch them cleanly!
    if let Ok(text) = fs::read_to_string(&local_seed) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            let sidecar_specs: [(&str, bool); 3] = [
                ("exact_disk_patch_file", require_sidecar),
                ("exact_disks_patch_file", require_sidecar),
                ("recorded_history_file", require_history),
            ];
            for (field, is_required) in sidecar_specs {
                let Some(raw_rel) = val.get(field).and_then(|v| v.as_str()) else {
                    continue;
                };
                if !is_safe_single_filename(raw_rel) || raw_rel == safe_name {
                    if is_required {
                        bail!(
                            "remote seed contains unsafe or invalid `{field}` sidecar filename: {raw_rel:?}"
                        );
                    }
                    continue;
                }
                let sidecar_url = format!("{parent_url}/{raw_rel}");
                let local_sidecar = sub_dir.join(raw_rel);
                match fetch_url_capped_atomic(
                    &sidecar_url,
                    &local_sidecar,
                    is_https,
                    MAX_REMOTE_SIDECAR_BYTES,
                ) {
                    Ok(()) => {}
                    Err(e) if is_required => {
                        let _ = fs::remove_file(&local_sidecar);
                        return Err(e.context(format!(
                            "failed downloading required `{field}` sidecar from {}",
                            strip_url_query_for_log(&sidecar_url)
                        )));
                    }
                    Err(_) => {
                        let _ = fs::remove_file(&local_sidecar);
                    }
                }
            }
        }
    }
    Ok(local_seed)
}

fn quote_shell_arg_if_needed(s: &str) -> String {
    if s.chars().any(char::is_whitespace) {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

fn render_report_out_if_requested(
    report_out: Option<&Path>,
    work_out: &Path,
    verdict: Option<&TrialVerdict>,
    redactor: &Redactor,
) -> Result<()> {
    let Some(rpath) = report_out else {
        return Ok(());
    };
    if let Some(tv) = verdict {
        let _ = write_verdict_json_atomic(&work_out.join("verdict.json"), tv, redactor);
    }
    let html_in = nemesis_oracle::load_report_input_from_dir(work_out, redactor)?;
    nemesis_oracle::write_html_report_atomic(rpath, &html_in, redactor)?;
    Ok(())
}

async fn run_cli(cli: Cli) -> Result<ExitCode> {
    let cache_dir = cli.cache_dir.unwrap_or_else(resolve_default_cache_dir);
    let check_out = cli.check_out;
    let assets = GuestAssets::from_cache_dir(&cache_dir);
    let default_redactor = Redactor::default();

    match cli.command {
        Commands::Demo {
            fs,
            accel,
            out,
            json,
        } => {
            let demo_start = std::time::Instant::now();
            let fs_type: FsType = fs.into();
            let vm_accel: VmAccel = accel.into();
            assets.validate()?;
            // Check QEMU before creating `--out` so missing QEMU gives an actionable message
            // instead of leaving behind an empty output directory.
            if std::process::Command::new("qemu-system-x86_64")
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_err()
            {
                bail!(
                    "`qemu-system-x86_64` not found on PATH — install QEMU first (e.g. `sudo apt-get install -y qemu-system-x86`) and verify with `nemesis doctor`"
                );
            }
            let base_disk = load_base_disk_for_fs(&assets, fs_type)?;
            fs::create_dir_all(&out)
                .with_context(|| format!("failed creating demo output dir {}", out.display()))?;
            for stale in [
                "bug.seed",
                "bug.seed.cow.json",
                "diff.json",
                "trace.jsonl",
                "verdict.json",
                "check.md",
                "multiverse.json",
                "properties.json",
                "report.html",
                "demo-report.html",
            ] {
                let _ = fs::remove_file(out.join(stale));
            }

            let seed_path = out.join("bug.seed");
            let cow_path = out.join("bug.seed.cow.json");
            let trace_path = out.join("trace.jsonl");
            let report_path = out.join("report.html");

            let demo_wl = WorkloadSpec {
                workload_seed: 2026,
                total_ops: 8,
                crash_after_op: 6,
                value_bytes: 256,
                trigger_writeback: true,
            };
            let demo_crash = CrashSpec {
                seed: 2026,
                policy: CrashPolicy::DropAllUnflushed,
                accel: vm_accel,
                freeze_before_flush: None,
                fault_schedule: None,
                nested_crash: None,
                fill_disk_after_op: None,
                fill_disk_leave_bytes: None,
                release_disk_before_crash: false,
                fs_type,
                continue_after_fault: false,
                clock_step_ms: None,
                vm_pause_ms: None,
            };

            // Step 1: Catch a real power-cut data-loss bug on built-in non-fsync KV target.
            if !json {
                println!(
                    "=== Nemesis 5-Second Live MicroVM Demo (accel={vm_accel:?}, fs={}) ===",
                    fs_type.as_str()
                );
                println!("1/4 Catching real power-cut data loss on un-fsynced KV store...");
            }
            let buggy_trial = run_trial(
                &assets,
                &base_disk,
                TargetSpec::Kv {
                    mode: KvSyncMode::NaiveNoFsync,
                },
                demo_wl.clone(),
                demo_crash.clone(),
            )
            .await?;
            buggy_trial.write_trace_jsonl(&trace_path)?;
            if !buggy_trial.report.passed {
                buggy_trial.write_bug_seed(&seed_path, true)?;
            }
            anyhow::ensure!(
                !buggy_trial.report.passed && seed_path.is_file(),
                "demo expected built-in kv-naive target to lose acknowledged writes on power cut"
            );
            let lost_keys = buggy_trial
                .report
                .acknowledged_count
                .saturating_sub(buggy_trial.report.recovered_count);

            // Step 2: Bit-identical <1s exact-disk replay from the saved bug.seed + .cow.json.
            if !json {
                println!(
                    "    CAUGHT: {lost_keys}/{} acknowledged writes vanished after sudden power cut ({}ms)",
                    buggy_trial.report.acknowledged_count, buggy_trial.report.total_wall_ms
                );
                println!("2/4 Replaying exact crashed disk from {}...", seed_path.display());
            }
            let replay_out = replay_seed(
                &assets,
                &base_disk,
                &seed_path,
                ReplayMode::ExactDisk,
                Some(vm_accel),
            )
            .await?;
            anyhow::ensure!(
                replay_out.reproduced_failure
                    && replay_out.exact_violation_kinds_match
                    && replay_out.exact_digest_match
                    && !replay_out.inconclusive,
                "demo Step 2 exact-disk replay did not strictly match recorded failure (reproduced={}, kinds_match={}, digest_match={}, inconclusive={})",
                replay_out.reproduced_failure,
                replay_out.exact_violation_kinds_match,
                replay_out.exact_digest_match,
                replay_out.inconclusive
            );

            // Step 3: Prove the fsync-hardened target survives the exact same power cut.
            if !json {
                println!(
                    "    REPRODUCED bit-identically in {}ms (reproduced_failure={})",
                    replay_out.wall_ms, replay_out.reproduced_failure
                );
                println!("3/4 Proving fsync-hardened fix survives the exact same power cut...");
            }
            let fixed_trial = run_trial(
                &assets,
                &base_disk,
                TargetSpec::Kv {
                    mode: KvSyncMode::FullFsync,
                },
                demo_wl,
                demo_crash,
            )
            .await?;
            anyhow::ensure!(
                fixed_trial.report.passed,
                "demo expected built-in kv-full-fsync target to pass power-cut verification"
            );

            // Step 4: Save verdict.json (with populated ArtifactPaths for the Commands panel),
            // check.md, and offline interactive report.html.
            if let Some(mut tv) = buggy_trial.report.trial_verdict.clone() {
                let seed_str = seed_path.display().to_string();
                let seed_sha = compute_file_sha256(&seed_path).ok();
                tv.artifacts.bug_seed = Some(seed_str.clone());
                tv.artifacts.trace_jsonl = Some(trace_path.display().to_string());
                if cow_path.is_file() {
                    tv.artifacts.exact_disk_patch = Some(cow_path.display().to_string());
                }
                tv.artifacts.seed_sha256 = seed_sha.clone();
                tv.artifacts.repro_cmd = Some(format!(
                    "nemesis replay {} --exact-disk",
                    quote_shell_arg_if_needed(&seed_str)
                ));
                tv.artifacts.verify_fix_cmd = Some(match seed_sha {
                    Some(sha) => format!(
                        "nemesis verify-fix {} --target kv-full-fsync --expect-seed-sha256 {sha}",
                        quote_shell_arg_if_needed(&seed_str)
                    ),
                    None => format!(
                        "nemesis verify-fix {} --target kv-full-fsync",
                        quote_shell_arg_if_needed(&seed_str)
                    ),
                });
                write_verdict_json_atomic(&out.join("verdict.json"), &tv, &default_redactor)?;
                write_check_md_atomic(&out.join("check.md"), &tv, &default_redactor)?;
            }
            let mut demo_diff_written: Option<String> = None;
            if let Ok(diff_rep) = run_seed_diff(
                &assets,
                &base_disk,
                &seed_path,
                &DiffOptions {
                    accel_override: Some(vm_accel),
                    crashed_only: false,
                },
                &default_redactor,
            )
            .await
            {
                let dp = out.join("diff.json");
                if write_diff_json_atomic(&dp, &diff_rep, &default_redactor).is_ok() {
                    demo_diff_written = Some(dp.display().to_string());
                }
            }
            let html_input = nemesis_oracle::load_report_input_from_dir(&out, &default_redactor)?;
            nemesis_oracle::write_html_report_atomic(&report_path, &html_input, &default_redactor)?;
            if let Some(co) = check_out.as_deref() {
                if let Some(tv) = fixed_trial.report.trial_verdict.as_ref() {
                    emit_check_md_if_requested(Some(co), tv, &default_redactor)?;
                }
            }
            let total_ms = demo_start.elapsed().as_millis() as u64;
            if json {
                let payload = serde_json::json!({
                    "demo": "ok",
                    "accel": format!("{vm_accel:?}"),
                    "fs": fs_type.as_str(),
                    "buggy_acknowledged": buggy_trial.report.acknowledged_count,
                    "buggy_recovered": buggy_trial.report.recovered_count,
                    "buggy_lost": lost_keys,
                    "buggy_wall_ms": buggy_trial.report.total_wall_ms,
                    "replay_reproduced": replay_out.reproduced_failure,
                    "replay_wall_ms": replay_out.wall_ms,
                    "fixed_passed": fixed_trial.report.passed,
                    "fixed_recovered": fixed_trial.report.recovered_count,
                    "fixed_wall_ms": fixed_trial.report.total_wall_ms,
                    "bug_seed": seed_path.display().to_string(),
                    "diff_json": demo_diff_written,
                    "report_html": report_path.display().to_string(),
                    "total_wall_ms": total_ms,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                let seed_q = quote_shell_arg_if_needed(&seed_path.display().to_string());
                let rep_q = quote_shell_arg_if_needed(&report_path.display().to_string());
                println!(
                    "    VERIFIED FIX: {}/{} acknowledged writes survived reboot ({}ms)",
                    fixed_trial.report.recovered_count,
                    fixed_trial.report.acknowledged_count,
                    fixed_trial.report.total_wall_ms
                );
                println!("4/4 Rendered interactive HTML report -> {}", report_path.display());
                println!();
                println!("Demo finished in {:.2}s. Next steps:", (total_ms as f64) / 1000.0);
                println!("  Replay this bug anytime:  nemesis replay {seed_q} --exact-disk");
                println!("  Diff crashed disk:        nemesis diff {seed_q}");
                println!("  Open timeline report:     {rep_q}");
                println!("  Test your own repo:       nemesis init --container   (or --binary ./my-app)");
            }
            Ok(ExitCode::SUCCESS)
        }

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
            fs,
            freeze_before_flush,
            fail_write_at,
            fail_flush_at,
            fail_read_at,
            fault_rules,
            continue_after_fault,
            io_error,
            io_error_sticky,
            fill_disk_after_op,
            fill_disk_leave_bytes,
            release_disk_before_crash,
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
            if !nested_crash && nested_checkpoint {
                bail!("--nested-checkpoint requires --nested-crash");
            }
            if nested_crash && shrink {
                bail!("--shrink cannot be combined with --nested-crash (use --exact-disk replay on the saved bug.seed)");
            }
            if io_error_sticky
                && fail_write_at.is_none()
                && fail_flush_at.is_none()
                && fail_read_at.is_none()
            {
                bail!("--io-error-sticky requires --fail-write-at, --fail-flush-at, and/or --fail-read-at");
            }
            let effective_crash_after = crash_after.unwrap_or(ops);
            if let Some(fill_op) = fill_disk_after_op {
                if fill_op >= effective_crash_after {
                    bail!(
                        "--fill-disk-after-op ({fill_op}) must be < effective --crash-after ({effective_crash_after}) so at least one op executes under ENOSPC"
                    );
                }
            } else if release_disk_before_crash {
                bail!("--release-disk-before-crash requires --fill-disk-after-op");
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
            let fs_type: FsType = fs.into();
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = load_base_disk_for_fs(&assets, fs_type)?;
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
            let mut parsed_rules: Vec<NbdFaultRule> = Vec::with_capacity(fault_rules.len());
            for (i, raw_rule) in fault_rules.iter().enumerate() {
                let rule: NbdFaultRule = serde_json::from_str(raw_rule).with_context(|| {
                    format!("invalid JSON in --fault-rule #{}: {raw_rule:?}", i + 1)
                })?;
                parsed_rules.push(rule);
            }
            let fault_schedule = if fail_write_at.is_some()
                || fail_flush_at.is_some()
                || fail_read_at.is_some()
                || !parsed_rules.is_empty()
            {
                let err_kind: NbdErrKind = io_error.into();
                if err_kind == NbdErrKind::Enospc {
                    eprintln!(
                        "WARNING: --io-error enospc sends wire NBD_ENOSPC (28) over NBD, \
                         but QEMU virtio-blk-device maps all block errors to guest -EIO (VIRTIO_BLK_S_IOERR)."
                    );
                }
                let sched = NbdFaultSchedule {
                    fail_write_at,
                    fail_flush_at,
                    fail_read_at,
                    error: err_kind,
                    sticky: io_error_sticky,
                    rules: parsed_rules,
                };
                sched.validate()?;
                Some(sched)
            } else {
                None
            };
            let crash = CrashSpec {
                seed,
                policy: build_policy(policy, keep_prob, tear_prob, tear4k_pattern),
                accel: accel.into(),
                fs_type,
                freeze_before_flush,
                fault_schedule,
                nested_crash: nested_spec,
                fill_disk_after_op,
                fill_disk_leave_bytes: fill_disk_after_op.map(|_| fill_disk_leave_bytes),
                release_disk_before_crash,
                continue_after_fault,
                clock_step_ms: None,
                vm_pause_ms: None,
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

            if let Some(tv) = trial.report.trial_verdict.as_ref() {
                emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
            }

            let is_inconclusive = trial
                .report
                .trial_verdict
                .as_ref()
                .is_some_and(|tv| tv.is_inconclusive());
            if json {
                print_scrubbed_json(&trial.report, &default_redactor)?;
            } else {
                let r = &trial.report;
                let status = if r.passed {
                    "PASS"
                } else if is_inconclusive {
                    "INCONCLUSIVE"
                } else {
                    "BUG CAUGHT"
                };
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
                let faults_tag = if r.nbd_summary.faults_injected > 0 {
                    format!(" faults={}", r.nbd_summary.faults_injected)
                } else {
                    String::new()
                };
                println!(
                    "[{status}] target={} ack={}/{} recovered={} flushes={} volatile={} (dropped={} torn={}){faults_tag}{nested_tag} wall={}ms (boot1={}ms boot2={}ms)",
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
                if let Some(reason) = r
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.as_deref())
                {
                    println!(
                        "  INCONCLUSIVE REASON: {}",
                        default_redactor.scrub_untrusted_output(reason)
                    );
                }
                if !r.passed {
                    for v in &r.verdict.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            default_redactor.scrub_untrusted_output(&v.message)
                        );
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
            } else if is_inconclusive {
                ExitCode::from(3)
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
            fs,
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
            let fs_type: FsType = fs.into();
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = load_base_disk_for_fs(&assets, fs_type)?;
            let cfg = CampaignConfig {
                target: target_spec,
                accel: accel.into(),
                fs_type,
                num_seeds: seeds,
                base_seed,
                ops_per_trial: ops,
                value_bytes,
                trigger_writeback: !no_writeback,
                cow_branches_per_run: cow_branches,
                stop_on_first_failure: stop_on_fail,
                output_dir: out_dir,
            };

            let (summary, first_fail) = run_campaign(&assets, &base_disk, cfg).await?;
            if check_out.is_some() {
                let viols = first_fail
                    .as_ref()
                    .map(|f| f.report.verdict.violations.clone())
                    .unwrap_or_default();
                let (tv, _) = TrialVerdict::finalize(
                    summary.target.short_name(),
                    accel.into(),
                    fs_type,
                    summary.total_wall_ms,
                    Some("campaign".into()),
                    viols,
                    None,
                    CoverageProof {
                        ops_attempted: summary.total_acknowledged_ops,
                        ops_committed: summary.total_acknowledged_ops,
                        crash_states_evaluated: summary.total_seeds_tested,
                        crash_states_failed: summary.failed_seeds,
                        ..Default::default()
                    },
                    &CoverageRequirements {
                        require_crash_states_evaluated: true,
                        ..Default::default()
                    },
                    ArtifactPaths {
                        bug_seed: summary.first_bug_seed_path.clone(),
                        ..Default::default()
                    },
                    None,
                );
                emit_check_md_if_requested(check_out.as_deref(), &tv, &default_redactor)?;
            }
            if json {
                print_scrubbed_json(&summary, &default_redactor)?;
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
            fs,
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
            let fs_type: FsType = fs.into();
            if target_spec.is_duckdb() {
                assets.validate_duckdb()?;
            } else {
                assets.validate()?;
            }
            let base_disk = load_base_disk_for_fs(&assets, fs_type)?;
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
                fs_type,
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
            if let Some(tv) = summary.trial_verdict.as_ref() {
                emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
            }
            let is_inconclusive = summary
                .trial_verdict
                .as_ref()
                .is_some_and(|tv| tv.is_inconclusive());
            if json {
                print_scrubbed_json(&summary, &default_redactor)?;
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
                if let Some(reason) = summary
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.as_deref())
                {
                    println!(
                        "INCONCLUSIVE REASON: {}",
                        default_redactor.scrub_untrusted_output(reason)
                    );
                }
                if let Some(sp) = &summary.first_bug_seed_path {
                    println!("First bug seed saved: {sp}");
                }
            }

            Ok(if summary.failed_states > 0 {
                ExitCode::from(2)
            } else if is_inconclusive {
                ExitCode::from(3)
            } else {
                ExitCode::SUCCESS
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
            modes,
            live_budget_pct,
            continue_after_fault,
            torn_4k,
            accel,
            fs,
            stop_on_fail,
            no_writeback,
            out_dir,
            json,
        } => {
            if budget == 0 {
                bail!("--budget must be >= 1");
            }
            let enabled_modes = parse_search_modes(&modes)?;
            let fs_type: FsType = fs.into();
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
            let base_disk = load_base_disk_for_fs(&assets, fs_type)?;
            let cfg = GuidedSearchConfig {
                target: target_spec,
                accel: accel.into(),
                fs_type,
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
                enabled_modes,
                live_budget_pct,
                continue_after_fault,
                stop_on_first_failure: stop_on_fail,
                output_dir: out_dir,
            };
            let (report, _fail) = run_guided_search(&assets, &base_disk, cfg).await?;
            if let Some(tv) = report.trial_verdict.as_ref() {
                emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
            }
            let is_inconclusive = report
                .trial_verdict
                .as_ref()
                .is_some_and(|tv| tv.is_inconclusive());
            if json {
                print_scrubbed_json(&report, &default_redactor)?;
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
                if let Some(reason) = report
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.as_deref())
                {
                    println!(
                        "INCONCLUSIVE REASON: {}",
                        default_redactor.scrub_untrusted_output(reason)
                    );
                }
                if let Some(sp) = &report.first_bug_seed_path {
                    println!("First bug seed saved: {sp}");
                }
            }
            Ok(if report.failed_states > 0 {
                ExitCode::from(2)
            } else if is_inconclusive {
                ExitCode::from(3)
            } else {
                ExitCode::SUCCESS
            })
        }

        Commands::Replay {
            seed_file: seed_arg,
            exact_disk,
            check_history,
            retries,
            accel,
            binary,
            image,
            env_overrides,
            sidecars,
            json,
        } => {
            let seed_file =
                resolve_seed_arg_or_url(&seed_arg, &cache_dir, exact_disk, check_history)?;
            let parsed_env_overrides = parse_env_overrides(&env_overrides)?;
            let parsed_sidecar_overrides = parse_sidecar_overrides(&sidecars, &cache_dir)?;
            if binary.is_some() && image.is_some() {
                bail!("--binary and --image are mutually exclusive on `nemesis replay`");
            }
            if (binary.is_some() || image.is_some()) && exact_disk {
                bail!("--binary/--image verify-fix mode cannot be combined with --exact-disk (exact-disk replays the old crashed disk instead of testing your patched write path)");
            }
            if (binary.is_some()
                || image.is_some()
                || !parsed_env_overrides.is_empty()
                || !parsed_sidecar_overrides.is_empty())
                && check_history
            {
                bail!("--binary/--image/--env/--sidecar cannot be combined with --check-history");
            }
            if check_history {
                if exact_disk {
                    bail!("--check-history is an offline zero-VM check and cannot be combined with --exact-disk");
                }
                // Accept a raw `cluster-history.jsonl`, a `cluster_seed` (auto-resolving confined
                // `recorded_history_file`), OR a `cluster_byo_seed` with recorded `fuzz_history`!
                let seed_dir = seed_file
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let raw_history_file = read_file_capped(&seed_file, 16 * 1024 * 1024)?;
                let parsed_json_opt = serde_json::from_str::<serde_json::Value>(&raw_history_file).ok();
                let mut check_redactor = default_redactor.clone();
                let (verdict, extra_viols, history_label) = match parsed_json_opt {
                    Some(v)
                        if v.get("kind").and_then(|k| k.as_str()) == Some("cluster_byo_seed") =>
                    {
                        check_redactor =
                            nemesis_oracle::build_seed_redactor_from_value(&v, &default_redactor);
                        let cb_seed: ClusterByoSeed = serde_json::from_value(v)?;
                        if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION)
                            .contains(&cb_seed.schema_version)
                        {
                            bail!(
                                "unsupported cluster_byo_seed schema_version {} (supported {}..={})",
                                cb_seed.schema_version,
                                MIN_SUPPORTED_SCHEMA_VERSION,
                                SCHEMA_VERSION
                            );
                        }
                        cb_seed.verify_workload_integrity()?;
                        if cb_seed.fuzz_history.is_empty() {
                            bail!(
                                "cluster_byo_seed {} has no recorded `fuzz_history`; run live `nemesis replay {}` instead",
                                seed_file.display(),
                                seed_file.display()
                            );
                        }
                        if cb_seed.fuzz_history.len() > 100_000 {
                            bail!(
                                "cluster_byo_seed {} fuzz_history has {} ops (exceeds 100,000 cap)",
                                seed_file.display(),
                                cb_seed.fuzz_history.len()
                            );
                        }
                        let (lin_v, eval_viols, _budget) =
                            nemesis_oracle::evaluate_http_stateful_history(&cb_seed.fuzz_history);
                        let non_lin_viols: Vec<nemesis_oracle::Violation> = eval_viols
                            .into_iter()
                            .filter(|vv| {
                                vv.kind != nemesis_oracle::ViolationKind::LinearizabilityViolation
                            })
                            .collect();
                        (lin_v, non_lin_viols, seed_file.display().to_string())
                    }
                    Some(v)
                        if v.get("kind").and_then(|k| k.as_str()) == Some("cluster_seed") =>
                    {
                        let rel = v
                            .get("recorded_history_file")
                            .and_then(|f| f.as_str())
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "cluster.seed {} has no `recorded_history_file` field; pass the .jsonl file directly",
                                    seed_file.display()
                                )
                            })?;
                        let history_path = resolve_confined_rel_path(seed_dir, rel)?;
                        (
                            check_cluster_history_file(&history_path)?,
                            Vec::new(),
                            history_path.display().to_string(),
                        )
                    }
                    Some(v) if v.is_object() && v.get("schema_version").is_some() => {
                        bail!(
                            "--check-history expects a cluster_seed, cluster_byo_seed (with fuzz_history), or cluster-history.jsonl, not a single-node/HTTP seed ({})",
                            seed_file.display()
                        );
                    }
                    _ => (
                        check_cluster_history_file(&seed_file)?,
                        Vec::new(),
                        seed_file.display().to_string(),
                    ),
                };
                if check_out.is_some() {
                    let (mut viols, explicit_inc) = match &verdict {
                        nemesis_oracle::LinearizabilityVerdict::Linearizable { .. } => {
                            (Vec::new(), None)
                        }
                        nemesis_oracle::LinearizabilityVerdict::NonLinearizable { .. } => (
                            vec![nemesis_oracle::Violation {
                                kind: nemesis_oracle::ViolationKind::LinearizabilityViolation,
                                message: check_redactor
                                    .scrub_untrusted_output(&format!("{verdict:?}")),
                            }],
                            None,
                        ),
                        nemesis_oracle::LinearizabilityVerdict::BudgetExceeded { .. } => (
                            Vec::new(),
                            Some(
                                check_redactor.scrub_untrusted_output(&format!("{verdict:?}")),
                            ),
                        ),
                    };
                    for ev in &extra_viols {
                        viols.push(nemesis_oracle::Violation {
                            kind: ev.kind,
                            message: check_redactor.scrub_untrusted_output(&ev.message),
                        });
                    }
                    let (tv, _) = TrialVerdict::finalize(
                        history_label,
                        VmAccel::TcgIcount,
                        FsType::Ext4,
                        0,
                        Some("check_history".into()),
                        viols,
                        explicit_inc,
                        CoverageProof::default(),
                        &CoverageRequirements::default(),
                        ArtifactPaths::default(),
                        None,
                    );
                    emit_check_md_if_requested(check_out.as_deref(), &tv, &check_redactor)?;
                }
                if json {
                    if extra_viols.is_empty() {
                        print_scrubbed_json(&verdict, &check_redactor)?;
                    } else {
                        let out = serde_json::json!({
                            "linearizability": &verdict,
                            "value_integrity_violations": &extra_viols,
                        });
                        print_scrubbed_json(&out, &check_redactor)?;
                    }
                } else {
                    println!(
                        "[HISTORY CHECK] {}",
                        check_redactor.scrub_untrusted_output(&format!("{verdict:?}"))
                    );
                    for ev in &extra_viols {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            ev.kind,
                            check_redactor.scrub_untrusted_output(&ev.message)
                        );
                    }
                }
                if !extra_viols.is_empty() {
                    return Ok(ExitCode::from(2));
                }
                return Ok(match verdict {
                    nemesis_oracle::LinearizabilityVerdict::Linearizable { .. } => {
                        ExitCode::SUCCESS
                    }
                    nemesis_oracle::LinearizabilityVerdict::NonLinearizable { .. } => {
                        ExitCode::from(2)
                    }
                    nemesis_oracle::LinearizabilityVerdict::BudgetExceeded { .. } => {
                        ExitCode::from(3)
                    }
                });
            }

            let raw_seed = fs::read_to_string(&seed_file)
                .with_context(|| format!("failed to read seed {}", seed_file.display()))?;
            let kind_tag = serde_json::from_str::<serde_json::Value>(&raw_seed)
                .ok()
                .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(|s| s.to_string()));

            assets.validate()?;
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;

            if kind_tag.as_deref() == Some("cluster_byo_seed") {
                if binary.is_some() || image.is_some() || !parsed_sidecar_overrides.is_empty() {
                    bail!(
                        "--binary/--image/--sidecar are not supported on `nemesis replay` for cluster_byo_seed; use `nemesis verify-fix <cluster.seed> --config <nemesis.toml> [--binary ... | --image ...]` to test a patched build"
                    );
                }
                let mut replay_redactor = Redactor::new();
                replay_redactor.ingest_raw_cli_env(&env_overrides);
                if let Ok(seed_preview) = serde_json::from_str::<ClusterByoSeed>(&raw_seed) {
                    for n in &seed_preview.nodes {
                        replay_redactor.ingest_kv_map(&n.env);
                        replay_redactor.ingest_args(&n.args);
                        if let Some(rc) = &n.ready_cmd {
                            replay_redactor.ingest_args(rc);
                        }
                        for m in &n.mocks {
                            for r in &m.rules {
                                replay_redactor.ingest_kv_map(&r.headers);
                                replay_redactor.ingest_kv_map(&r.response_headers);
                                replay_redactor.ingest_kv_map(&r.json_match);
                            }
                        }
                    }
                    if let Some(byo) = &seed_preview.byo {
                        replay_redactor.ingest_kv_map(&byo.env);
                        replay_redactor.ingest_args(&byo.workload_cmd);
                        replay_redactor.ingest_args(&byo.verify_cmd);
                    }
                    if let Some(fuzz) = &seed_preview.fuzz {
                        replay_redactor.ingest_kv_map(&fuzz.headers);
                    }
                }
                let parsed_replay_env: BTreeMap<String, String> =
                    parse_env_overrides(&env_overrides)?.into_iter().collect();
                replay_redactor.ingest_kv_map(&parsed_replay_env);
                let mode = if exact_disk {
                    ClusterReplayMode::ExactDisks
                } else {
                    ClusterReplayMode::LiveEndToEnd
                };
                let res = replay_cluster_byo_seed(
                    &assets,
                    &Arc::new(base_disk),
                    &seed_file,
                    mode,
                    accel.to_override_for_http(),
                    retries,
                    &parsed_replay_env,
                )
                .await?;
                if let Some(tv) = res.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &replay_redactor)?;
                }
                if json {
                    print_scrubbed_json(&res, &replay_redactor)?;
                } else {
                    let tag = if res.inconclusive {
                        "INCONCLUSIVE"
                    } else if res.reproduced_failure && res.kinds_match {
                        "REPRODUCED"
                    } else {
                        "REPLAY MISMATCH"
                    };
                    println!(
                        "[{tag}] kind=cluster_byo_seed wall={}ms attempts={} kinds_match={} inconclusive={}",
                        res.wall_ms, res.attempts_run, res.kinds_match, res.inconclusive
                    );
                    if let Some(reason) = &res.inconclusive_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            replay_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    for v in &res.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            replay_redactor.scrub_untrusted_output(&v.message)
                        );
                    }
                }
                if res.inconclusive {
                    return Ok(ExitCode::from(3));
                }
                if !res.reproduced_failure || !res.kinds_match {
                    bail!("cluster BYO replay did not reproduce recorded failure kinds");
                }
                return Ok(ExitCode::SUCCESS);
            }

            if kind_tag.as_deref() == Some("cluster_seed") {
                if binary.is_some() || image.is_some() || !parsed_sidecar_overrides.is_empty() {
                    bail!(
                        "--binary/--image/--sidecar are not supported on `nemesis replay` for cluster_seed; use `nemesis verify-fix <cluster.seed> --pack-dir ...` to test a patched build"
                    );
                }
                let mode = if exact_disk {
                    ClusterReplayMode::ExactDisks
                } else {
                    ClusterReplayMode::LiveEndToEnd
                };
                let res = replay_cluster_seed(
                    &assets,
                    &Arc::new(base_disk),
                    &seed_file,
                    mode,
                    accel.to_override_for_http(),
                    retries,
                )
                .await?;
                if let Some(tv) = res.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
                }
                if json {
                    print_scrubbed_json(&res, &default_redactor)?;
                } else {
                    let tag = if res.inconclusive {
                        "INCONCLUSIVE"
                    } else if res.reproduced_failure && res.kinds_match {
                        "REPRODUCED"
                    } else {
                        "REPLAY MISMATCH"
                    };
                    println!(
                        "[{tag}] kind=cluster_seed wall={}ms attempts={} kinds_match={} inconclusive={}",
                        res.wall_ms, res.attempts_run, res.kinds_match, res.inconclusive
                    );
                    if let Some(reason) = &res.inconclusive_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            default_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    for v in &res.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            default_redactor.scrub_untrusted_output(&v.message)
                        );
                    }
                }
                if res.inconclusive {
                    return Ok(ExitCode::from(3));
                }
                if !res.reproduced_failure || !res.kinds_match {
                    bail!("cluster replay did not reproduce recorded failure kinds");
                }
                return Ok(ExitCode::SUCCESS);
            }

            if kind_tag.as_deref() == Some("http_service_seed") {
                let verify_fix_mode = binary.is_some() || image.is_some();
                if verify_fix_mode {
                    eprintln!(
                        "Note: `nemesis replay --binary/--image` is deprecated; use `nemesis verify-fix {} --binary/--image ...` for full anchored causal-window verification.",
                        seed_file.display()
                    );
                }
                let mut tmp_override_dir: Option<PathBuf> = None;
                let mut service_override = if let Some(bin_path) = &binary {
                    let parsed: nemesis_oracle::HttpServiceSeed =
                        serde_json::from_str(&raw_seed).with_context(|| {
                            format!("failed to parse http_service_seed {}", seed_file.display())
                        })?;
                    if parsed.service.erofs_img.is_some() {
                        bail!(
                            "--binary override requires a binary/pack http_service_seed (recorded seed uses OCI container erofs_img, use --image instead)"
                        );
                    }
                    dx::assert_binary_microvm_compatible(bin_path)?;
                    let tmp_dir = pack::create_private_temp_dir("replay-override")?;
                    let tools_out = tmp_dir.join("override.tools.img");
                    let (tp, sha, _) =
                        pack::build_single_binary_pack(&cache_dir, bin_path, &tools_out, None)?;
                    tmp_override_dir = Some(tmp_dir);
                    let mut svc = parsed.service;
                    svc.tools_img = tp.to_string_lossy().into_owned();
                    svc.tools_sha256 = Some(sha);
                    svc.program = "bin/app".to_string();
                    Some(svc)
                } else if let Some(img_spec) = &image {
                    let parsed: nemesis_oracle::HttpServiceSeed =
                        serde_json::from_str(&raw_seed).with_context(|| {
                            format!("failed to parse http_service_seed {}", seed_file.display())
                        })?;
                    let mut svc = parsed.service;
                    if svc.erofs_img.is_none() {
                        bail!(
                            "--image override requires an OCI container http_service_seed (recorded seed uses tools_img, use --binary instead)"
                        );
                    }
                    let imported = pack::resolve_oci_spec(&cache_dir, None, img_spec)?;
                    // Re-merge patched OCI image metadata (Entrypoint/Cmd/Env/WorkingDir/User/Volumes)
                    // while preserving seed-level env vars (e.g. DB_PATH/PGHOST from nemesis.toml)
                    // that are not redefined by the patched image.
                    let mut merged_env = std::collections::BTreeMap::new();
                    for kv in &imported.meta.env {
                        if let Some((k, v)) = kv.split_once('=') {
                            merged_env.insert(k.to_string(), v.to_string());
                        }
                    }
                    for (k, v) in &svc.env {
                        merged_env.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                    let (program, args) = if !imported.meta.entrypoint.is_empty()
                        || !imported.meta.cmd.is_empty()
                    {
                        let mut full = imported.meta.entrypoint.clone();
                        full.extend(imported.meta.cmd.iter().cloned());
                        (full[0].clone(), full[1..].to_vec())
                    } else {
                        (svc.program.clone(), svc.args.clone())
                    };
                    let wd_override = if imported.meta.working_dir.trim().is_empty() {
                        Some(svc.working_dir.as_str())
                    } else {
                        Some(imported.meta.working_dir.as_str())
                    };
                    let user_override = if imported.meta.user.trim().is_empty() {
                        Some(svc.user.as_str())
                    } else {
                        Some(imported.meta.user.as_str())
                    };
                    let merged = pack::merge_oci_container_config_opts(
                        &imported,
                        Some(&program),
                        &args,
                        &merged_env,
                        wd_override,
                        user_override,
                        &svc.data_mounts,
                        svc.oneshot,
                    )?;
                    svc.erofs_img = Some(merged.erofs_img);
                    svc.erofs_sha256 = Some(merged.erofs_sha256);
                    svc.program = merged.program;
                    svc.args = merged.args;
                    svc.env = merged.env;
                    svc.working_dir = merged.working_dir;
                    svc.user = merged.user;
                    svc.data_mounts = merged.data_mounts;
                    Some(svc)
                } else if !parsed_env_overrides.is_empty() {
                    let parsed: nemesis_oracle::HttpServiceSeed =
                        serde_json::from_str(&raw_seed).with_context(|| {
                            format!("failed to parse http_service_seed {}", seed_file.display())
                        })?;
                    Some(parsed.service)
                } else {
                    None
                };

                if !parsed_env_overrides.is_empty() {
                    if let Some(svc) = service_override.as_mut() {
                        for (k, v) in &parsed_env_overrides {
                            svc.env.insert(k.clone(), v.clone());
                            for sc in &mut svc.sidecars {
                                if sc.env.get(k).is_some_and(|old| old == "<REDACTED>") {
                                    sc.env.insert(k.clone(), v.clone());
                                }
                            }
                        }
                    }
                }

                let mut replay_redactor = Redactor::new();
                if let Some(svc) = service_override.as_ref() {
                    replay_redactor = build_http_service_redactor(svc);
                }
                if !parsed_env_overrides.is_empty() {
                    let env_map: BTreeMap<String, String> =
                        parsed_env_overrides.iter().cloned().collect();
                    replay_redactor.ingest_kv_map(&env_map);
                }

                let res_out = replay_http_service_seed_with_sidecars(
                    &assets,
                    &Arc::new(base_disk),
                    &seed_file,
                    exact_disk,
                    accel.to_override_for_http(),
                    service_override,
                    parsed_sidecar_overrides,
                )
                .await;
                if let Some(d) = tmp_override_dir {
                    let _ = fs::remove_dir_all(d);
                }
                let res = res_out?;
                if let Some(tv) = res.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &replay_redactor)?;
                }
                if json {
                    print_scrubbed_json(&res, &replay_redactor)?;
                } else if verify_fix_mode {
                    let tag = if res.inconclusive {
                        "INCONCLUSIVE"
                    } else if !res.reproduced_failure {
                        "FIX VERIFIED"
                    } else {
                        "STILL BUGGY"
                    };
                    println!(
                        "[{tag}] kind=http_service_seed verify_fix=true wall={}ms kinds_match={} inconclusive={}",
                        res.wall_ms, res.kinds_match, res.inconclusive
                    );
                    if let Some(reason) = &res.inconclusive_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            replay_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    for v in &res.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            replay_redactor.scrub_untrusted_output(&v.message)
                        );
                    }
                } else {
                    let tag = if res.inconclusive {
                        "INCONCLUSIVE"
                    } else if res.reproduced_failure && res.kinds_match {
                        "REPRODUCED"
                    } else {
                        "REPLAY MISMATCH"
                    };
                    println!(
                        "[{tag}] kind=http_service_seed exact_disk={} wall={}ms kinds_match={} inconclusive={}",
                        exact_disk, res.wall_ms, res.kinds_match, res.inconclusive
                    );
                    if let Some(reason) = &res.inconclusive_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            replay_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    for v in &res.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            replay_redactor.scrub_untrusted_output(&v.message)
                        );
                    }
                }
                if verify_fix_mode {
                    return Ok(if res.inconclusive {
                        ExitCode::from(3)
                    } else if !res.reproduced_failure {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    });
                }
                if res.inconclusive {
                    return Ok(ExitCode::from(3));
                }
                if !res.reproduced_failure || !res.kinds_match {
                    bail!("HTTP service replay did not reproduce recorded failure kinds");
                }
                return Ok(ExitCode::SUCCESS);
            }

            if binary.is_some()
                || image.is_some()
                || !parsed_env_overrides.is_empty()
                || !parsed_sidecar_overrides.is_empty()
            {
                bail!(
                    "--binary/--image/--env/--sidecar overrides are only supported for http_service_seed files ({})",
                    seed_file.display()
                );
            }

            if let Some(other) = kind_tag.as_deref() {
                bail!("unsupported seed kind {other:?} in {}", seed_file.display());
            }

            let mode = if exact_disk {
                ReplayMode::ExactDisk
            } else {
                ReplayMode::FullEndToEnd
            };
            let res = replay_seed(&assets, &base_disk, &seed_file, mode, accel.to_override())
                .await
                .with_context(|| format!("replay failed for {}", seed_file.display()))?;

            if let Some(tv) = res.trial_verdict.as_ref() {
                emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
            }

            let strict_ok = if exact_disk {
                res.reproduced_failure && res.exact_violation_kinds_match && res.exact_digest_match
            } else {
                res.reproduced_failure && res.exact_violation_kinds_match
            };

            if json {
                print_scrubbed_json(&res, &default_redactor)?;
            } else {
                let tag = if res.inconclusive {
                    "INCONCLUSIVE"
                } else if strict_ok {
                    "REPRODUCED"
                } else {
                    "REPLAY MISMATCH"
                };
                println!(
                    "[{tag}] mode={} wall={}ms kinds_match={} exact_digest_match={} inconclusive={}",
                    res.mode,
                    res.wall_ms,
                    res.exact_violation_kinds_match,
                    res.exact_digest_match,
                    res.inconclusive
                );
                if let Some(reason) = &res.inconclusive_reason {
                    println!(
                        "  INCONCLUSIVE REASON: {}",
                        default_redactor.scrub_untrusted_output(reason)
                    );
                }
                for v in &res.verdict.violations {
                    println!(
                        "  VIOLATION [{:?}]: {}",
                        v.kind,
                        default_redactor.scrub_untrusted_output(&v.message)
                    );
                }
            }

            if res.inconclusive {
                return Ok(ExitCode::from(3));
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

        Commands::VerifyFix {
            seed_file,
            binary,
            image,
            pack_dir,
            tools_img,
            target,
            config,
            expect_seed_sha256,
            env_overrides,
            allow_env_fix,
            sidecars,
            accel,
            jobs,
            max_window_barriers,
            exact_disk,
            out_dir,
            json,
        } => {
            // Ingest ALL raw `--env` strings into `verify_redactor` BEFORE parsing/validation
            // so malformed `--env` values or non-obvious key names NEVER leak into stderr or `check.md`!
            let mut verify_redactor = Redactor::new();
            verify_redactor.ingest_raw_cli_env(&env_overrides);

            let fail_harness = |reason: String, redactor: &Redactor| -> Result<ExitCode> {
                let tv = TrialVerdict::harness_error(
                    seed_file.display().to_string(),
                    VmAccel::Kvm,
                    0,
                    reason.clone(),
                );
                emit_check_md_if_requested(check_out.as_deref(), &tv, redactor)?;
                if let Some(od) = &out_dir {
                    let _ = write_verdict_json_atomic(&od.join("verdict.json"), &tv, redactor);
                }
                if json {
                    print_scrubbed_json(&tv, redactor)?;
                } else {
                    eprintln!("Error: {}", redactor.scrub_untrusted_output(&reason));
                }
                Ok(ExitCode::from(1))
            };

            let parsed_env = match parse_env_overrides(&env_overrides) {
                Ok(v) => v,
                Err(e) => return fail_harness(format!("{e:#}"), &verify_redactor),
            };
            if !parsed_env.is_empty() {
                let env_map: BTreeMap<String, String> = parsed_env.iter().cloned().collect();
                verify_redactor.ingest_kv_map(&env_map);
            }

            if exact_disk {
                return fail_harness(
                    "--exact-disk is forbidden on verify-fix (write-path fixes require live Boot-1 replay + anchored barrier window; use 'nemesis replay --exact-disk' only to reproduce the original bug)".to_string(),
                    &verify_redactor,
                );
            }
            if max_window_barriers == 0 {
                return fail_harness(
                    "--max-window-barriers must be >= 1".to_string(),
                    &verify_redactor,
                );
            }
            if jobs == Some(0) {
                return fail_harness("--jobs must be >= 1".to_string(), &verify_redactor);
            }

            let raw_seed = match fs::read_to_string(&seed_file) {
                Ok(r) => r,
                Err(e) => {
                    return fail_harness(
                        format!("failed to read seed {}: {e}", seed_file.display()),
                        &verify_redactor,
                    );
                }
            };
            let seed_val: serde_json::Value = match serde_json::from_str(&raw_seed) {
                Ok(v) => v,
                Err(e) => {
                    return fail_harness(
                        format!("invalid JSON in seed {}: {e}", seed_file.display()),
                        &verify_redactor,
                    );
                }
            };
            let kind_tag = seed_val
                .get("kind")
                .and_then(|k| k.as_str())
                .map(str::to_string);
            let seed_has_config_sha = seed_val
                .get("config_sha256")
                .and_then(|v| v.as_str())
                .is_some();

            // Canonical `nemesis.toml` invariant hash check (explicit `--config` OR `./nemesis.toml` when seed locked one).
            let config_path_opt = config.or_else(|| {
                if seed_has_config_sha && Path::new("nemesis.toml").is_file() {
                    Some(PathBuf::from("nemesis.toml"))
                } else {
                    None
                }
            });
            let (expected_config_sha256, byo_scripts_dir_opt, expected_byo_scripts_sha256, parsed_cfg_opt) =
                if let Some(cfg_p) = &config_path_opt {
                    let raw_cfg = match fs::read_to_string(cfg_p) {
                        Ok(s) => s,
                        Err(e) => {
                            return fail_harness(
                                format!("failed reading --config {}: {e}", cfg_p.display()),
                                &verify_redactor,
                            );
                        }
                    };
                    let parsed_cfg: pack::NemesisToml = match toml::from_str(&raw_cfg) {
                        Ok(c) => c,
                        Err(e) => {
                            return fail_harness(
                                format!("invalid TOML in --config {}: {e}", cfg_p.display()),
                                &verify_redactor,
                            );
                        }
                    };
                    let cfg_sha = match parsed_cfg.compute_canonical_config_sha256() {
                        Ok(sha) => Some(sha),
                        Err(e) => {
                            return fail_harness(
                                format!("config hash error: {e:#}"),
                                &verify_redactor,
                            )
                        }
                    };
                    let cfg_parent = cfg_p
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    let (sdir_opt, ssha_opt) = if let Some(rel_sdir) = parsed_cfg
                        .workload
                        .byo
                        .as_ref()
                        .and_then(|b| b.scripts_dir.as_deref())
                    {
                        let sdir = match resolve_confined_rel_path(cfg_parent, rel_sdir) {
                            Ok(p) => p,
                            Err(e) => {
                                return fail_harness(
                                    format!("invalid [workload.byo].scripts_dir: {e:#}"),
                                    &verify_redactor,
                                );
                            }
                        };
                        let ssha = match pack::compute_dir_content_sha256(&sdir) {
                            Ok(h) => h,
                            Err(e) => {
                                return fail_harness(
                                    format!("failed hashing [workload.byo].scripts_dir: {e:#}"),
                                    &verify_redactor,
                                );
                            }
                        };
                        (Some(sdir), Some(ssha))
                    } else {
                        (None, None)
                    };
                    (
                        cfg_sha,
                        sdir_opt,
                        ssha_opt,
                        Some((cfg_parent.to_path_buf(), parsed_cfg)),
                    )
                } else {
                    (None, None, None, None)
                };

            assets.validate()?;
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;

            let report_res = if kind_tag.as_deref() == Some("http_service_seed") {
                let parsed_seed: HttpServiceSeed = match serde_json::from_str(&raw_seed) {
                    Ok(s) => s,
                    Err(e) => {
                        return fail_harness(
                            format!("invalid http_service_seed: {e}"),
                            &verify_redactor,
                        );
                    }
                };
                // Enforce `--env` lockdown strictly to `seed.needs_env` unless `--allow-env-fix` is set!
                if !allow_env_fix {
                    for (k, _) in &parsed_env {
                        if !parsed_seed.needs_env.iter().any(|nk| nk == k) {
                            return fail_harness(
                                format!(
                                    "illegal --env {k}=... on verify-fix: key {k:?} is not in seed.needs_env ({:?}); pass --allow-env-fix explicitly if changing env vars is the intended fix",
                                    parsed_seed.needs_env
                                ),
                                &verify_redactor,
                            );
                        }
                    }
                }
                let parsed_sidecars = match parse_sidecar_overrides(&sidecars, &cache_dir) {
                    Ok(m) => m,
                    Err(e) => return fail_harness(format!("{e:#}"), &verify_redactor),
                };

                let mut effective_byo_scripts_sha = expected_byo_scripts_sha256;
                let mut tmp_override_dir: Option<PathBuf> = None;
                let mut service_override = if let Some(bin_path) = &binary {
                    if parsed_seed.service.erofs_img.is_some() {
                        return fail_harness(
                            "--binary requires a binary/pack http_service_seed (recorded seed uses OCI container erofs_img; use --image)".to_string(),
                            &verify_redactor,
                        );
                    }
                    if let Err(e) = dx::assert_binary_microvm_compatible(bin_path) {
                        return fail_harness(format!("{e:#}"), &verify_redactor);
                    }
                    let tmp_dir = pack::create_private_temp_dir("verify-fix-bin")?;
                    let tools_out = tmp_dir.join("override.tools.img");
                    let (tp, sha, staged_scripts_sha, _) = pack::build_service_and_scripts_pack(
                        &cache_dir,
                        Some(bin_path),
                        None,
                        byo_scripts_dir_opt.as_deref(),
                        &tools_out,
                        None,
                    )?;
                    if staged_scripts_sha.is_some() {
                        effective_byo_scripts_sha = staged_scripts_sha;
                    }
                    tmp_override_dir = Some(tmp_dir);
                    let mut svc = parsed_seed.service.clone();
                    svc.tools_img = tp.to_string_lossy().into_owned();
                    svc.tools_sha256 = Some(sha);
                    svc.program = "bin/app".to_string();
                    Some(svc)
                } else if let Some(pdir) = &pack_dir {
                    let tmp_dir = pack::create_private_temp_dir("verify-fix-pack")?;
                    let tools_out = tmp_dir.join("override.tools.img");
                    let (_, sha, staged_scripts_sha, _) = pack::build_service_and_scripts_pack(
                        &cache_dir,
                        None,
                        Some(pdir),
                        byo_scripts_dir_opt.as_deref(),
                        &tools_out,
                        None,
                    )?;
                    if staged_scripts_sha.is_some() {
                        effective_byo_scripts_sha = staged_scripts_sha;
                    }
                    tmp_override_dir = Some(tmp_dir);
                    let mut svc = parsed_seed.service.clone();
                    svc.tools_img = tools_out.to_string_lossy().into_owned();
                    svc.tools_sha256 = Some(sha);
                    Some(svc)
                } else if let Some(img_spec) = &image {
                    let mut svc = parsed_seed.service.clone();
                    if svc.erofs_img.is_none() {
                        return fail_harness(
                            "--image requires an OCI container http_service_seed (recorded seed uses tools_img; use --binary)".to_string(),
                            &verify_redactor,
                        );
                    }
                    let imported = match pack::resolve_oci_spec(&cache_dir, None, img_spec) {
                        Ok(imp) => imp,
                        Err(e) => return fail_harness(format!("{e:#}"), &verify_redactor),
                    };
                    let matched_svc = parsed_cfg_opt
                        .as_ref()
                        .and_then(|(_, cfg_v)| cfg_v.service.as_ref());
                    let merged = if let Some(cfg_svc) = matched_svc {
                        let mut toml_env_locked = BTreeMap::new();
                        for k in cfg_svc.env.keys() {
                            if let Some(v) = svc.env.get(k) {
                                toml_env_locked.insert(k.clone(), v.clone());
                            }
                        }
                        pack::merge_oci_container_config_opts(
                            &imported,
                            cfg_svc.program.as_deref(),
                            &cfg_svc.args,
                            &toml_env_locked,
                            cfg_svc.working_dir.as_deref(),
                            cfg_svc.user.as_deref(),
                            &cfg_svc.data_mounts,
                            svc.oneshot,
                        )?
                    } else {
                        let mut merged_env = BTreeMap::new();
                        for kv in &imported.meta.env {
                            if let Some((k, v)) = kv.split_once('=') {
                                merged_env.insert(k.to_string(), v.to_string());
                            }
                        }
                        for (k, v) in &svc.env {
                            merged_env.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                        let (program, args) = if !imported.meta.entrypoint.is_empty()
                            || !imported.meta.cmd.is_empty()
                        {
                            let mut full = imported.meta.entrypoint.clone();
                            full.extend(imported.meta.cmd.iter().cloned());
                            (full[0].clone(), full[1..].to_vec())
                        } else {
                            (svc.program.clone(), svc.args.clone())
                        };
                        let wd_override = if imported.meta.working_dir.trim().is_empty() {
                            Some(svc.working_dir.as_str())
                        } else {
                            Some(imported.meta.working_dir.as_str())
                        };
                        let user_override = if imported.meta.user.trim().is_empty() {
                            Some(svc.user.as_str())
                        } else {
                            Some(imported.meta.user.as_str())
                        };
                        pack::merge_oci_container_config_opts(
                            &imported,
                            Some(&program),
                            &args,
                            &merged_env,
                            wd_override,
                            user_override,
                            &svc.data_mounts,
                            svc.oneshot,
                        )?
                    };
                    svc.erofs_img = Some(merged.erofs_img);
                    svc.erofs_sha256 = Some(merged.erofs_sha256);
                    svc.program = merged.program;
                    svc.args = merged.args;
                    svc.env = merged.env;
                    svc.working_dir = merged.working_dir;
                    svc.user = merged.user;
                    svc.data_mounts = merged.data_mounts;
                    Some(svc)
                } else if !parsed_env.is_empty() {
                    Some(parsed_seed.service.clone())
                } else {
                    None
                };

                if !parsed_env.is_empty() {
                    if let Some(svc) = service_override.as_mut() {
                        for (k, v) in &parsed_env {
                            svc.env.insert(k.clone(), v.clone());
                            for sc in &mut svc.sidecars {
                                if sc.env.get(k).is_some_and(|old| old == "<REDACTED>") {
                                    sc.env.insert(k.clone(), v.clone());
                                }
                            }
                        }
                    }
                }
                if let Some(svc) = service_override.as_ref() {
                    let svc_r = build_http_service_redactor(svc);
                    let _ = svc_r;
                    verify_redactor.ingest_kv_map(&svc.env);
                    verify_redactor.ingest_kv_map(&svc.headers);
                    verify_redactor.ingest_args(&svc.args);
                }

                let vcfg = VerifyFixConfig {
                    accel_override: accel.to_override_for_http(),
                    jobs: jobs.unwrap_or_else(default_parallel_jobs),
                    max_window_barriers,
                    expect_seed_sha256: expect_seed_sha256.clone(),
                    expected_config_sha256,
                    expected_byo_scripts_sha256: effective_byo_scripts_sha,
                    target_override: None,
                    allow_env_fix,
                    out_dir: out_dir.clone(),
                };
                let res = verify_fix_http_service_seed(
                    &assets,
                    &Arc::new(base_disk),
                    &seed_file,
                    &vcfg,
                    service_override,
                    parsed_sidecars,
                )
                .await;
                if let Some(d) = tmp_override_dir {
                    let _ = fs::remove_dir_all(d);
                }
                res
            } else if kind_tag.as_deref() == Some("cluster_byo_seed") {
                if tools_img.is_some() || target.is_some() || !sidecars.is_empty() {
                    return fail_harness(
                        "--tools-img/--target/--sidecar are not supported for cluster_byo_seed; use --binary, --pack-dir, --image, or --config nemesis.toml".to_string(),
                        &verify_redactor,
                    );
                }
                if usize::from(binary.is_some())
                    + usize::from(pack_dir.is_some())
                    + usize::from(image.is_some())
                    > 1
                {
                    return fail_harness(
                        "--binary, --pack-dir, and --image are mutually exclusive on cluster_byo_seed verify-fix".to_string(),
                        &verify_redactor,
                    );
                }
                let parsed_seed: ClusterByoSeed = match serde_json::from_str(&raw_seed) {
                    Ok(s) => s,
                    Err(e) => {
                        return fail_harness(
                            format!("invalid cluster_byo_seed: {e}"),
                            &verify_redactor,
                        );
                    }
                };
                for n in &parsed_seed.nodes {
                    verify_redactor.ingest_kv_map(&n.env);
                    verify_redactor.ingest_args(&n.args);
                    if let Some(rc) = &n.ready_cmd {
                        verify_redactor.ingest_args(rc);
                    }
                    for m in &n.mocks {
                        for r in &m.rules {
                            verify_redactor.ingest_kv_map(&r.headers);
                            verify_redactor.ingest_kv_map(&r.response_headers);
                            verify_redactor.ingest_kv_map(&r.json_match);
                        }
                    }
                }
                if let Some(byo) = &parsed_seed.byo {
                    verify_redactor.ingest_kv_map(&byo.env);
                    verify_redactor.ingest_args(&byo.workload_cmd);
                    verify_redactor.ingest_args(&byo.verify_cmd);
                }
                if let Some(fuzz) = &parsed_seed.fuzz {
                    verify_redactor.ingest_kv_map(&fuzz.headers);
                }

                if !allow_env_fix {
                    for (k, _) in &parsed_env {
                        if !parsed_seed.needs_env.iter().any(|nk| nk == k) {
                            return fail_harness(
                                format!(
                                    "illegal --env {k}=... on verify-fix: key {k:?} is not in seed.needs_env ({:?}); pass --allow-env-fix explicitly if changing env vars is the intended fix",
                                    parsed_seed.needs_env
                                ),
                                &verify_redactor,
                            );
                        }
                    }
                }

                let mut tmp_override_dir: Option<PathBuf> = None;
                let nodes_override = if let Some(bin_path) = &binary {
                    if !parsed_seed.nodes.iter().any(|n| n.erofs_img.is_none()) {
                        return fail_harness(
                            "--binary requires at least one non-OCI node in cluster_byo_seed (recorded cluster uses OCI container images; use --image)".to_string(),
                            &verify_redactor,
                        );
                    }
                    if let Err(e) = dx::assert_binary_microvm_compatible(bin_path) {
                        return fail_harness(format!("{e:#}"), &verify_redactor);
                    }
                    let tmp_dir = pack::create_private_temp_dir("verify-fix-cbyo-bin")?;
                    let tools_out = tmp_dir.join("override-node.tools.img");
                    let (tp, sha, _, _) = pack::build_service_and_scripts_pack(
                        &cache_dir,
                        Some(bin_path),
                        None,
                        None,
                        &tools_out,
                        None,
                    )?;
                    tmp_override_dir = Some(tmp_dir);
                    let mut nodes = parsed_seed.nodes.clone();
                    for n in &mut nodes {
                        if n.erofs_img.is_none() {
                            n.tools_img = tp.to_string_lossy().into_owned();
                            n.tools_sha256 = Some(sha.clone());
                            n.program = "bin/app".to_string();
                        }
                    }
                    Some(nodes)
                } else if let Some(pdir) = &pack_dir {
                    if !parsed_seed.nodes.iter().any(|n| n.erofs_img.is_none()) {
                        return fail_harness(
                            "--pack-dir requires at least one non-OCI node in cluster_byo_seed (recorded cluster uses OCI container images; use --image)".to_string(),
                            &verify_redactor,
                        );
                    }
                    let tmp_dir = pack::create_private_temp_dir("verify-fix-cbyo-pack")?;
                    let tools_out = tmp_dir.join("override-node.tools.img");
                    let (_, sha, _, _) = pack::build_service_and_scripts_pack(
                        &cache_dir,
                        None,
                        Some(pdir),
                        None,
                        &tools_out,
                        None,
                    )?;
                    tmp_override_dir = Some(tmp_dir);
                    let mut nodes = parsed_seed.nodes.clone();
                    for n in &mut nodes {
                        if n.erofs_img.is_none() {
                            n.tools_img = tools_out.to_string_lossy().into_owned();
                            n.tools_sha256 = Some(sha.clone());
                        }
                    }
                    Some(nodes)
                } else if let Some(img_spec) = &image {
                    if !parsed_seed.nodes.iter().any(|n| n.erofs_img.is_some()) {
                        return fail_harness(
                            "--image requires at least one OCI container node in cluster_byo_seed (recorded cluster uses binary/pack tools_img; use --binary or --pack-dir)".to_string(),
                            &verify_redactor,
                        );
                    }
                    let imported = match pack::resolve_oci_spec(&cache_dir, None, img_spec) {
                        Ok(imp) => imp,
                        Err(e) => return fail_harness(format!("{e:#}"), &verify_redactor),
                    };
                    let expanded_from_cfg = parsed_cfg_opt
                        .as_ref()
                        .and_then(|(_, cfg_v)| cfg_v.cluster.as_ref())
                        .and_then(|cl_v| pack::expand_toml_cluster_nodes(cl_v).ok());
                    let mut nodes = parsed_seed.nodes.clone();
                    for n in &mut nodes {
                        if n.erofs_img.is_some() {
                            let matched_en = expanded_from_cfg
                                .as_ref()
                                .and_then(|list| list.iter().find(|e| e.id == n.id));
                            let merged = if let Some(en) = matched_en {
                                let mut toml_env_locked = BTreeMap::new();
                                for k in en.env.keys() {
                                    if let Some(v) = n.env.get(k) {
                                        toml_env_locked.insert(k.clone(), v.clone());
                                    }
                                }
                                match pack::merge_oci_container_config_opts(
                                    &imported,
                                    en.program.as_deref(),
                                    &en.args,
                                    &toml_env_locked,
                                    en.working_dir.as_deref(),
                                    en.user.as_deref(),
                                    &en.data_mounts,
                                    false,
                                ) {
                                    Ok(m) => m,
                                    Err(e) => {
                                        return fail_harness(format!("{e:#}"), &verify_redactor)
                                    }
                                }
                            } else {
                                // Without `--config`, preserve recorded node `program` + `args`
                                // (which carry `{{node_id}}` / `{{peer_ips}}` cluster flags!) and
                                // let patched OCI `ENV`s take effect except for template/redacted
                                // or seed-only env keys.
                                let mut img_env_keys: BTreeSet<String> = BTreeSet::new();
                                for kv in &imported.meta.env {
                                    if let Some((k, _)) = kv.split_once('=') {
                                        img_env_keys.insert(k.to_string());
                                    }
                                }
                                let mut overlay_env = BTreeMap::new();
                                for (k, v) in &n.env {
                                    if !img_env_keys.contains(k)
                                        || v.contains("<REDACTED>")
                                        || v.contains("{{")
                                    {
                                        overlay_env.insert(k.clone(), v.clone());
                                    }
                                }
                                let prog_opt = (!n.program.trim().is_empty())
                                    .then_some(n.program.as_str());
                                let wd_override = if imported.meta.working_dir.trim().is_empty() {
                                    (!n.working_dir.trim().is_empty())
                                        .then_some(n.working_dir.as_str())
                                } else {
                                    Some(imported.meta.working_dir.as_str())
                                };
                                let user_override = if imported.meta.user.trim().is_empty() {
                                    (!n.user.trim().is_empty()).then_some(n.user.as_str())
                                } else {
                                    Some(imported.meta.user.as_str())
                                };
                                match pack::merge_oci_container_config_opts(
                                    &imported,
                                    prog_opt,
                                    &n.args,
                                    &overlay_env,
                                    wd_override,
                                    user_override,
                                    &n.data_mounts,
                                    false,
                                ) {
                                    Ok(m) => m,
                                    Err(e) => {
                                        return fail_harness(format!("{e:#}"), &verify_redactor)
                                    }
                                }
                            };
                            n.erofs_img = Some(merged.erofs_img);
                            n.erofs_sha256 = Some(merged.erofs_sha256);
                            n.program = merged.program;
                            n.args = merged.args;
                            n.env = merged.env;
                            n.working_dir = merged.working_dir;
                            n.user = merged.user;
                            n.data_mounts = merged.data_mounts;
                        }
                    }
                    Some(nodes)
                } else if parsed_seed.config_sha256.is_some()
                    && parsed_seed.config_sha256 == expected_config_sha256
                {
                    // Auto-repack candidate node artifacts from `--config nemesis.toml` once the
                    // canonical invariant config hash has been verified identical. Because
                    // `build_service_and_scripts_pack` is bit-for-bit reproducible, unchanged
                    // artifacts keep the exact same SHA-256 and still fail anti-cheat if unmodified.
                    if let Some((cfg_parent, cfg_toml_v)) = parsed_cfg_opt.as_ref() {
                        if let Some(cl_toml) = cfg_toml_v.cluster.as_ref() {
                            let expanded = match pack::expand_toml_cluster_nodes(cl_toml) {
                                Ok(v) => v,
                                Err(e) => return fail_harness(format!("{e:#}"), &verify_redactor),
                            };
                            let tmp_dir = pack::create_private_temp_dir("verify-fix-cbyo-cfg")?;
                            let mut pack_cache: BTreeMap<String, (String, String)> =
                                BTreeMap::new();
                            let mut nodes = parsed_seed.nodes.clone();
                            for n in &mut nodes {
                                let Some(en) = expanded.iter().find(|e| e.id == n.id) else {
                                    continue;
                                };
                                match (&en.binary, &en.pack_dir, &en.image) {
                                    (Some(bin_rel), None, None) => {
                                        let bin_host = match resolve_confined_rel_path(cfg_parent, bin_rel) {
                                            Ok(p) => p,
                                            Err(e) => {
                                                let _ = fs::remove_dir_all(&tmp_dir);
                                                return fail_harness(format!("{e:#}"), &verify_redactor);
                                            }
                                        };
                                        if let Err(e) = dx::assert_binary_microvm_compatible(&bin_host) {
                                            let _ = fs::remove_dir_all(&tmp_dir);
                                            return fail_harness(format!("{e:#}"), &verify_redactor);
                                        }
                                        let ckey = format!("bin:{}", bin_host.display());
                                        let (tp, sha) = if let Some(cached) = pack_cache.get(&ckey) {
                                            cached.clone()
                                        } else {
                                            let out_img = tmp_dir.join(format!("node-{}.tools.img", en.name));
                                            let (tp, sha, _, _) = match pack::build_service_and_scripts_pack(
                                                &cache_dir,
                                                Some(&bin_host),
                                                None,
                                                None,
                                                &out_img,
                                                en.size_mb,
                                            ) {
                                                Ok(v) => v,
                                                Err(e) => {
                                                    let _ = fs::remove_dir_all(&tmp_dir);
                                                    return fail_harness(format!("{e:#}"), &verify_redactor);
                                                }
                                            };
                                            let pair = (tp.to_string_lossy().into_owned(), sha);
                                            pack_cache.insert(ckey, pair.clone());
                                            pair
                                        };
                                        n.tools_img = tp;
                                        n.tools_sha256 = Some(sha);
                                        n.program = "bin/app".to_string();
                                    }
                                    (None, Some(dir_rel), None) => {
                                        let pack_src = match resolve_confined_rel_path(cfg_parent, dir_rel) {
                                            Ok(p) => p,
                                            Err(e) => {
                                                let _ = fs::remove_dir_all(&tmp_dir);
                                                return fail_harness(format!("{e:#}"), &verify_redactor);
                                            }
                                        };
                                        let ckey = format!("pack:{}", pack_src.display());
                                        let (tp, sha) = if let Some(cached) = pack_cache.get(&ckey) {
                                            cached.clone()
                                        } else {
                                            let out_img = tmp_dir.join(format!("node-{}.tools.img", en.name));
                                            let (tp, sha, _, _) = match pack::build_service_and_scripts_pack(
                                                &cache_dir,
                                                None,
                                                Some(&pack_src),
                                                None,
                                                &out_img,
                                                en.size_mb,
                                            ) {
                                                Ok(v) => v,
                                                Err(e) => {
                                                    let _ = fs::remove_dir_all(&tmp_dir);
                                                    return fail_harness(format!("{e:#}"), &verify_redactor);
                                                }
                                            };
                                            let pair = (tp.to_string_lossy().into_owned(), sha);
                                            pack_cache.insert(ckey, pair.clone());
                                            pair
                                        };
                                        n.tools_img = tp;
                                        n.tools_sha256 = Some(sha);
                                    }
                                    (None, None, Some(img_spec)) => {
                                        let imported = match pack::resolve_oci_spec(
                                            &cache_dir,
                                            Some(cfg_parent),
                                            img_spec,
                                        ) {
                                            Ok(imp) => imp,
                                            Err(e) => {
                                                let _ = fs::remove_dir_all(&tmp_dir);
                                                return fail_harness(format!("{e:#}"), &verify_redactor);
                                            }
                                        };
                                        let mut toml_env_locked = BTreeMap::new();
                                        for k in en.env.keys() {
                                            if let Some(v) = n.env.get(k) {
                                                toml_env_locked.insert(k.clone(), v.clone());
                                            }
                                        }
                                        let merged = match pack::merge_oci_container_config_opts(
                                            &imported,
                                            en.program.as_deref(),
                                            &en.args,
                                            &toml_env_locked,
                                            en.working_dir.as_deref(),
                                            en.user.as_deref(),
                                            &en.data_mounts,
                                            false,
                                        ) {
                                            Ok(m) => m,
                                            Err(e) => {
                                                let _ = fs::remove_dir_all(&tmp_dir);
                                                return fail_harness(format!("{e:#}"), &verify_redactor);
                                            }
                                        };
                                        n.erofs_img = Some(merged.erofs_img);
                                        n.erofs_sha256 = Some(merged.erofs_sha256);
                                        n.program = merged.program;
                                        n.args = merged.args;
                                        n.env = merged.env;
                                        n.working_dir = merged.working_dir;
                                        n.user = merged.user;
                                        n.data_mounts = merged.data_mounts;
                                    }
                                    _ => {}
                                }
                            }
                            tmp_override_dir = Some(tmp_dir);
                            Some(nodes)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut effective_byo_scripts_sha = expected_byo_scripts_sha256;
                let mut tmp_client_scripts_dir: Option<PathBuf> = None;
                let client_tools_override = if let Some(sdir) = byo_scripts_dir_opt.as_deref() {
                    let tmp_dir = pack::create_private_temp_dir("verify-fix-cbyo-scripts")?;
                    let out_img = tmp_dir.join("client-scripts.tools.img");
                    let (tp, sha, staged_scripts_sha, _) = pack::build_service_and_scripts_pack(
                        &cache_dir,
                        None,
                        None,
                        Some(sdir),
                        &out_img,
                        None,
                    )?;
                    if staged_scripts_sha.is_some() {
                        effective_byo_scripts_sha = staged_scripts_sha;
                    }
                    tmp_client_scripts_dir = Some(tmp_dir);
                    Some((tp.to_string_lossy().into_owned(), sha))
                } else {
                    None
                };

                let vcfg = VerifyFixConfig {
                    accel_override: accel.to_override_for_http(),
                    jobs: jobs.unwrap_or_else(default_parallel_jobs),
                    max_window_barriers,
                    expect_seed_sha256: expect_seed_sha256.clone(),
                    expected_config_sha256,
                    expected_byo_scripts_sha256: effective_byo_scripts_sha,
                    target_override: None,
                    allow_env_fix,
                    out_dir: out_dir.clone(),
                };
                let parsed_env_map: BTreeMap<String, String> = parsed_env.iter().cloned().collect();
                let res = verify_fix_cluster_byo_seed(
                    &assets,
                    &Arc::new(base_disk),
                    &seed_file,
                    &vcfg,
                    nodes_override,
                    client_tools_override,
                    &parsed_env_map,
                )
                .await;
                if let Some(d) = tmp_override_dir {
                    let _ = fs::remove_dir_all(d);
                }
                if let Some(d) = tmp_client_scripts_dir {
                    let _ = fs::remove_dir_all(d);
                }
                res
            } else if kind_tag.as_deref() == Some("cluster_seed") {
                if binary.is_some()
                    || image.is_some()
                    || !parsed_env.is_empty()
                    || allow_env_fix
                    || !sidecars.is_empty()
                    || target.is_some()
                {
                    return fail_harness(
                        "--binary/--image/--env/--allow-env-fix/--sidecar/--target are not supported for legacy cluster_seed; use --pack-dir or --tools-img".to_string(),
                        &verify_redactor,
                    );
                }
                let mut tmp_pack_dir: Option<PathBuf> = None;
                let tools_override = if let Some(t_img) = &tools_img {
                    Some(t_img.clone())
                } else if let Some(pdir) = &pack_dir {
                    let tmp_dir = pack::create_private_temp_dir("verify-fix-cluster-pack")?;
                    let tools_out = tmp_dir.join("override.tools.img");
                    let _ = pack::build_tools_pack(&cache_dir, pdir, &tools_out, None)?;
                    tmp_pack_dir = Some(tmp_dir);
                    Some(tools_out)
                } else {
                    None
                };
                let vcfg = VerifyFixConfig {
                    accel_override: accel.to_override(),
                    jobs: jobs.unwrap_or_else(default_parallel_jobs),
                    max_window_barriers,
                    expect_seed_sha256: expect_seed_sha256.clone(),
                    expected_config_sha256: None,
                    expected_byo_scripts_sha256: None,
                    target_override: None,
                    allow_env_fix,
                    out_dir: out_dir.clone(),
                };
                let res = verify_fix_cluster_seed(
                    &assets,
                    &Arc::new(base_disk),
                    &seed_file,
                    &vcfg,
                    tools_override,
                )
                .await;
                if let Some(d) = tmp_pack_dir {
                    let _ = fs::remove_dir_all(d);
                }
                res
            } else {
                // BugSeed (KV, SQLite, DuckDB, GenericPack): reject HTTP-only flags explicitly!
                if binary.is_some()
                    || image.is_some()
                    || !parsed_env.is_empty()
                    || allow_env_fix
                    || !sidecars.is_empty()
                {
                    return fail_harness(
                        "--binary/--image/--env/--allow-env-fix/--sidecar apply only to http_service_seed; for bug.seed use --target, --pack-dir, or --tools-img".to_string(),
                        &verify_redactor,
                    );
                }
                let parsed_seed: BugSeed = match serde_json::from_str(&raw_seed) {
                    Ok(s) => s,
                    Err(e) => return fail_harness(format!("invalid bug.seed: {e}"), &verify_redactor),
                };
                let mut tmp_pack_dir: Option<PathBuf> = None;
                let target_override = if let Some(t_arg) = target {
                    let tools_ov = if let Some(t_img) = &tools_img {
                        Some((t_img.clone(), compute_file_sha256(t_img)?))
                    } else if let Some(pdir) = &pack_dir {
                        let tmp_dir = pack::create_private_temp_dir("verify-fix-pack")?;
                        let tools_out = tmp_dir.join("override.tools.img");
                        let (_, sha, _) = pack::build_tools_pack(&cache_dir, pdir, &tools_out, None)?;
                        tmp_pack_dir = Some(tmp_dir);
                        Some((tools_out, sha))
                    } else {
                        None
                    };
                    let patched = match apply_target_override(
                        &parsed_seed.target,
                        t_arg,
                        tools_ov.as_ref().map(|(p, s)| (p.as_path(), s.clone())),
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            if let Some(d) = tmp_pack_dir {
                                let _ = fs::remove_dir_all(d);
                            }
                            return fail_harness(format!("{e:#}"), &verify_redactor);
                        }
                    };
                    Some(patched)
                } else if let Some(t_img) = &tools_img {
                    let mut t = parsed_seed.target.clone();
                    match &mut t {
                        TargetSpec::GenericPack {
                            tools_img,
                            tools_sha256,
                            ..
                        } => {
                            *tools_img = t_img.display().to_string();
                            *tools_sha256 = Some(compute_file_sha256(t_img)?);
                        }
                        _ => {
                            return fail_harness(
                                "--tools-img requires a GenericPack bug.seed".to_string(),
                                &verify_redactor,
                            );
                        }
                    }
                    Some(t)
                } else if let Some(pdir) = &pack_dir {
                    let mut t = parsed_seed.target.clone();
                    match &mut t {
                        TargetSpec::GenericPack {
                            tools_img,
                            tools_sha256,
                            ..
                        } => {
                            let tmp_dir = pack::create_private_temp_dir("verify-fix-pack")?;
                            let tools_out = tmp_dir.join("override.tools.img");
                            let (_, sha, _) =
                                pack::build_tools_pack(&cache_dir, pdir, &tools_out, None)?;
                            tmp_pack_dir = Some(tmp_dir);
                            *tools_img = tools_out.display().to_string();
                            *tools_sha256 = Some(sha);
                        }
                        _ => {
                            return fail_harness(
                                "--pack-dir requires a GenericPack bug.seed".to_string(),
                                &verify_redactor,
                            );
                        }
                    }
                    Some(t)
                } else {
                    None
                };

                let vcfg = VerifyFixConfig {
                    accel_override: accel.to_override(),
                    jobs: jobs.unwrap_or_else(default_parallel_jobs),
                    max_window_barriers,
                    expect_seed_sha256,
                    expected_config_sha256,
                    expected_byo_scripts_sha256: None,
                    target_override,
                    allow_env_fix,
                    out_dir: out_dir.clone(),
                };
                let res = verify_fix_bug_seed(&assets, &base_disk, &seed_file, &vcfg).await;
                if let Some(d) = tmp_pack_dir {
                    let _ = fs::remove_dir_all(d);
                }
                res
            };

            let report = match report_res {
                Ok(r) => r,
                Err(e) => return fail_harness(format!("{e:#}"), &verify_redactor),
            };

            emit_check_md_if_requested(
                check_out.as_deref(),
                &report.trial_verdict,
                &verify_redactor,
            )?;
            if let Some(od) = &out_dir {
                fs::create_dir_all(od)?;
                let _ = write_verdict_json_atomic(
                    &od.join("verdict.json"),
                    &report.trial_verdict,
                    &verify_redactor,
                );
            }
            if json {
                print_scrubbed_json(&report, &verify_redactor)?;
            } else {
                let tag = match report.trial_verdict.status {
                    nemesis_oracle::VerdictStatus::Pass => "FIX VERIFIED",
                    nemesis_oracle::VerdictStatus::Fail => "STILL BUGGY",
                    nemesis_oracle::VerdictStatus::Inconclusive => "INCONCLUSIVE",
                    nemesis_oracle::VerdictStatus::HarnessError => "HARNESS ERROR",
                };
                println!(
                    "[{tag}] kind={} window={}/{} wall={}ms artifact_changed={:?}",
                    report.seed_kind,
                    report.anchored_window_evaluated,
                    report.anchored_window_captured,
                    report.wall_ms,
                    report.artifact_changed
                );
                if let Some(reason) = &report.trial_verdict.inconclusive_reason {
                    println!(
                        "  REASON: {}",
                        verify_redactor.scrub_untrusted_output(reason)
                    );
                }
                for v in &report.violations {
                    println!(
                        "  VIOLATION [{:?}]: {}",
                        v.kind,
                        verify_redactor.scrub_untrusted_output(&v.message)
                    );
                }
            }
            Ok(ExitCode::from(report.trial_verdict.exit_code))
        }

        Commands::Inspect { seed_file, trace } => {
            let (seed_arg, trace_arg) = resolve_inspect_args(seed_file, trace)?;
            let resolved_seed = resolve_seed_arg_or_url(&seed_arg, &cache_dir, false, false)?;
            let trace_path = trace_arg.as_deref().map(Path::new);
            inspect_seed(&resolved_seed, trace_path)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Pack {
            src_dir,
            out,
            size_mb,
        } => {
            let (out_path, sha, mb) =
                pack::build_tools_pack(&cache_dir, &src_dir, &out, size_mb)?;
            println!(
                "[PACKED] {} ({} MiB, sha256={})",
                out_path.display(),
                mb,
                sha
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::OciImport {
            input,
            pull,
            name,
            out,
            json,
        } => {
            if let Some(tag) = &name {
                nemesis_oci::validate_oci_tag(tag)?;
            }
            if pull.is_some() && input.is_some() {
                bail!("--pull <image-ref> and positional tarball <input> are mutually exclusive on `nemesis oci-import`");
            }
            let imported = if let Some(image_ref) = pull.as_deref() {
                nemesis_oci::pull_oci_image(&cache_dir, image_ref)?
            } else {
                match input.as_deref() {
                    None => {
                        let stdin = std::io::stdin();
                        if stdin.is_terminal() {
                            bail!(
                                "no input tarball or --pull image provided and stdin is an interactive TTY.\n\
                                 Usage:\n  \
                                 nemesis oci-import --pull alpine:3.20 --name alpine\n  \
                                 nemesis oci-import <image.tar> --name <tag>\n  \
                                 docker save <image> | nemesis oci-import --name <tag>"
                            );
                        }
                        nemesis_oci::import_oci_tar_stream(&cache_dir, stdin.lock())?
                    }
                    Some(p) if p.as_os_str() == "-" => {
                        let stdin = std::io::stdin();
                        nemesis_oci::import_oci_tar_stream(&cache_dir, stdin.lock())?
                    }
                    Some(p) => nemesis_oci::import_oci_tar_file(&cache_dir, p)?,
                }
            };
            if let Some(tag) = &name {
                nemesis_oci::save_oci_tag(&cache_dir, tag, &imported)?;
            }
            if let Some(ptr_out) = &out {
                if let Some(parent) = ptr_out.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(ptr_out, serde_json::to_string_pretty(&imported)?)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&imported)?);
            } else {
                let hit = if imported.cache_hit { "CACHE HIT" } else { "IMPORTED" };
                let tag_suffix = name
                    .as_deref()
                    .map(|t| format!(" tag=oci:{t}"))
                    .unwrap_or_default();
                println!(
                    "[OCI {hit}] digest={} erofs={} sha256={} volumes={:?}{tag_suffix}",
                    &imported.digest[..12],
                    imported.erofs_path.display(),
                    &imported.erofs_sha256[..16],
                    imported.meta.inferred_data_mounts()
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Gate {
            config_file,
            accel,
            vcpus,
            fs,
            disk_eio,
            enospc,
            enospc_release_before_crash,
            clock_step,
            cpu_freeze_ms,
            cpu_throttle_pct,
            mem_pressure_pct,
            oom_kill,
            slow_disk_ms,
            strict_properties,
            report_out,
            jobs,
            out_dir,
            markdown,
            env_overrides,
            json,
        } => {
            let parsed_gate_env = parse_env_overrides(&env_overrides)?;
            assets.validate()?;
            let raw = fs::read_to_string(&config_file)
                .with_context(|| format!("failed reading {}", config_file.display()))?;
            let mut cfg_toml: pack::NemesisToml = toml::from_str(&raw)
                .with_context(|| format!("invalid TOML in {}", config_file.display()))?;
            let canonical_config_sha256 = cfg_toml.compute_canonical_config_sha256()?;
            let fs_override: Option<FsType> = fs.map(Into::into);
            if let Some(ov) = fs_override {
                if let Some(svc) = cfg_toml.service.as_mut() {
                    svc.fs = ov;
                }
                if let Some(tgt) = cfg_toml.target.as_mut() {
                    tgt.fs = ov;
                }
                if let Some(cl) = cfg_toml.cluster.as_mut() {
                    cl.fs = ov;
                }
            }
            if let Some(vc) = vcpus {
                anyhow::ensure!((1..=4).contains(&vc), "--vcpus must be in 1..=4");
                if let Some(svc) = cfg_toml.service.as_mut() {
                    svc.vcpus = Some(vc);
                } else if let Some(cl) = cfg_toml.cluster.as_mut() {
                    cl.vcpus = Some(vc);
                    for n in &mut cl.nodes {
                        n.vcpus = Some(vc);
                    }
                } else if cfg_toml.target.is_some() {
                    bail!("--vcpus is only supported for [service] and [cluster] manifests, not legacy [target] packs");
                }
            }
            if disk_eio {
                cfg_toml.faults.disk_eio = true;
            }
            if enospc {
                cfg_toml.faults.enospc = true;
            }
            if enospc_release_before_crash {
                cfg_toml.faults.enospc_release_before_crash = true;
            }
            if let Some(ms) = clock_step {
                cfg_toml.faults.clock_step_ms = Some(ms);
            }
            if let Some(ms) = cpu_freeze_ms {
                cfg_toml.faults.cpu_freeze_ms = Some(ms);
            }
            if let Some(pct) = cpu_throttle_pct {
                cfg_toml.faults.cpu_throttle_pct = Some(pct);
            }
            if let Some(pct) = mem_pressure_pct {
                cfg_toml.faults.memory_pressure_pct = Some(pct);
            }
            if oom_kill {
                cfg_toml.faults.oom_kill = true;
            }
            if let Some(ms) = slow_disk_ms {
                cfg_toml.faults.slow_disk_ms = Some(ms);
            }
            if strict_properties {
                cfg_toml.properties.on_unmet_sometimes = nemesis_oracle::PropertySeverity::Fail;
            }
            let cfg_dir = config_file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));

            if jobs == Some(0) {
                bail!("--jobs must be >= 1");
            }
            let resolved_accel: VmAccel = accel.into();
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;

            // Prepare output directory, clearing stale artifacts so passing runs never leak old bug.seed!
            let work_out = out_dir.unwrap_or_else(|| cfg_dir.join("nemesis-gate-out"));
            fs::create_dir_all(&work_out)?;
            for stale in [
                "bug.seed",
                "bug.seed.cow.json",
                "cluster.seed",
                "cluster.seed.disks.json",
                "diff.json",
                "trace.jsonl",
                "verdict.json",
                "check.md",
                "multiverse.json",
                "properties.json",
                "report.html",
            ] {
                let p = work_out.join(stale);
                if p.exists() {
                    let _ = fs::remove_file(&p);
                }
            }
            if let Ok(entries) = fs::read_dir(&work_out) {
                for entry in entries.flatten() {
                    let s = entry.file_name().to_string_lossy().into_owned();
                    if s.starts_with("branch-")
                        && (s.ends_with(".bug.seed") || s.ends_with(".bug.seed.cow.json"))
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }

            // Route C: Zero-Adapter Multi-Node BYO, OCI & Stateful Fuzz Cluster (`[cluster]` + `[[cluster.nodes]]`)
            if let Some(cl_toml) = cfg_toml.cluster {
                if cfg_toml.service.is_some() || cfg_toml.target.is_some() {
                    bail!("nemesis.toml cannot combine [cluster] with [service] or [target]");
                }
                if disk_eio
                    || enospc
                    || enospc_release_before_crash
                    || clock_step.is_some()
                    || cpu_freeze_ms.is_some()
                    || cpu_throttle_pct.is_some()
                    || mem_pressure_pct.is_some()
                    || oom_kill
                    || slow_disk_ms.is_some()
                {
                    bail!(
                        "single-node fault flags (--disk-eio/--enospc/--clock-step/--cpu-freeze-ms/--cpu-throttle-pct/--mem-pressure-pct/--oom-kill/--slow-disk-ms) do not apply to [cluster] manifests; declare cluster faults via [cluster].preset or [[cluster.faults]]"
                    );
                }
                let gate_accel = resolve_gate_accel(accel);
                let (cl_cfg, cl_base_disk, cl_redactor) = resolve_cluster_byo_from_toml(
                    &assets,
                    &cache_dir,
                    cfg_dir,
                    &work_out,
                    cl_toml,
                    cfg_toml.workload,
                    cfg_toml.properties,
                    strict_properties,
                    canonical_config_sha256,
                    gate_accel,
                    fs_override,
                    vcpus,
                    &env_overrides,
                    &parsed_gate_env,
                    false,
                )?;
                let is_fuzz_cluster = cl_cfg.fuzz.is_some();

                let report = run_cluster_byo_gate_with_redactor(
                    &assets,
                    &cl_base_disk,
                    &cl_cfg,
                    &cl_redactor,
                )
                .await?;
                if let Some(tv) = report.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &cl_redactor)?;
                    if let Some(md_path) = markdown.as_deref() {
                        write_check_md_atomic(md_path, tv, &cl_redactor)?;
                    }
                }
                if let Some(rp) = report_out.as_deref() {
                    let input = nemesis_oracle::load_report_input_from_dir(&work_out, &cl_redactor)?;
                    nemesis_oracle::write_html_report_atomic(rp, &input, &cl_redactor)?;
                }
                let is_inconclusive = report
                    .trial_verdict
                    .as_ref()
                    .is_some_and(|tv| tv.is_inconclusive());
                if json {
                    print_scrubbed_json(&report, &cl_redactor)?;
                } else {
                    let st = if report.passed {
                        "PASS"
                    } else if is_inconclusive {
                        "INCONCLUSIVE"
                    } else {
                        "BUG CAUGHT"
                    };
                    if is_fuzz_cluster {
                        println!(
                            "[GATE CLUSTER FUZZ {st}] cluster={} nodes={} accel={:?} fuzz_ops={}/{} faults_executed={} wall={:.2}s",
                            report.target_name,
                            cl_cfg.nodes.len(),
                            report.accel,
                            report.summary.fuzz_ops_committed,
                            report.summary.fuzz_ops_executed,
                            report.summary.faults_executed,
                            (report.summary.total_wall_ms as f64) / 1000.0
                        );
                    } else {
                        println!(
                            "[GATE CLUSTER {st}] cluster={} nodes={} accel={:?} receipts={} faults_executed={} wall={:.2}s",
                            report.target_name,
                            cl_cfg.nodes.len(),
                            report.accel,
                            report.summary.receipts_captured,
                            report.summary.faults_executed,
                            (report.summary.total_wall_ms as f64) / 1000.0
                        );
                    }
                    if let Some(reason) = report
                        .trial_verdict
                        .as_ref()
                        .and_then(|tv| tv.inconclusive_reason.as_deref())
                    {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            cl_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    for v in &report.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            cl_redactor.scrub_untrusted_output(&v.message)
                        );
                    }
                    if let Some(sp) = &report.saved_seed {
                        println!(
                            "  Cluster seed saved: {sp} -> replay via `nemesis replay {sp}` or verify fix via `nemesis verify-fix {sp} --config {}`",
                            config_file.display()
                        );
                    }
                }
                return Ok(if report.passed {
                    ExitCode::SUCCESS
                } else if is_inconclusive {
                    ExitCode::from(3)
                } else {
                    ExitCode::from(2)
                });
            }

            // Route A: Zero-Adapter HTTP Service Mode (`[service]`)
            if let Some(mut svc_toml) = cfg_toml.service {
                if cfg_toml.target.is_some() {
                    bail!("nemesis.toml cannot define both [service] and [target]");
                }
                pack::validate_target_name(&svc_toml.name)?;
                let mut seen_names = BTreeSet::new();
                seen_names.insert(svc_toml.name.clone());
                for sc in &svc_toml.sidecars {
                    pack::validate_target_name(&sc.name)?;
                    if !seen_names.insert(sc.name.clone()) {
                        bail!(
                            "duplicate container/service name {:?} across [service] and [[service.sidecars]]",
                            sc.name
                        );
                    }
                }
                anyhow::ensure!(
                    svc_toml.port.is_none_or(|p| p > 0),
                    "[service].port must be > 0"
                );
                anyhow::ensure!(
                    svc_toml.vcpus.is_none_or(|v| (1..=4).contains(&v)),
                    "[service].vcpus must be in 1..=4"
                );
                anyhow::ensure!(cfg_toml.workload.ops > 0, "[workload].ops must be >= 1");
                anyhow::ensure!(
                    cfg_toml.faults.branches_per_barrier > 0,
                    "[faults].branches_per_barrier must be >= 1"
                );
                let gate_accel = resolve_gate_accel(accel);
                let tools_out = work_out.join(format!("{}.tools.img", svc_toml.name));

                let mut resolved_sidecars = Vec::with_capacity(svc_toml.sidecars.len());
                let mut needs_large_disk = false;
                for sc in &svc_toml.sidecars {
                    if let Some(sc_img_spec) = &sc.image {
                        let imported = pack::resolve_oci_spec(&cache_dir, Some(cfg_dir), sc_img_spec)
                            .with_context(|| {
                                format!("failed resolving OCI image for sidecar {:?}", sc.name)
                            })?;
                        let merged = pack::merge_oci_container_config(
                            &imported,
                            if sc.program.is_empty() {
                                None
                            } else {
                                Some(sc.program.as_str())
                            },
                            &sc.args,
                            &sc.env,
                            if sc.working_dir.is_empty() {
                                None
                            } else {
                                Some(sc.working_dir.as_str())
                            },
                            if sc.user.is_empty() {
                                None
                            } else {
                                Some(sc.user.as_str())
                            },
                            &sc.data_mounts,
                        )?;
                        if pack::is_db_container_merged(&sc.name, sc.image.as_deref(), &merged) {
                            needs_large_disk = true;
                        }
                        resolved_sidecars.push(nemesis_oracle::HttpSidecarSpec {
                            name: sc.name.clone(),
                            program: merged.program,
                            args: merged.args,
                            env: merged.env,
                            ready_tcp: sc.ready_tcp.clone(),
                            image: sc.image.clone(),
                            erofs_img: Some(merged.erofs_img),
                            erofs_sha256: Some(merged.erofs_sha256),
                            working_dir: merged.working_dir,
                            user: merged.user,
                            data_mounts: merged.data_mounts,
                            ready_cmd: sc.ready_cmd.clone(),
                            ready_timeout_ms: sc.ready_timeout_ms,
                        });
                    } else {
                        if pack::is_db_sidecar(sc) {
                            needs_large_disk = true;
                        }
                        resolved_sidecars.push(sc.clone());
                    }
                }

                let workload_modes = usize::from(cfg_toml.workload.webhook.is_some())
                    + usize::from(cfg_toml.workload.byo.is_some())
                    + usize::from(cfg_toml.workload.fuzz.is_some());
                if workload_modes > 1 {
                    bail!(
                        "[workload.webhook], [workload.byo], and [workload.fuzz] are mutually exclusive"
                    );
                }
                if cfg_toml.workload.byo.is_none() && svc_toml.port.is_none() {
                    bail!(
                        "[service].port is required for ledger/webhook/fuzz workloads (only [workload.byo] allows omitting port)"
                    );
                }
                if cfg_toml.workload.byo.is_none() && svc_toml.oneshot {
                    bail!("[service].oneshot = true is only supported with [workload.byo]");
                }
                let byo_scripts_dir_host = if let Some(rel_sdir) = cfg_toml
                    .workload
                    .byo
                    .as_ref()
                    .and_then(|b| b.scripts_dir.as_deref())
                {
                    Some(resolve_confined_rel_path(cfg_dir, rel_sdir)?)
                } else {
                    None
                };

                let mut resolved_mocks = Vec::with_capacity(svc_toml.mocks.len());
                let mut seen_mock_names = std::collections::BTreeSet::new();
                for tm in &svc_toml.mocks {
                    let expanded = pack::expand_toml_mock_server(tm)?;
                    if !seen_mock_names.insert(expanded.name.clone()) {
                        bail!("duplicate [[service.mocks]] name {:?}", expanded.name);
                    }
                    resolved_mocks.push(expanded);
                }

                let expanded_headers = pack::expand_env_placeholders(&svc_toml.headers)
                    .with_context(|| {
                        format!(
                            "failed expanding `${{ENV}}` placeholders in [service].headers for {:?}",
                            svc_toml.name
                        )
                    })?;
                let mut svc_env_expanded = pack::expand_env_placeholders(&svc_toml.env)
                    .with_context(|| {
                        format!(
                            "failed expanding `${{ENV}}` placeholders in [service].env for {:?}",
                            svc_toml.name
                        )
                    })?;
                for (k, v) in &parsed_gate_env {
                    svc_env_expanded.insert(k.clone(), v.clone());
                }
                svc_toml.env = svc_env_expanded;
                if let Some(ref mut fuzz_cfg) = cfg_toml.workload.fuzz {
                    fuzz_cfg.validate()?;
                    fuzz_cfg.headers =
                        pack::expand_env_placeholders(&fuzz_cfg.headers).with_context(|| {
                            format!(
                                "failed expanding `${{ENV}}` placeholders in [workload.fuzz].headers for {:?}",
                                svc_toml.name
                            )
                        })?;
                }
                if let Some(ref mut byo_cfg) = cfg_toml.workload.byo {
                    byo_cfg.env = pack::expand_env_placeholders(&byo_cfg.env).with_context(|| {
                        format!(
                            "failed expanding `${{ENV}}` placeholders in [workload.byo].env for {:?}",
                            svc_toml.name
                        )
                    })?;
                    for (k, v) in &parsed_gate_env {
                        byo_cfg.env.insert(k.clone(), v.clone());
                    }
                }
                let mut is_container_service = resolved_sidecars.iter().any(|s| s.erofs_img.is_some());
                let (service_spec, byo_scripts_sha256) = match (&svc_toml.binary, &svc_toml.pack_dir, &svc_toml.image) {
                    (Some(bin_rel), None, None) => {
                        let bin_path = resolve_confined_rel_path(cfg_dir, bin_rel)?;
                        dx::assert_binary_microvm_compatible(&bin_path)?;
                        let (tp, sha, scripts_sha, _) = pack::build_service_and_scripts_pack(
                            &cache_dir,
                            Some(&bin_path),
                            None,
                            byo_scripts_dir_host.as_deref(),
                            &tools_out,
                            svc_toml.size_mb,
                        )?;
                        let mem_mb = svc_toml.memory_mb.unwrap_or(if needs_large_disk {
                            1024
                        } else if is_container_service {
                            512
                        } else {
                            256
                        });
                        let spec = HttpServiceSpec {
                            name: svc_toml.name.clone(),
                            tools_img: tp.to_string_lossy().into_owned(),
                            tools_sha256: Some(sha),
                            program: "bin/app".to_string(),
                            args: svc_toml.args,
                            env: svc_toml.env,
                            port: svc_toml.port,
                            health: svc_toml.health.or_else(|| {
                                if cfg_toml.workload.byo.is_none() {
                                    Some("GET /healthz".to_string())
                                } else {
                                    None
                                }
                            }),
                            oneshot: svc_toml.oneshot,
                            memory_mb: mem_mb,
                            vcpus: svc_toml.vcpus.unwrap_or(1).clamp(1, 4),
                            sidecars: resolved_sidecars,
                            mocks: resolved_mocks,
                            erofs_img: None,
                            erofs_sha256: None,
                            working_dir: String::new(),
                            user: String::new(),
                            data_mounts: Vec::new(),
                            ready_cmd: svc_toml.ready_cmd,
                            ready_timeout_ms: svc_toml.ready_timeout_ms,
                            headers: expanded_headers,
                            setup_cmd: svc_toml.setup_cmd,
                            monotonic_offset_ms: svc_toml.monotonic_offset_ms,
                        };
                        (spec, scripts_sha)
                    }
                    (None, Some(dir_rel), None) => {
                        let pack_src = resolve_confined_rel_path(cfg_dir, dir_rel)?;
                        let prog_str = svc_toml
                            .program
                            .clone()
                            .unwrap_or_else(|| "bin/app".to_string());
                        let prog_host = resolve_confined_rel_path(&pack_src, &prog_str)?;
                        if prog_host.is_file() {
                            dx::assert_binary_microvm_compatible(&prog_host)?;
                        }
                        for sc in &resolved_sidecars {
                            if sc.erofs_img.is_none() && !sc.program.starts_with('/') {
                                let sc_host = resolve_confined_rel_path(&pack_src, &sc.program)?;
                                if sc_host.is_file() {
                                    dx::assert_binary_microvm_compatible(&sc_host)?;
                                }
                            }
                        }
                        let (tp, sha, scripts_sha, _) = pack::build_service_and_scripts_pack(
                            &cache_dir,
                            None,
                            Some(&pack_src),
                            byo_scripts_dir_host.as_deref(),
                            &tools_out,
                            svc_toml.size_mb,
                        )?;
                        let mem_mb = svc_toml.memory_mb.unwrap_or(if needs_large_disk {
                            1024
                        } else if is_container_service {
                            512
                        } else {
                            256
                        });
                        let spec = HttpServiceSpec {
                            name: svc_toml.name.clone(),
                            tools_img: tp.to_string_lossy().into_owned(),
                            tools_sha256: Some(sha),
                            program: prog_str,
                            args: svc_toml.args,
                            env: svc_toml.env,
                            port: svc_toml.port,
                            health: svc_toml.health.or_else(|| {
                                if cfg_toml.workload.byo.is_none() {
                                    Some("GET /healthz".to_string())
                                } else {
                                    None
                                }
                            }),
                            oneshot: svc_toml.oneshot,
                            memory_mb: mem_mb,
                            vcpus: svc_toml.vcpus.unwrap_or(1).clamp(1, 4),
                            sidecars: resolved_sidecars,
                            mocks: resolved_mocks,
                            erofs_img: None,
                            erofs_sha256: None,
                            working_dir: String::new(),
                            user: String::new(),
                            data_mounts: Vec::new(),
                            ready_cmd: svc_toml.ready_cmd,
                            ready_timeout_ms: svc_toml.ready_timeout_ms,
                            headers: expanded_headers,
                            setup_cmd: svc_toml.setup_cmd,
                            monotonic_offset_ms: svc_toml.monotonic_offset_ms,
                        };
                        (spec, scripts_sha)
                    }
                    (None, None, Some(img_spec)) => {
                        is_container_service = true;
                        let imported = pack::resolve_oci_spec(&cache_dir, Some(cfg_dir), img_spec)
                            .with_context(|| {
                                format!("failed resolving OCI image for [service] {:?}", svc_toml.name)
                            })?;
                        let merged = pack::merge_oci_container_config_opts(
                            &imported,
                            svc_toml.program.as_deref(),
                            &svc_toml.args,
                            &svc_toml.env,
                            svc_toml.working_dir.as_deref(),
                            svc_toml.user.as_deref(),
                            &svc_toml.data_mounts,
                            svc_toml.oneshot,
                        )?;
                        if pack::is_db_container_merged(&svc_toml.name, Some(img_spec), &merged) {
                            needs_large_disk = true;
                        }
                        let (tools_img_str, tools_sha_opt, scripts_sha) =
                            if let Some(sdir) = byo_scripts_dir_host.as_deref() {
                                let (tp, tsha, ssha, _) = pack::build_service_and_scripts_pack(
                                    &cache_dir,
                                    None,
                                    None,
                                    Some(sdir),
                                    &tools_out,
                                    svc_toml.size_mb,
                                )?;
                                (tp.to_string_lossy().into_owned(), Some(tsha), ssha)
                            } else {
                                (String::new(), None, None)
                            };
                        let mem_mb = svc_toml.memory_mb.unwrap_or(if needs_large_disk {
                            1024
                        } else {
                            512
                        });
                        let spec = HttpServiceSpec {
                            name: svc_toml.name.clone(),
                            tools_img: tools_img_str,
                            tools_sha256: tools_sha_opt,
                            program: merged.program,
                            args: merged.args,
                            env: merged.env,
                            port: svc_toml.port,
                            health: svc_toml.health.or_else(|| {
                                if cfg_toml.workload.byo.is_none() {
                                    Some("GET /healthz".to_string())
                                } else {
                                    None
                                }
                            }),
                            oneshot: svc_toml.oneshot,
                            memory_mb: mem_mb,
                            vcpus: svc_toml.vcpus.unwrap_or(1).clamp(1, 4),
                            sidecars: resolved_sidecars,
                            mocks: resolved_mocks,
                            erofs_img: Some(merged.erofs_img),
                            erofs_sha256: Some(merged.erofs_sha256),
                            working_dir: merged.working_dir,
                            user: merged.user,
                            data_mounts: merged.data_mounts,
                            ready_cmd: svc_toml.ready_cmd,
                            ready_timeout_ms: svc_toml.ready_timeout_ms,
                            headers: expanded_headers,
                            setup_cmd: svc_toml.setup_cmd,
                            monotonic_offset_ms: svc_toml.monotonic_offset_ms,
                        };
                        (spec, scripts_sha)
                    }
                    _ => bail!("[service] must set exactly one of `binary`, `pack_dir`, or `image`"),
                };
                let _ = is_container_service;
                let svc_redactor = build_http_service_redactor(&service_spec);

                let svc_fs = svc_toml.fs;
                // Select matching base disk: XFS 320 MiB if `fs = "xfs"`, else 256 MiB ext4 for DB sidecars or 32 MiB ext4.
                let svc_base_disk = if svc_fs == FsType::Xfs {
                    Arc::new(load_base_disk_for_fs(&assets, FsType::Xfs)?)
                } else if needs_large_disk {
                    let p256 = assets.base_ext4_256m().ok_or_else(|| {
                        anyhow::anyhow!(
                            "database sidecar requires guest/base-ext4-256m.img — run `./scripts/build-guest.sh`"
                        )
                    })?;
                    Arc::new(BaseDisk::from_file(&p256)?)
                } else {
                    Arc::new(base_disk)
                };

                // Replay any checked-in HTTP regression seeds against the PR's newly packed binary/container!
                for reg_rel in &cfg_toml.regressions {
                    let reg_path = resolve_confined_rel_path(cfg_dir, reg_rel)?;
                    let res = replay_http_service_seed(
                        &assets,
                        &svc_base_disk,
                        &reg_path,
                        false,
                        Some(gate_accel),
                        Some(service_spec.clone()),
                    )
                    .await
                    .with_context(|| {
                        format!("HTTP regression seed failed to run: {}", reg_path.display())
                    })?;
                    if res.inconclusive {
                        if let Some(tv) = res.trial_verdict.as_ref() {
                            emit_check_md_if_requested(check_out.as_deref(), tv, &svc_redactor)?;
                        }
                        render_report_out_if_requested(
                            report_out.as_deref(),
                            &work_out,
                            res.trial_verdict.as_ref(),
                            &svc_redactor,
                        )?;
                        if json {
                            print_scrubbed_json(&res, &svc_redactor)?;
                        } else {
                            let detail = res
                                .inconclusive_reason
                                .as_deref()
                                .unwrap_or("oracle budget/coverage precondition unmet");
                            println!(
                                "[GATE HTTP REGRESSION INCONCLUSIVE] regression seed {} was inconclusive: {}",
                                reg_path.display(),
                                svc_redactor.scrub_untrusted_output(detail)
                            );
                        }
                        return Ok(ExitCode::from(3));
                    }
                    if res.reproduced_failure {
                        if let Some(tv) = res.trial_verdict.as_ref() {
                            emit_check_md_if_requested(check_out.as_deref(), tv, &svc_redactor)?;
                        }
                        render_report_out_if_requested(
                            report_out.as_deref(),
                            &work_out,
                            res.trial_verdict.as_ref(),
                            &svc_redactor,
                        )?;
                        if let Some(md_path) = &markdown {
                            let reg_report = HttpGateReport {
                                passed: false,
                                budget_exceeded: false,
                                inconclusive_reason: None,
                                service_name: svc_toml.name.clone(),
                                accel: gate_accel,
                                live_transfers_attempted: 0,
                                live_transfers_committed: 0,
                                crash_states_evaluated: 1,
                                crash_states_failed: 1,
                                barriers_captured: 0,
                                wall_ms: res.wall_ms,
                                violations: res.violations.clone(),
                                failure_signature: None,
                                saved_seed: Some(reg_path.display().to_string()),
                                has_exact_disk_patch: reg_path
                                    .with_extension("seed.cow.json")
                                    .is_file(),
                                trial_verdict: res.trial_verdict.clone(),
                            };
                            let md = dx::render_http_gate_markdown(
                                &reg_report,
                                &config_file,
                                &svc_redactor,
                            );
                            fs::write(md_path, md)?;
                        }
                        if json {
                            print_scrubbed_json(&res, &svc_redactor)?;
                        } else {
                            println!(
                                "[GATE HTTP REGRESSION] PR re-introduced bug from {}",
                                reg_path.display()
                            );
                            for v in &res.violations {
                                println!(
                                    "  VIOLATION [{:?}]: {}",
                                    v.kind,
                                    svc_redactor.scrub_untrusted_output(&v.message)
                                );
                            }
                        }
                        return Ok(ExitCode::from(2));
                    }
                }

                let desired_jobs = jobs.unwrap_or_else(|| {
                    let d = default_parallel_jobs();
                    if matches!(gate_accel, VmAccel::TcgIcount | VmAccel::TcgFast) {
                        d.min(2)
                    } else {
                        d
                    }
                });
                let safe_jobs = cap_jobs_for_memory(desired_jobs, service_spec.memory_mb);

                let is_oneshot_svc = service_spec.oneshot;
                let is_byo_svc = cfg_toml.workload.byo.is_some();
                let is_fuzz_svc = cfg_toml.workload.fuzz.is_some();
                if is_oneshot_svc {
                    cfg_toml.faults.network_chaos = false;
                }
                let gate_cfg = HttpGateConfig {
                    service: service_spec,
                    workload: HttpLedgerWorkloadSpec {
                        ops: cfg_toml.workload.ops as usize,
                        accounts: cfg_toml.workload.accounts,
                        initial_balance: cfg_toml.workload.initial_balance,
                        min_balance: cfg_toml.workload.min_balance,
                        workload_seed: cfg_toml.workload.workload_seed,
                        http: cfg_toml.workload.http,
                    },
                    webhook: cfg_toml.workload.webhook,
                    byo: cfg_toml.workload.byo,
                    fuzz: cfg_toml.workload.fuzz,
                    byo_scripts_sha256,
                    faults: cfg_toml.faults,
                    properties: cfg_toml.properties,
                    strict_properties,
                    sqlite_integrity_check: cfg_toml.oracle.sqlite_integrity_check,
                    accel: gate_accel,
                    fs_type: svc_fs,
                    jobs: safe_jobs,
                    config_sha256: Some(canonical_config_sha256),
                    out_dir: Some(work_out.clone()),
                };

                let report = run_http_service_gate(&assets, &svc_base_disk, &gate_cfg).await?;
                if let Some(tv) = report.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &svc_redactor)?;
                }
                if let Some(rp) = report_out.as_deref() {
                    let input = nemesis_oracle::load_report_input_from_dir(&work_out, &svc_redactor)?;
                    nemesis_oracle::write_html_report_atomic(rp, &input, &svc_redactor)?;
                }
                if let Some(md_path) = markdown {
                    let md = dx::render_http_gate_markdown(&report, &config_file, &svc_redactor);
                    fs::write(&md_path, md)?;
                }
                let is_inconclusive = report
                    .trial_verdict
                    .as_ref()
                    .map(|tv| tv.is_inconclusive())
                    .unwrap_or(report.budget_exceeded && report.violations.is_empty());
                if json {
                    print_scrubbed_json(&report, &svc_redactor)?;
                } else {
                    let st = if report.passed {
                        "PASS"
                    } else if is_inconclusive {
                        "INCONCLUSIVE"
                    } else {
                        "BUG CAUGHT"
                    };
                    let mode_tag = if is_oneshot_svc {
                        "CLI"
                    } else if is_byo_svc {
                        "BYO"
                    } else if is_fuzz_svc {
                        "FUZZ"
                    } else {
                        "HTTP"
                    };
                    println!(
                        "[GATE {mode_tag} {st}] service={} accel={:?} live_committed={} crash_states={} failed={} barriers={} wall={:.2}s",
                        report.service_name,
                        report.accel,
                        report.live_transfers_committed,
                        report.crash_states_evaluated,
                        report.crash_states_failed,
                        report.barriers_captured,
                        (report.wall_ms as f64) / 1000.0
                    );
                    if let Some(note) = report
                        .trial_verdict
                        .as_ref()
                        .and_then(|tv| tv.coverage.partial_coverage_note.as_deref())
                    {
                        println!(
                            "  PARTIAL COVERAGE (TCG): {}",
                            svc_redactor.scrub_untrusted_output(note)
                        );
                    }
                    if let Some(reason) = &report.inconclusive_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            svc_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    for v in &report.violations {
                        println!(
                            "  VIOLATION [{:?}]: {}",
                            v.kind,
                            svc_redactor.scrub_untrusted_output(&v.message)
                        );
                    }
                    if let Some(sp) = &report.saved_seed {
                        println!("  Bug seed saved: {sp} -> replay via `nemesis replay {sp}`");
                    }
                }
                return Ok(if report.passed {
                    ExitCode::SUCCESS
                } else if is_inconclusive {
                    ExitCode::from(3)
                } else {
                    ExitCode::from(2)
                });
            }

            // Route B: Legacy GenericPack Mode (`[target]`)
            let target_toml = cfg_toml.target.ok_or_else(|| {
                anyhow::anyhow!("nemesis.toml must define either `[service]` or `[target]`")
            })?;

            // Validate TOML & CLI inputs strictly before executing any VMs!
            pack::validate_target_name(&target_toml.name)?;
            validate_common_args(cfg_toml.workload.ops, None, cfg_toml.workload.value_bytes, None)?;
            if cfg_toml.sweep.branches_per_barrier == 0 {
                bail!("nemesis.toml sweep.branches_per_barrier must be >= 1");
            }
            if cfg_toml.sweep.nested_crash && cfg_toml.sweep.max_nested_barriers == 0 {
                bail!("nemesis.toml sweep.max_nested_barriers must be >= 1 when nested_crash = true");
            }

            // 2. Pack PR's target directory FIRST into work_out/<name>.tools.img so BOTH regressions
            //    and the new sweep test the PR's actual build!
            let pack_src = resolve_confined_rel_path(cfg_dir, &target_toml.pack_dir)?;
            let adapter_host = resolve_confined_rel_path(&pack_src, &target_toml.adapter)?;
            if adapter_host.is_file() {
                dx::assert_binary_microvm_compatible(&adapter_host)?;
            }
            let tools_out = work_out.join(format!("{}.tools.img", target_toml.name));
            let (tools_path, tools_sha, _) = pack::build_tools_pack(
                &cache_dir,
                &pack_src,
                &tools_out,
                target_toml.size_mb,
            )?;

            let target_spec = TargetSpec::GenericPack {
                name: target_toml.name.clone(),
                tools_img: tools_path.to_string_lossy().into_owned(),
                tools_sha256: Some(tools_sha),
                adapter: target_toml.adapter.clone(),
                config_json: target_toml.config_json.clone(),
                mix_deletes: target_toml.mix_deletes,
                memory_mb: target_toml.memory_mb,
            };

            // 3. Re-test checked-in regression seeds against the PR's newly packed image (`FullEndToEnd`):
            //    a previously fixed bug MUST NOT regress (i.e., `res.reproduced_failure` MUST be false!).
            for reg_rel in &cfg_toml.regressions {
                let reg_path = resolve_confined_rel_path(cfg_dir, reg_rel)?;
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
                if res.inconclusive {
                    if let Some(tv) = res.trial_verdict.as_ref() {
                        emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
                    }
                    render_report_out_if_requested(
                        report_out.as_deref(),
                        &work_out,
                        res.trial_verdict.as_ref(),
                        &default_redactor,
                    )?;
                    if let Some(md_path) = &markdown {
                        let md = dx::render_pack_gate_markdown(
                            &target_toml.name,
                            false,
                            res.inconclusive_reason.as_deref(),
                            &format!("{resolved_accel:?}"),
                            0,
                            0,
                            res.wall_ms,
                            &[],
                            Some(&reg_path.display().to_string()),
                            &default_redactor,
                        );
                        fs::write(md_path, md)?;
                    }
                    if json {
                        print_scrubbed_json(&res, &default_redactor)?;
                    } else {
                        let detail = res
                            .inconclusive_reason
                            .as_deref()
                            .unwrap_or("coverage precondition unmet");
                        println!(
                            "[GATE REGRESSION INCONCLUSIVE] regression seed {} was inconclusive: {}",
                            reg_path.display(),
                            default_redactor.scrub_untrusted_output(detail)
                        );
                    }
                    return Ok(ExitCode::from(3));
                }
                if res.reproduced_failure {
                    if let Some(tv) = res.trial_verdict.as_ref() {
                        emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
                    }
                    render_report_out_if_requested(
                        report_out.as_deref(),
                        &work_out,
                        res.trial_verdict.as_ref(),
                        &default_redactor,
                    )?;
                    if let Some(md_path) = &markdown {
                        let md = dx::render_pack_gate_markdown(
                            &target_toml.name,
                            false,
                            None,
                            &format!("{resolved_accel:?}"),
                            0,
                            1,
                            res.wall_ms,
                            &res.verdict.violations,
                            Some(&reg_path.display().to_string()),
                            &default_redactor,
                        );
                        fs::write(md_path, md)?;
                    }
                    if json {
                        print_scrubbed_json(&res, &default_redactor)?;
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
            let target_fs = target_toml.fs;
            let pack_base_disk = if target_fs == FsType::Xfs {
                load_base_disk_for_fs(&assets, FsType::Xfs)?
            } else {
                base_disk
            };
            if resolved_accel == VmAccel::Kvm {
                let resolved_jobs = jobs.unwrap_or_else(default_parallel_jobs);
                let sweep_cfg = SweepConfig {
                    target: target_spec,
                    accel: VmAccel::Kvm,
                    fs_type: target_fs,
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
                let (summary, fail_opt) =
                    run_barrier_sweep(&assets, &pack_base_disk, sweep_cfg).await?;
                if let Some(tv) = summary.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
                }
                render_report_out_if_requested(
                    report_out.as_deref(),
                    &work_out,
                    summary.trial_verdict.as_ref(),
                    &default_redactor,
                )?;
                let is_inconclusive = summary
                    .trial_verdict
                    .as_ref()
                    .is_some_and(|tv| tv.is_inconclusive());
                let inc_reason = summary
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.as_deref());
                if let Some(md_path) = &markdown {
                    let viols = fail_opt
                        .as_ref()
                        .map(|f| f.report.verdict.violations.as_slice())
                        .unwrap_or(&[]);
                    let md = dx::render_pack_gate_markdown(
                        &summary.target.short_name(),
                        summary.failed_states == 0 && !is_inconclusive,
                        inc_reason,
                        "KVM",
                        summary.passed_states,
                        summary.failed_states,
                        summary.total_wall_ms,
                        viols,
                        summary.first_bug_seed_path.as_deref(),
                        &default_redactor,
                    );
                    fs::write(md_path, md)?;
                }
                if json {
                    print_scrubbed_json(&summary, &default_redactor)?;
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
                    if let Some(reason) = inc_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            default_redactor.scrub_untrusted_output(reason)
                        );
                    }
                    if let Some(sp) = &summary.first_bug_seed_path {
                        println!("  Bug seed saved: {sp}");
                    }
                }
                Ok(if summary.failed_states > 0 {
                    ExitCode::from(2)
                } else if is_inconclusive {
                    ExitCode::from(3)
                } else {
                    ExitCode::SUCCESS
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
                    accel: resolved_accel,
                    fs_type: target_fs,
                    freeze_before_flush: None,
                    fault_schedule: None,
                    nested_crash: None,
                    fill_disk_after_op: None,
                    fill_disk_leave_bytes: None,
                    release_disk_before_crash: false,
                    continue_after_fault: false,
                    clock_step_ms: None,
                    vm_pause_ms: None,
                };
                let trial = run_trial(&assets, &pack_base_disk, target_spec, wl, crash).await?;
                if let Some(tv) = trial.report.trial_verdict.as_ref() {
                    emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
                }
                let is_inconclusive = trial
                    .report
                    .trial_verdict
                    .as_ref()
                    .is_some_and(|tv| tv.is_inconclusive());
                let inc_reason = trial
                    .report
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.as_deref());
                let seed_out = work_out.join("bug.seed");
                if !trial.report.passed && !is_inconclusive {
                    trial.write_bug_seed(&seed_out, true)?;
                    trial.write_trace_jsonl(&work_out.join("trace.jsonl"))?;
                }
                render_report_out_if_requested(
                    report_out.as_deref(),
                    &work_out,
                    trial.report.trial_verdict.as_ref(),
                    &default_redactor,
                )?;
                if let Some(md_path) = &markdown {
                    let seed_s = if trial.report.passed || is_inconclusive {
                        None
                    } else {
                        Some(seed_out.display().to_string())
                    };
                    let md = dx::render_pack_gate_markdown(
                        &trial.report.target.short_name(),
                        trial.report.passed,
                        inc_reason,
                        &format!("{resolved_accel:?}"),
                        usize::from(trial.report.passed),
                        usize::from(!trial.report.passed && !is_inconclusive),
                        trial.report.total_wall_ms,
                        &trial.report.verdict.violations,
                        seed_s.as_deref(),
                        &default_redactor,
                    );
                    fs::write(md_path, md)?;
                }
                if json {
                    print_scrubbed_json(&trial.report, &default_redactor)?;
                } else {
                    let st = if trial.report.passed {
                        "PASS"
                    } else if is_inconclusive {
                        "INCONCLUSIVE"
                    } else {
                        "BUG CAUGHT"
                    };
                    println!(
                        "[GATE TCG {st}] target={} ack={}/{} recovered={} wall={}ms",
                        trial.report.target.short_name(),
                        trial.report.acked_op_count,
                        trial.report.workload.total_ops,
                        trial.report.recovered_count,
                        trial.report.total_wall_ms
                    );
                    if let Some(reason) = inc_reason {
                        println!(
                            "  INCONCLUSIVE REASON: {}",
                            default_redactor.scrub_untrusted_output(reason)
                        );
                    }
                }
                Ok(if trial.report.passed {
                    ExitCode::SUCCESS
                } else if is_inconclusive {
                    ExitCode::from(3)
                } else {
                    ExitCode::from(2)
                })
            }
        }
        Commands::Cluster {
            tools_img,
            name,
            adapter,
            client_adapter,
            server_config,
            nodes,
            server_memory_mb,
            vcpus,
            data_disk_img,
            ops,
            clients,
            keys,
            write_pct,
            cas_pct,
            op_timeout_ms,
            settle_ms,
            preset,
            schedule_file,
            seed,
            accel,
            fs,
            run_pack_verify,
            out_dir,
            json,
        } => {
            anyhow::ensure!((1..=5).contains(&nodes), "--nodes must be in 1..=5");
            anyhow::ensure!(
                server_memory_mb >= 64,
                "--server-memory-mb must be >= 64 (got {server_memory_mb})"
            );
            anyhow::ensure!(ops >= 1, "--ops must be >= 1");
            anyhow::ensure!(clients >= 1, "--clients must be >= 1");
            anyhow::ensure!(keys >= 1, "--keys must be >= 1");
            anyhow::ensure!(
                write_pct.saturating_add(cas_pct) <= 100,
                "--write-pct ({write_pct}) + --cas-pct ({cas_pct}) cannot exceed 100"
            );
            let fs_type: FsType = fs.into();
            assets.validate()?;
            let base_disk = Arc::new(load_base_disk_for_fs(&assets, fs_type)?);
            let fault_schedule = if let Some(sf) = schedule_file {
                let raw = fs::read_to_string(&sf)?;
                serde_json::from_str::<ClusterFaultSchedule>(&raw)?
            } else {
                preset_cluster_schedule(&preset, seed, ops)?
            };
            let cfg = ClusterTrialConfig {
                topology: ClusterTopologySpec {
                    server_nodes: (1..=nodes).collect(),
                    client_node: 10,
                    server_memory_mb,
                    client_memory_mb: 192,
                    server_vcpus: vcpus.clamp(1, 4),
                },
                target: ClusterTargetSpec {
                    name,
                    tools_img: tools_img.to_string_lossy().into_owned(),
                    adapter,
                    server_config_json: server_config,
                    client_adapter,
                    cluster_settle_ms: settle_ms,
                    run_pack_verify,
                    data_disk_img: data_disk_img.map(|p| p.to_string_lossy().into_owned()),
                },
                workload: ClusterWorkloadSpec {
                    workload_seed: seed,
                    num_clients: clients,
                    total_ops: ops,
                    key_space: keys,
                    op_timeout_ms,
                    write_pct,
                    cas_pct,
                },
                fault_schedule,
                accel: VmAccel::from(accel),
                fs_type,
                properties: nemesis_oracle::PropertyConfig::default(),
                strict_properties: false,
                out_dir,
            };
            let report = run_cluster_trial(&assets, &base_disk, &cfg).await?;
            if let Some(tv) = report.trial_verdict.as_ref() {
                emit_check_md_if_requested(check_out.as_deref(), tv, &default_redactor)?;
            }
            let is_inconclusive = report
                .trial_verdict
                .as_ref()
                .map(|tv| tv.is_inconclusive())
                .unwrap_or(report.budget_exceeded && report.violations.is_empty());
            if json {
                print_scrubbed_json(&report, &default_redactor)?;
            } else {
                let st = if report.passed {
                    "PASS"
                } else if is_inconclusive {
                    "INCONCLUSIVE"
                } else {
                    "BUG CAUGHT"
                };
                println!(
                    "[CLUSTER {st}] target={} nodes={} ops={} (ok={} indet={} err={}) boot={}ms total={}ms",
                    report.target_name,
                    nodes,
                    report.summary.ops_attempted,
                    report.summary.ops_ok,
                    report.summary.ops_indeterminate,
                    report.summary.ops_err,
                    report.summary.boot_wall_ms,
                    report.summary.total_wall_ms
                );
                for v in &report.violations {
                    println!(
                        "  VIOLATION [{:?}]: {}",
                        v.kind,
                        default_redactor.scrub_untrusted_output(&v.message)
                    );
                }
                if report.budget_exceeded {
                    println!("  ORACLE BUDGET EXCEEDED: {:?}", report.linearizability);
                }
                if let Some(reason) = report
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.as_deref())
                {
                    println!(
                        "  INCONCLUSIVE REASON: {}",
                        default_redactor.scrub_untrusted_output(reason)
                    );
                }
                if let Some(sp) = &report.saved_seed {
                    println!("  Cluster seed saved: {sp} -> replay via `nemesis replay {sp}`");
                }
            }
            Ok(if report.passed {
                ExitCode::SUCCESS
            } else if is_inconclusive {
                ExitCode::from(3)
            } else {
                ExitCode::from(2)
            })
        }
        Commands::Hunt {
            config,
            target,
            branches,
            jobs,
            vcpus,
            seed,
            accel,
            fs,
            env_overrides,
            strict_properties,
            out,
            report_out,
            json,
        } => {
            assets.validate()?;
            let parsed_hunt_env = parse_env_overrides(&env_overrides)?;
            let mut props = nemesis_oracle::PropertyConfig::default();
            let mut target_name = target.clone();
            let fs_override: Option<FsType> = fs.map(Into::into);
            let mut fs_type: FsType = fs_override.unwrap_or(FsType::Ext4);
            let mut ram_dir = None;
            let mut eff_branches = branches.unwrap_or(9);
            let mut eff_jobs = jobs.unwrap_or(4);
            let mut service_gate_opt: Option<HttpGateConfig> = None;
            let mut base_disk_override: Option<Arc<BaseDisk>> = None;
            let mut eff_mem_mb = 256u32;
            let mut eff_vcpus = vcpus.unwrap_or(1).clamp(1, 4);
            let mut hunt_redactor = default_redactor.clone();
            hunt_redactor.ingest_raw_cli_env(&env_overrides);

            if let Some(cfg_path) = config.as_deref() {
                let raw = fs::read_to_string(cfg_path)
                    .with_context(|| format!("failed reading {}", cfg_path.display()))?;
                let mut parsed: pack::NemesisToml = toml::from_str(&raw)
                    .with_context(|| format!("invalid TOML in {}", cfg_path.display()))?;
                let canonical_sha = parsed.compute_canonical_config_sha256()?;
                if strict_properties {
                    parsed.properties.on_unmet_sometimes = nemesis_oracle::PropertySeverity::Fail;
                }
                props = parsed.properties.clone();
                if parsed.multiverse.ram_dir.is_some() {
                    ram_dir = parsed.multiverse.ram_dir.clone();
                }
                if parsed.multiverse.enabled {
                    if branches.is_none() {
                        eff_branches = parsed.multiverse.max_branches;
                    }
                    if jobs.is_none() {
                        eff_jobs = parsed.multiverse.jobs;
                    }
                }

                if let Some(mut svc_toml) = parsed.service {
                    if parsed.target.is_some() || parsed.cluster.is_some() {
                        bail!(
                            "nemesis.toml cannot combine [service] with [target] or [cluster]"
                        );
                    }
                    anyhow::ensure!(
                        svc_toml.vcpus.is_none_or(|v| (1..=4).contains(&v)),
                        "[service].vcpus must be in 1..=4"
                    );
                    let workload_modes = usize::from(parsed.workload.webhook.is_some())
                        + usize::from(parsed.workload.byo.is_some())
                        + usize::from(parsed.workload.fuzz.is_some());
                    if workload_modes > 1 {
                        bail!(
                            "[workload.webhook], [workload.byo], and [workload.fuzz] are mutually exclusive"
                        );
                    }
                    if parsed.workload.byo.is_none() && svc_toml.port.is_none() {
                        bail!(
                            "[service].port is required for ledger/webhook/fuzz workloads (only [workload.byo] allows omitting port)"
                        );
                    }
                    if parsed.workload.byo.is_none() && svc_toml.oneshot {
                        bail!("[service].oneshot = true is only supported with [workload.byo]");
                    }
                    pack::validate_target_name(&svc_toml.name)?;
                    let cfg_dir = cfg_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    fs::create_dir_all(&out)?;
                    let tools_out = out.join(format!("{}.tools.img", svc_toml.name));

                    let mut resolved_sidecars = Vec::with_capacity(svc_toml.sidecars.len());
                    let mut needs_large_disk = false;
                    for sc in &svc_toml.sidecars {
                        if let Some(sc_img_spec) = &sc.image {
                            let imported =
                                pack::resolve_oci_spec(&cache_dir, Some(cfg_dir), sc_img_spec)
                                    .with_context(|| {
                                        format!("failed resolving OCI image for sidecar {:?}", sc.name)
                                    })?;
                            let merged = pack::merge_oci_container_config(
                                &imported,
                                if sc.program.is_empty() {
                                    None
                                } else {
                                    Some(sc.program.as_str())
                                },
                                &sc.args,
                                &sc.env,
                                if sc.working_dir.is_empty() {
                                    None
                                } else {
                                    Some(sc.working_dir.as_str())
                                },
                                if sc.user.is_empty() {
                                    None
                                } else {
                                    Some(sc.user.as_str())
                                },
                                &sc.data_mounts,
                            )?;
                            if pack::is_db_container_merged(&sc.name, sc.image.as_deref(), &merged)
                            {
                                needs_large_disk = true;
                            }
                            resolved_sidecars.push(nemesis_oracle::HttpSidecarSpec {
                                name: sc.name.clone(),
                                program: merged.program,
                                args: merged.args,
                                env: merged.env,
                                ready_tcp: sc.ready_tcp.clone(),
                                image: sc.image.clone(),
                                erofs_img: Some(merged.erofs_img),
                                erofs_sha256: Some(merged.erofs_sha256),
                                working_dir: merged.working_dir,
                                user: merged.user,
                                data_mounts: merged.data_mounts,
                                ready_cmd: sc.ready_cmd.clone(),
                                ready_timeout_ms: sc.ready_timeout_ms,
                            });
                        } else {
                            if pack::is_db_sidecar(sc) {
                                needs_large_disk = true;
                            }
                            resolved_sidecars.push(sc.clone());
                        }
                    }

                    let byo_scripts_dir_host = if let Some(rel_sdir) = parsed
                        .workload
                        .byo
                        .as_ref()
                        .and_then(|b| b.scripts_dir.as_deref())
                    {
                        Some(resolve_confined_rel_path(cfg_dir, rel_sdir)?)
                    } else {
                        None
                    };
                    let mut resolved_mocks = Vec::with_capacity(svc_toml.mocks.len());
                    for tm in &svc_toml.mocks {
                        resolved_mocks.push(pack::expand_toml_mock_server(tm)?);
                    }
                    let expanded_headers = pack::expand_env_placeholders_with_overrides(
                        &svc_toml.headers,
                        &parsed_hunt_env,
                    )?;
                    svc_toml.env = pack::expand_env_placeholders_with_overrides(
                        &svc_toml.env,
                        &parsed_hunt_env,
                    )?;
                    for (k, v) in &parsed_hunt_env {
                        svc_toml.env.insert(k.clone(), v.clone());
                    }
                    if let Some(ref mut fuzz_cfg) = parsed.workload.fuzz {
                        fuzz_cfg.validate()?;
                        fuzz_cfg.headers = pack::expand_env_placeholders_with_overrides(
                            &fuzz_cfg.headers,
                            &parsed_hunt_env,
                        )?;
                    }
                    if let Some(ref mut byo_cfg) = parsed.workload.byo {
                        byo_cfg.env = pack::expand_env_placeholders_with_overrides(
                            &byo_cfg.env,
                            &parsed_hunt_env,
                        )?;
                        for (k, v) in &parsed_hunt_env {
                            byo_cfg.env.insert(k.clone(), v.clone());
                        }
                    }
                    let is_container_sc = resolved_sidecars.iter().any(|s| s.erofs_img.is_some());
                    let (service_spec, byo_scripts_sha256) =
                        match (&svc_toml.binary, &svc_toml.pack_dir, &svc_toml.image) {
                            (Some(bin_rel), None, None) => {
                                let bin_path = resolve_confined_rel_path(cfg_dir, bin_rel)?;
                                dx::assert_binary_microvm_compatible(&bin_path)?;
                                let (tp, sha, scripts_sha, _) =
                                    pack::build_service_and_scripts_pack(
                                        &cache_dir,
                                        Some(&bin_path),
                                        None,
                                        byo_scripts_dir_host.as_deref(),
                                        &tools_out,
                                        svc_toml.size_mb,
                                    )?;
                                let mem_mb = svc_toml.memory_mb.unwrap_or(if needs_large_disk {
                                    1024
                                } else if is_container_sc {
                                    512
                                } else {
                                    256
                                });
                                (
                                    HttpServiceSpec {
                                        name: svc_toml.name.clone(),
                                        tools_img: tp.to_string_lossy().into_owned(),
                                        tools_sha256: Some(sha),
                                        program: "bin/app".to_string(),
                                        args: svc_toml.args,
                                        env: svc_toml.env,
                                        port: svc_toml.port,
                                        health: svc_toml.health.or_else(|| {
                                            parsed
                                                .workload
                                                .byo
                                                .is_none()
                                                .then(|| "GET /healthz".to_string())
                                        }),
                                        oneshot: svc_toml.oneshot,
                                        memory_mb: mem_mb,
                                        vcpus: vcpus.or(svc_toml.vcpus).unwrap_or(1).clamp(1, 4),
                                        sidecars: resolved_sidecars,
                                        mocks: resolved_mocks,
                                        erofs_img: None,
                                        erofs_sha256: None,
                                        working_dir: String::new(),
                                        user: String::new(),
                                        data_mounts: Vec::new(),
                                        ready_cmd: svc_toml.ready_cmd,
                                        ready_timeout_ms: svc_toml.ready_timeout_ms,
                                        headers: expanded_headers,
                                        setup_cmd: svc_toml.setup_cmd,
                                        monotonic_offset_ms: svc_toml.monotonic_offset_ms,
                                    },
                                    scripts_sha,
                                )
                            }
                            (None, Some(dir_rel), None) => {
                                let pack_src = resolve_confined_rel_path(cfg_dir, dir_rel)?;
                                let prog_str = svc_toml
                                    .program
                                    .clone()
                                    .unwrap_or_else(|| "bin/app".to_string());
                                let (tp, sha, scripts_sha, _) =
                                    pack::build_service_and_scripts_pack(
                                        &cache_dir,
                                        None,
                                        Some(&pack_src),
                                        byo_scripts_dir_host.as_deref(),
                                        &tools_out,
                                        svc_toml.size_mb,
                                    )?;
                                let mem_mb = svc_toml.memory_mb.unwrap_or(if needs_large_disk {
                                    1024
                                } else if is_container_sc {
                                    512
                                } else {
                                    256
                                });
                                (
                                    HttpServiceSpec {
                                        name: svc_toml.name.clone(),
                                        tools_img: tp.to_string_lossy().into_owned(),
                                        tools_sha256: Some(sha),
                                        program: prog_str,
                                        args: svc_toml.args,
                                        env: svc_toml.env,
                                        port: svc_toml.port,
                                        health: svc_toml.health.or_else(|| {
                                            parsed
                                                .workload
                                                .byo
                                                .is_none()
                                                .then(|| "GET /healthz".to_string())
                                        }),
                                        oneshot: svc_toml.oneshot,
                                        memory_mb: mem_mb,
                                        vcpus: vcpus.or(svc_toml.vcpus).unwrap_or(1).clamp(1, 4),
                                        sidecars: resolved_sidecars,
                                        mocks: resolved_mocks,
                                        erofs_img: None,
                                        erofs_sha256: None,
                                        working_dir: String::new(),
                                        user: String::new(),
                                        data_mounts: Vec::new(),
                                        ready_cmd: svc_toml.ready_cmd,
                                        ready_timeout_ms: svc_toml.ready_timeout_ms,
                                        headers: expanded_headers,
                                        setup_cmd: svc_toml.setup_cmd,
                                        monotonic_offset_ms: svc_toml.monotonic_offset_ms,
                                    },
                                    scripts_sha,
                                )
                            }
                            (None, None, Some(img_spec)) => {
                                let imported =
                                    pack::resolve_oci_spec(&cache_dir, Some(cfg_dir), img_spec)
                                        .with_context(|| {
                                            format!(
                                                "failed resolving OCI image for [service] {:?}",
                                                svc_toml.name
                                            )
                                        })?;
                                let merged = pack::merge_oci_container_config_opts(
                                    &imported,
                                    svc_toml.program.as_deref(),
                                    &svc_toml.args,
                                    &svc_toml.env,
                                    svc_toml.working_dir.as_deref(),
                                    svc_toml.user.as_deref(),
                                    &svc_toml.data_mounts,
                                    svc_toml.oneshot,
                                )?;
                                if pack::is_db_container_merged(
                                    &svc_toml.name,
                                    Some(img_spec),
                                    &merged,
                                ) {
                                    needs_large_disk = true;
                                }
                                let (tools_img_str, tools_sha_opt, scripts_sha) =
                                    if let Some(sdir) = byo_scripts_dir_host.as_deref() {
                                        let (tp, tsha, ssha, _) =
                                            pack::build_service_and_scripts_pack(
                                                &cache_dir,
                                                None,
                                                None,
                                                Some(sdir),
                                                &tools_out,
                                                svc_toml.size_mb,
                                            )?;
                                        (tp.to_string_lossy().into_owned(), Some(tsha), ssha)
                                    } else {
                                        (String::new(), None, None)
                                    };
                                let mem_mb = svc_toml.memory_mb.unwrap_or(if needs_large_disk {
                                    1024
                                } else {
                                    512
                                });
                                (
                                    HttpServiceSpec {
                                        name: svc_toml.name.clone(),
                                        tools_img: tools_img_str,
                                        tools_sha256: tools_sha_opt,
                                        program: merged.program,
                                        args: merged.args,
                                        env: merged.env,
                                        port: svc_toml.port,
                                        health: svc_toml.health.or_else(|| {
                                            parsed
                                                .workload
                                                .byo
                                                .is_none()
                                                .then(|| "GET /healthz".to_string())
                                        }),
                                        oneshot: svc_toml.oneshot,
                                        memory_mb: mem_mb,
                                        vcpus: vcpus.or(svc_toml.vcpus).unwrap_or(1).clamp(1, 4),
                                        sidecars: resolved_sidecars,
                                        mocks: resolved_mocks,
                                        erofs_img: Some(merged.erofs_img),
                                        erofs_sha256: Some(merged.erofs_sha256),
                                        working_dir: merged.working_dir,
                                        user: merged.user,
                                        data_mounts: merged.data_mounts,
                                        ready_cmd: svc_toml.ready_cmd,
                                        ready_timeout_ms: svc_toml.ready_timeout_ms,
                                        headers: expanded_headers,
                                        setup_cmd: svc_toml.setup_cmd,
                                        monotonic_offset_ms: svc_toml.monotonic_offset_ms,
                                    },
                                    scripts_sha,
                                )
                            }
                            _ => bail!(
                                "[service] must set exactly one of `binary`, `pack_dir`, or `image`"
                            ),
                        };

                    target_name = service_spec.name.clone();
                    fs_type = fs_override.unwrap_or(svc_toml.fs);
                    eff_mem_mb = service_spec.memory_mb;
                    eff_vcpus = service_spec.vcpus;
                    hunt_redactor = nemesis_oracle::http_gate::build_service_redactor_full(
                        &service_spec,
                        parsed.workload.fuzz.as_ref(),
                        parsed.workload.byo.as_ref(),
                    );
                    hunt_redactor.ingest_raw_cli_env(&env_overrides);

                    let svc_bd = if fs_type == FsType::Xfs {
                        Arc::new(load_base_disk_for_fs(&assets, FsType::Xfs)?)
                    } else if needs_large_disk {
                        let p256 = assets.base_ext4_256m().ok_or_else(|| {
                            anyhow::anyhow!(
                                "database sidecar requires guest/base-ext4-256m.img — run `./scripts/build-guest.sh`"
                            )
                        })?;
                        Arc::new(BaseDisk::from_file(&p256)?)
                    } else {
                        Arc::new(BaseDisk::from_file(&assets.base_ext4)?)
                    };
                    base_disk_override = Some(svc_bd);

                    let hunt_accel: VmAccel = accel.into();
                    service_gate_opt = Some(HttpGateConfig {
                        service: service_spec,
                        workload: HttpLedgerWorkloadSpec {
                            ops: parsed.workload.ops as usize,
                            accounts: parsed.workload.accounts,
                            initial_balance: parsed.workload.initial_balance,
                            min_balance: parsed.workload.min_balance,
                            workload_seed: parsed.workload.workload_seed,
                            http: parsed.workload.http,
                        },
                        webhook: parsed.workload.webhook,
                        byo: parsed.workload.byo,
                        fuzz: parsed.workload.fuzz,
                        byo_scripts_sha256,
                        faults: parsed.faults,
                        properties: parsed.properties,
                        strict_properties,
                        sqlite_integrity_check: parsed.oracle.sqlite_integrity_check,
                        accel: hunt_accel,
                        fs_type,
                        jobs: eff_jobs,
                        config_sha256: Some(canonical_sha),
                        out_dir: Some(out.clone()),
                    });
                } else if let Some(cl_toml) = parsed.cluster {
                    if parsed.target.is_some() {
                        bail!("nemesis.toml cannot combine [cluster] with [target]");
                    }
                    let cfg_dir = cfg_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    let hunt_accel = resolve_gate_accel(accel);
                    let (cl_cfg, cl_base_disk, cl_redactor) = resolve_cluster_byo_from_toml(
                        &assets,
                        &cache_dir,
                        cfg_dir,
                        &out,
                        cl_toml,
                        parsed.workload,
                        parsed.properties,
                        strict_properties,
                        canonical_sha,
                        hunt_accel,
                        fs_override,
                        vcpus,
                        &env_overrides,
                        &parsed_hunt_env,
                        true,
                    )?;
                    let cl_branches = branches.unwrap_or(if parsed.multiverse.enabled {
                        parsed.multiverse.max_branches
                    } else {
                        8
                    });
                    let cl_jobs = jobs.unwrap_or(if parsed.multiverse.enabled {
                        parsed.multiverse.jobs
                    } else {
                        1
                    });
                    let cluster_hunt_cfg = ClusterHuntConfig {
                        base: cl_cfg,
                        branches: cl_branches,
                        jobs: cl_jobs,
                        base_seed: seed,
                        out_dir: out,
                        report_out,
                    };
                    let report = run_cluster_hunt(
                        &assets,
                        &cl_base_disk,
                        &cluster_hunt_cfg,
                        &cl_redactor,
                    )
                    .await?;
                    emit_check_md_if_requested(check_out.as_deref(), &report.verdict, &cl_redactor)?;
                    if json {
                        print_scrubbed_json(&report, &cl_redactor)?;
                    } else {
                        println!(
                            "[CLUSTER HUNT {}] cluster={} branches={} failed={} interesting={} fingerprints={} wall={:.2}s",
                            report.verdict.status.as_str().to_uppercase(),
                            report.multiverse.target,
                            report.multiverse.total_branches,
                            report.multiverse.failed_branches,
                            report.multiverse.interesting_branches,
                            report.multiverse.total_unique_edges,
                            (report.verdict.wall_ms as f64) / 1000.0,
                        );
                        if let Some(hp) = &report.report_html_path {
                            println!("  Interactive HTML report: {hp}");
                        }
                        if let Some(sp) = &report.verdict.artifacts.bug_seed {
                            println!("  Replayable cluster.seed: {sp}");
                        }
                    }
                    return Ok(ExitCode::from(report.verdict.exit_code));
                } else if parsed.target.is_some() {
                    bail!(
                        "`nemesis hunt --config` supports [service] and [cluster] configs; for legacy GenericPack [target] configs in {}, use `nemesis gate {}` or `nemesis search`",
                        cfg_path.display(),
                        cfg_path.display()
                    );
                }
            }
            if fs_type == FsType::Xfs {
                assets.validate_xfs()?;
            }
            let kv_sync_mode = if target_name.contains("naive") {
                KvSyncMode::NaiveNoFsync
            } else if target_name.contains("nodir") {
                KvSyncMode::NoDirFsync
            } else {
                KvSyncMode::FullFsync
            };
            let hunt_cfg = nemesis_oracle::HuntConfig {
                target_name,
                kv_sync_mode,
                service_gate: service_gate_opt,
                base_disk_override,
                accel: accel.into(),
                fs_type,
                memory_mb: eff_mem_mb,
                vcpus: eff_vcpus,
                branches: eff_branches,
                jobs: eff_jobs,
                base_seed: seed,
                strict_properties,
                properties: props,
                ram_dir,
                out_dir: out,
                report_out,
            };
            let report = nemesis_oracle::run_autonomous_hunt(&assets, &hunt_cfg, &hunt_redactor).await?;
            emit_check_md_if_requested(check_out.as_deref(), &report.verdict, &hunt_redactor)?;
            if json {
                print_scrubbed_json(&report, &hunt_redactor)?;
            } else {
                println!(
                    "[HUNT {}] target={} snap={}ms ({}KiB) branches={} failed={} interesting={} edges={} wall={:.2}s",
                    report.verdict.status.as_str().to_uppercase(),
                    report.multiverse.target,
                    report.multiverse.snapshot_save_ms,
                    report.multiverse.vmstate_bytes / 1024,
                    report.multiverse.total_branches,
                    report.multiverse.failed_branches,
                    report.multiverse.interesting_branches,
                    report.multiverse.total_unique_edges,
                    (report.verdict.wall_ms as f64) / 1000.0,
                );
                if let Some(hp) = &report.report_html_path {
                    println!("  Interactive HTML report: {hp}");
                }
                if let Some(sp) = &report.verdict.artifacts.bug_seed {
                    println!("  Replayable bug.seed:     {sp}");
                }
            }
            Ok(ExitCode::from(report.verdict.exit_code))
        }
        Commands::Diff {
            seed_file,
            accel,
            config,
            crashed_only,
            out_dir,
            report_out,
            json,
        } => {
            assets.validate()?;
            let is_remote_url =
                seed_file.starts_with("https://") || seed_file.starts_with("http://");
            let effective_crashed_only = if is_remote_url && !crashed_only {
                eprintln!(
                    "nemesis diff: remote seed URL detected — defaulting to --crashed-only to avoid executing untrusted clean-baseline workloads"
                );
                true
            } else {
                crashed_only
            };
            let resolved_seed = resolve_seed_arg_or_url(&seed_file, &cache_dir, true, false)?;
            let mut seed_redactor =
                build_seed_redactor_for_file(&resolved_seed, &default_redactor);
            if let Some(cfg_path) = config.as_deref() {
                if let Ok(raw) = nemesis_oracle::read_file_capped(cfg_path, 4 * 1024 * 1024) {
                    if let Ok(parsed) = toml::from_str::<pack::NemesisToml>(&raw) {
                        let expand_map = |m: &BTreeMap<String, String>| -> BTreeMap<String, String> {
                            m.iter()
                                .map(|(k, v)| {
                                    let mut single = BTreeMap::new();
                                    single.insert(k.clone(), v.clone());
                                    let ev = pack::expand_env_placeholders(&single)
                                        .ok()
                                        .and_then(|mut out| out.remove(k))
                                        .unwrap_or_else(|| v.clone());
                                    (k.clone(), ev)
                                })
                                .collect()
                        };
                        if let Some(svc) = parsed.service.as_ref() {
                            seed_redactor.ingest_kv_map(&expand_map(&svc.env));
                            seed_redactor.ingest_kv_map(&expand_map(&svc.headers));
                            seed_redactor.ingest_args(&svc.args);
                            if let Some(rc) = &svc.ready_cmd {
                                seed_redactor.ingest_args(rc);
                            }
                            if let Some(sc) = &svc.setup_cmd {
                                seed_redactor.ingest_args(sc);
                            }
                            for side in &svc.sidecars {
                                seed_redactor.ingest_kv_map(&expand_map(&side.env));
                                seed_redactor.ingest_args(&side.args);
                                if let Some(rc) = &side.ready_cmd {
                                    seed_redactor.ingest_args(rc);
                                }
                            }
                            for m in &svc.mocks {
                                for r in &m.rules {
                                    seed_redactor.ingest_kv_map(&expand_map(&r.headers));
                                    seed_redactor.ingest_kv_map(&expand_map(&r.response_headers));
                                    seed_redactor.ingest_kv_map(&expand_map(&r.json_match));
                                }
                            }
                        }
                        if let Some(cl) = parsed.cluster.as_ref() {
                            for n in &cl.nodes {
                                seed_redactor.ingest_kv_map(&expand_map(&n.env));
                                seed_redactor.ingest_args(&n.args);
                                if let Some(rc) = &n.ready_cmd {
                                    seed_redactor.ingest_args(rc);
                                }
                                for m in &n.mocks {
                                    for r in &m.rules {
                                        seed_redactor.ingest_kv_map(&expand_map(&r.headers));
                                        seed_redactor.ingest_kv_map(&expand_map(&r.response_headers));
                                        seed_redactor.ingest_kv_map(&expand_map(&r.json_match));
                                    }
                                }
                            }
                        }
                        if let Some(fuzz) = parsed.workload.fuzz.as_ref() {
                            seed_redactor.ingest_kv_map(&expand_map(&fuzz.headers));
                        }
                        if let Some(byo) = parsed.workload.byo.as_ref() {
                            seed_redactor.ingest_kv_map(&expand_map(&byo.env));
                            seed_redactor.ingest_args(&byo.workload_cmd);
                            seed_redactor.ingest_args(&byo.verify_cmd);
                        }
                    }
                }
            }
            let is_http_or_cluster_seed = nemesis_oracle::read_file_capped(&resolved_seed, 16 * 1024 * 1024)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_string))
                .is_some_and(|k| {
                    k == "http_service_seed" || k == "cluster_byo_seed" || k == "cluster_seed"
                });
            let accel_override = if is_http_or_cluster_seed {
                accel.to_override_for_http()
            } else {
                accel.to_override()
            };
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let opts = DiffOptions {
                accel_override,
                crashed_only: effective_crashed_only,
            };
            let report =
                run_seed_diff(&assets, &base_disk, &resolved_seed, &opts, &seed_redactor)
                    .await?;
            if let Some(dir) = out_dir.as_deref() {
                fs::create_dir_all(dir)?;
                write_diff_json_atomic(&dir.join("diff.json"), &report, &seed_redactor)?;
                let has_hunt_html = dir.join("hunt.html").is_file();
                let has_report_html = dir.join("report.html").is_file();
                if report_out.is_some()
                    || dir.join("verdict.json").is_file()
                    || has_report_html
                    || has_hunt_html
                {
                    let html_in =
                        nemesis_oracle::load_report_input_from_dir(dir, &seed_redactor)?;
                    let dest = report_out.clone().unwrap_or_else(|| {
                        if has_hunt_html && !has_report_html {
                            dir.join("hunt.html")
                        } else {
                            dir.join("report.html")
                        }
                    });
                    nemesis_oracle::write_html_report_atomic(&dest, &html_in, &seed_redactor)?;
                }
            } else if let Some(dest) = report_out.as_deref() {
                let mut html_in = dest
                    .parent()
                    .filter(|p| {
                        !p.as_os_str().is_empty()
                            && (p.join("verdict.json").is_file()
                                || p.join("multiverse.json").is_file()
                                || p.join("trace.jsonl").is_file())
                    })
                    .and_then(|p| nemesis_oracle::load_report_input_from_dir(p, &seed_redactor).ok())
                    .unwrap_or_else(|| nemesis_oracle::HtmlReportInput {
                        title: format!("Nemesis Forensic Disk Diff — {}", report.target),
                        ..Default::default()
                    });
                html_in.disk_diff = Some(report.clone());
                nemesis_oracle::write_html_report_atomic(dest, &html_in, &seed_redactor)?;
            }
            if json {
                let mut val = serde_json::to_value(&report)?;
                seed_redactor.scrub_json_value(&mut val);
                let mut s = serde_json::to_string_pretty(&val)?;
                s.push('\n');
                write_stdout_ignore_broken_pipe(&s)?;
            } else {
                write_stdout_ignore_broken_pipe(&format_disk_diff_human(&report))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Report { out_dir, out } => {
            let input = nemesis_oracle::load_report_input_from_dir(&out_dir, &default_redactor)?;
            let dest = out.unwrap_or_else(|| out_dir.join("report.html"));
            nemesis_oracle::write_html_report_atomic(&dest, &input, &default_redactor)?;
            write_stdout_ignore_broken_pipe(&format!(
                "Interactive HTML report written to {}\n",
                dest.display()
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor { binary, json } => {
            let ok = dx::run_doctor(&cache_dir, binary.as_deref(), json)?;
            if let Some(co) = check_out.as_deref() {
                let tv = if ok {
                    let (v, _) = TrialVerdict::finalize(
                        "doctor",
                        AccelArg::Auto.into(),
                        FsType::Ext4,
                        0,
                        None,
                        Vec::new(),
                        None,
                        CoverageProof::default(),
                        &CoverageRequirements::default(),
                        ArtifactPaths::default(),
                        None,
                    );
                    v
                } else {
                    TrialVerdict::harness_error(
                        "doctor",
                        AccelArg::Auto.into(),
                        0,
                        "nemesis doctor checks failed — run `nemesis doctor` for fixes",
                    )
                };
                emit_check_md_if_requested(Some(co), &tv, &default_redactor)?;
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Scan { dir_pos, dir, json } => {
            let target_dir = dir
                .or(dir_pos)
                .unwrap_or_else(|| PathBuf::from("."));
            let manifest = scan::scan_repo(&target_dir)?;
            if json {
                println!("{}", serde_json::to_string(&manifest)?);
            } else {
                println!(
                    "=== Nemesis Persistence Surface Scan ({}ms, truncated={}) ===",
                    manifest.wall_ms, manifest.truncated
                );
                println!("Manifests:        {:?}", manifest.manifests);
                println!("Containers:       {}", manifest.containers.len());
                for c in &manifest.containers {
                    println!(
                        "  - {} (from={:?}, expose={:?}, volumes={:?})",
                        c.path, c.from, c.expose, c.volumes
                    );
                }
                println!("Compose Services: {:?}", manifest.compose_services);
                println!("Entrypoints:      {:?}", manifest.entrypoints);
                println!("Migrations:       {:?}", manifest.migrations);
                println!("Storage Signals:  {:?}", manifest.storage_signals);
                println!("Sync Sites ({}):  {:?}", manifest.sync_sites.len(), manifest.sync_sites);
                println!("API Files:        {:?}", manifest.api_files);
                println!("External Hints:   {:?}", manifest.external_hints);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Skill { path } => {
            let Some(skill_md) = dx::find_bundled_skill_path(&cache_dir) else {
                bail!(
                    "bundled SKILL.md not found in {}/skills/nemesis/SKILL.md or ./skills/nemesis/SKILL.md (re-run release `install.sh` to install the bundled skill)",
                    cache_dir.display()
                );
            };
            if path {
                println!("{}", skill_md.display());
            } else {
                let root_dir = skill_md
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                println!("# Nemesis Agent Skill path: {}", skill_md.display());
                println!("# Playbooks dir:            {}/playbooks/", root_dir.display());
                println!("# Pattern cards dir:        {}/_shared/patterns/\n", root_dir.display());
                let content = fs::read_to_string(&skill_md)
                    .with_context(|| format!("failed reading {}", skill_md.display()))?;
                print!("{content}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Init {
            http,
            container,
            name,
            binary,
            port,
            dir,
            force,
        } => {
            dx::run_init(http, container, &name, binary.as_deref(), port, &dir, force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::NetSmoke { accel, seed, json } => {
            let assets = GuestAssets::from_cache_dir(&cache_dir);
            assets.validate()?;
            let base_disk = BaseDisk::from_file(&assets.base_ext4)?;
            let vm_accel = VmAccel::from(accel);
            let report = net_smoke::run_net_smoke(&assets, &base_disk, vm_accel, seed).await?;
            if check_out.is_some() {
                let viols = if report.passed {
                    Vec::new()
                } else {
                    vec![nemesis_oracle::Violation {
                        kind: nemesis_oracle::ViolationKind::RecoveryHealthViolation,
                        message: format!(
                            "net-smoke failed: mesh={} asym_part={} dup={} dual_cut_reboot={}",
                            report.full_mesh_ok,
                            report.asymmetric_partition_ok,
                            report.duplication_ok,
                            report.dual_power_cut_reboot_ok
                        ),
                    }]
                };
                let (tv, _) = TrialVerdict::finalize(
                    "net-smoke",
                    vm_accel,
                    FsType::Ext4,
                    report.total_wall_ms,
                    Some("net_smoke".into()),
                    viols,
                    None,
                    CoverageProof::default(),
                    &CoverageRequirements::default(),
                    ArtifactPaths::default(),
                    None,
                );
                emit_check_md_if_requested(check_out.as_deref(), &tv, &default_redactor)?;
            }
            if json {
                print_scrubbed_json(&report, &default_redactor)?;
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

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind;
            let _ = e.print();
            if matches!(
                e.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                return ExitCode::SUCCESS;
            }
            // Invalidate any `--check-out <path>` passed in raw args so bad CLI usage NEVER
            // leaves a stale `pass` AND NEVER collides with exit `2` (real durability violation)!
            let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
            let mut check_path: Option<PathBuf> = None;
            let mut i = 1usize;
            while i < raw_args.len() {
                let s = raw_args[i].to_string_lossy();
                if s == "--check-out" {
                    if let Some(next) = raw_args.get(i + 1) {
                        check_path = Some(PathBuf::from(next));
                    }
                    break;
                } else if let Some(rest) = s.strip_prefix("--check-out=") {
                    if !rest.is_empty() {
                        check_path = Some(PathBuf::from(rest));
                    }
                    break;
                }
                i += 1;
            }
            if let Some(co) = check_path {
                let tv = TrialVerdict::harness_error(
                    "nemesis",
                    AccelArg::Auto.into(),
                    0,
                    format!("CLI usage error: {}", e.kind()),
                );
                let _ = write_check_md_atomic(&co, &tv, &Redactor::default());
            }
            return ExitCode::FAILURE;
        }
    };
    let supports_check_out = !matches!(
        cli.command,
        Commands::Diff { .. }
            | Commands::Inspect { .. }
            | Commands::Report { .. }
            | Commands::Pack { .. }
            | Commands::OciImport { .. }
            | Commands::Init { .. }
            | Commands::Scan { .. }
            | Commands::Skill { .. }
    );
    if cli.check_out.is_some() && !supports_check_out {
        eprintln!(
            "Error: --check-out is only supported on verdict-producing subcommands (gate, hunt, demo, replay, verify-fix, run, campaign, sweep, search, cluster, doctor)"
        );
        return ExitCode::FAILURE;
    }
    let check_out_on_err = cli.check_out.clone();
    // Pre-populate top-level redactor from any `--env` flags so even unexpected errors never leak secrets.
    let mut top_redactor = Redactor::new();
    match &cli.command {
        Commands::VerifyFix { env_overrides, .. }
        | Commands::Replay { env_overrides, .. }
        | Commands::Gate { env_overrides, .. }
        | Commands::Hunt { env_overrides, .. } => {
            top_redactor.ingest_raw_cli_env(env_overrides);
        }
        _ => {}
    }

    // Invalidate any stale `--check-out check.md` BEFORE execution AND install a panic hook so
    // SIGINT, SIGTERM, or a panic can NEVER leave behind a stale `pass` from an earlier run!
    let write_incomplete_check = |co: &Path, reason: &str, red: &Redactor| {
        let tv = TrialVerdict::harness_error(
            "nemesis",
            AccelArg::Auto.into(),
            0,
            reason.to_string(),
        );
        let _ = write_check_md_atomic(co, &tv, red);
    };
    if let Some(co) = check_out_on_err.as_deref() {
        write_incomplete_check(co, "run did not complete (in progress or aborted)", &top_redactor);
        let co_panic = co.to_path_buf();
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let tv = TrialVerdict::harness_error(
                "nemesis",
                VmAccel::Kvm,
                0,
                "nemesis panicked before completing verification".to_string(),
            );
            let _ = write_check_md_atomic(&co_panic, &tv, &Redactor::default());
            prev_hook(info);
        }));
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    tokio::select! {
        res = run_cli(cli) => match res {
            Ok(code) => code,
            Err(e) => {
                let scrubbed = top_redactor.scrub_untrusted_output(&format!("{e:#}"));
                eprintln!("Error: {scrubbed}");
                if let Some(co) = check_out_on_err.as_deref() {
                    write_incomplete_check(co, &scrubbed, &top_redactor);
                }
                ExitCode::FAILURE
            }
        },
        _ = tokio::signal::ctrl_c() => {
            eprintln!("nemesis: received SIGINT — cancelling active microVMs and cleaning up...");
            if let Some(co) = check_out_on_err.as_deref() {
                write_incomplete_check(co, "interrupted by SIGINT before completion", &top_redactor);
            }
            ExitCode::from(130)
        }
        _ = async {
            if let Some(s) = sigterm.as_mut() {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            eprintln!("nemesis: received SIGTERM — cancelling active microVMs and cleaning up...");
            if let Some(co) = check_out_on_err.as_deref() {
                write_incomplete_check(co, "terminated by SIGTERM before completion", &top_redactor);
            }
            ExitCode::from(143)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_cli_parses_fs_and_fault_overrides_without_editing_config() {
        let cli = Cli::try_parse_from([
            "nemesis",
            "gate",
            "nemesis.toml",
            "--fs",
            "xfs",
            "--disk-eio",
            "--enospc",
            "--enospc-release-before-crash",
        ])
        .expect("nemesis gate fault overrides should parse");
        match cli.command {
            Commands::Gate {
                config_file,
                fs,
                disk_eio,
                enospc,
                enospc_release_before_crash,
                ..
            } => {
                assert_eq!(config_file, PathBuf::from("nemesis.toml"));
                assert!(matches!(fs, Some(FsArg::Xfs)));
                assert!(disk_eio);
                assert!(enospc);
                assert!(enospc_release_before_crash);
            }
            _ => panic!("expected Commands::Gate"),
        }

        let scan_pos = Cli::try_parse_from(["nemesis", "scan", "zoxide", "--json"])
            .expect("positional nemesis scan <dir> should parse");
        match scan_pos.command {
            Commands::Scan { dir_pos, dir, json } => {
                assert_eq!(dir_pos, Some(PathBuf::from("zoxide")));
                assert!(dir.is_none());
                assert!(json);
            }
            _ => panic!("expected Commands::Scan"),
        }

        let skill_cmd = Cli::try_parse_from(["nemesis", "skill", "--path"])
            .expect("nemesis skill --path should parse");
        assert!(matches!(skill_cmd.command, Commands::Skill { path: true }));

        let v05_gate = Cli::try_parse_from([
            "nemesis",
            "gate",
            "nemesis.toml",
            "--clock-step",
            "-30000",
            "--cpu-freeze-ms",
            "1500",
            "--cpu-throttle-pct",
            "10",
            "--mem-pressure-pct",
            "80",
            "--oom-kill",
            "--slow-disk-ms",
            "500",
            "--strict-properties",
            "--report-out",
            "out.html",
        ])
        .expect("v0.5 gate chaos flags should parse");
        match v05_gate.command {
            Commands::Gate {
                clock_step,
                cpu_freeze_ms,
                cpu_throttle_pct,
                mem_pressure_pct,
                oom_kill,
                slow_disk_ms,
                strict_properties,
                report_out,
                ..
            } => {
                assert_eq!(clock_step, Some(-30_000));
                assert_eq!(cpu_freeze_ms, Some(1500));
                assert_eq!(cpu_throttle_pct, Some(10));
                assert_eq!(mem_pressure_pct, Some(80));
                assert!(oom_kill);
                assert_eq!(slow_disk_ms, Some(500));
                assert!(strict_properties);
                assert_eq!(report_out, Some(PathBuf::from("out.html")));
            }
            _ => panic!("expected Commands::Gate"),
        }

        let hunt_cmd = Cli::try_parse_from([
            "nemesis",
            "hunt",
            "--target",
            "kv-full-fsync",
            "--branches",
            "6",
            "--jobs",
            "2",
            "--strict-properties",
        ])
        .expect("nemesis hunt should parse");
        assert!(matches!(
            hunt_cmd.command,
            Commands::Hunt {
                branches: Some(6),
                jobs: Some(2),
                strict_properties: true,
                ..
            }
        ));

        let rep_cmd = Cli::try_parse_from(["nemesis", "report", "out_dir", "--out", "tl.html"])
            .expect("nemesis report should parse");
        assert!(matches!(rep_cmd.command, Commands::Report { .. }));

        let diff_cmd = Cli::try_parse_from([
            "nemesis",
            "diff",
            "bug.seed",
            "--crashed-only",
            "--out-dir",
            "diff-out",
            "--json",
        ])
        .expect("nemesis diff should parse");
        assert!(matches!(
            diff_cmd.command,
            Commands::Diff {
                crashed_only: true,
                json: true,
                ..
            }
        ));

        let insp_bare = Cli::try_parse_from(["nemesis", "inspect", "bug.seed", "--trace"])
            .expect("nemesis inspect --trace (bare) should parse");
        assert!(matches!(
            insp_bare.command,
            Commands::Inspect { trace: Some(_), .. }
        ));

        let insp_explicit =
            Cli::try_parse_from(["nemesis", "inspect", "bug.seed", "--trace", "trace.jsonl"])
                .expect("nemesis inspect --trace <path> should parse");
        assert!(matches!(
            insp_explicit.command,
            Commands::Inspect { trace: Some(_), .. }
        ));

        let demo_cmd = Cli::try_parse_from(["nemesis", "demo", "--fs", "xfs", "--out", "demo-out"])
            .expect("nemesis demo should parse");
        assert!(matches!(
            demo_cmd.command,
            Commands::Demo {
                fs: FsArg::Xfs,
                ..
            }
        ));

        let pull_cmd = Cli::try_parse_from([
            "nemesis",
            "oci-import",
            "--pull",
            "alpine:3.20",
            "--name",
            "alpine",
        ])
        .expect("nemesis oci-import --pull should parse");
        assert!(matches!(
            pull_cmd.command,
            Commands::OciImport {
                pull: Some(_),
                name: Some(_),
                ..
            }
        ));

        let url_replay = Cli::try_parse_from([
            "nemesis",
            "replay",
            "https://example.com/seeds/bug.seed",
            "--exact-disk",
        ])
        .expect("nemesis replay <url> should parse");
        assert!(matches!(
            url_replay.command,
            Commands::Replay {
                exact_disk: true,
                ..
            }
        ));

        let vcpu_gate = Cli::try_parse_from(["nemesis", "gate", "nemesis.toml", "--vcpus", "4"])
            .expect("nemesis gate --vcpus 4 should parse");
        assert!(matches!(
            vcpu_gate.command,
            Commands::Gate { vcpus: Some(4), .. }
        ));

        // URL parser security regression tests (no SSRF split inside scheme://, HTTPS-only remote).
        let (parent, name, is_https) =
            parse_seed_url_parent_and_name("https://example.com/a/b/bug.seed?token=secret#frag")
                .expect("valid https seed URL");
        assert_eq!(parent, "https://example.com/a/b");
        assert_eq!(name, "bug.seed");
        assert!(is_https);

        let (host_parent, host_name, _) =
            parse_seed_url_parent_and_name("https://example.com").expect("host-only https");
        assert_eq!(host_parent, "https://example.com");
        assert_eq!(host_name, "remote.seed");

        assert!(
            parse_seed_url_parent_and_name("http://attacker.example/bug.seed").is_err(),
            "plaintext external http:// must be rejected"
        );
        assert!(
            parse_seed_url_parent_and_name("http://127.0.0.1:18943/bug.seed").is_ok(),
            "loopback http://127.0.0.1 is allowed for local testing"
        );
        let (_, dot_name, _) = parse_seed_url_parent_and_name("https://example.com/seeds/.")
            .expect("dot basename should fallback safely");
        assert_eq!(dot_name, "remote.seed");
        assert!(!is_safe_single_filename("x[1-1000].cow.json"));
        assert!(!is_safe_single_filename(".."));
        assert!(!is_safe_single_filename("."));
        assert!(is_safe_single_filename("bug.seed.cow.json"));

        // `nemesis inspect` must accept `--trace` in every position without swallowing `<SEED_FILE>`.
        for (argv, exp_seed, exp_trace) in [
            (vec!["nemesis", "inspect", "bug.seed"], "bug.seed", None),
            (
                vec!["nemesis", "inspect", "bug.seed", "--trace"],
                "bug.seed",
                Some(""),
            ),
            (
                vec!["nemesis", "inspect", "--trace", "bug.seed"],
                "bug.seed",
                Some(""),
            ),
            (
                vec!["nemesis", "inspect", "bug.seed", "--trace", "t.jsonl"],
                "bug.seed",
                Some("t.jsonl"),
            ),
            (
                vec!["nemesis", "inspect", "--trace=t.jsonl", "bug.seed"],
                "bug.seed",
                Some("t.jsonl"),
            ),
        ] {
            let parsed = Cli::try_parse_from(argv).expect("inspect args should parse");
            match parsed.command {
                Commands::Inspect { seed_file, trace } => {
                    let (sf, tr) = resolve_inspect_args(seed_file, trace).unwrap();
                    assert_eq!(sf, exp_seed);
                    assert_eq!(tr.as_deref(), exp_trace);
                }
                _ => panic!("expected Commands::Inspect"),
            }
        }
    }
}

