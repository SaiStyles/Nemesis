use super::*;

pub(super) static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);
pub(super) const MAX_WORKLOAD_OPS: u64 = 100_000;
pub(super) const MAX_WORKLOAD_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// Resolve a relative path strictly confined within `base_dir` (rejecting absolute paths,
/// `..` traversal, NUL bytes, and symlinks that escape `base_dir`).
pub fn resolve_confined_rel_path(base_dir: &Path, rel: &str) -> Result<PathBuf> {
    let base_dir = if base_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base_dir
    };
    if rel.is_empty() || rel.contains('\0') {
        bail!("invalid empty or NUL-containing relative path: {rel:?}");
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        bail!("expected relative path inside {}, got absolute path {rel:?}", base_dir.display());
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "path traversal rejected for {rel:?} (must stay inside {})",
                    base_dir.display()
                );
            }
        }
    }
    let canon_base = fs::canonicalize(base_dir)
        .with_context(|| format!("failed to canonicalize base directory {}", base_dir.display()))?;
    let joined = canon_base.join(p);
    if joined.exists() {
        let canon_target = fs::canonicalize(&joined)
            .with_context(|| format!("failed to canonicalize {}", joined.display()))?;
        if !canon_target.starts_with(&canon_base) {
            bail!(
                "symlink path {rel:?} resolves to {} which escapes {}",
                canon_target.display(),
                canon_base.display()
            );
        }
        return Ok(canon_target);
    }
    // Validate nearest existing ancestor stays inside `canon_base`.
    let mut anc = joined.parent();
    while let Some(a) = anc {
        if a.exists() {
            let canon_anc = fs::canonicalize(a)?;
            if !canon_anc.starts_with(&canon_base) {
                bail!(
                    "path {rel:?} ancestor {} escapes {}",
                    canon_anc.display(),
                    canon_base.display()
                );
            }
            break;
        }
        anc = a.parent();
    }
    Ok(joined)
}

pub(crate) fn validate_workload_spec(workload: &WorkloadSpec) -> Result<()> {
    anyhow::ensure!(
        workload.total_ops <= MAX_WORKLOAD_OPS,
        "workload total_ops {} exceeds maximum allowed ({MAX_WORKLOAD_OPS})",
        workload.total_ops
    );
    anyhow::ensure!(
        workload.value_bytes <= MAX_WORKLOAD_VALUE_BYTES,
        "workload value_bytes {} exceeds maximum allowed ({MAX_WORKLOAD_VALUE_BYTES})",
        workload.value_bytes
    );
    Ok(())
}

/// Read a UTF-8 text file with a strict upper byte cap so untrusted/multi-GB files or device
/// nodes (`/dev/zero`) can never OOM the host process.
pub fn read_file_capped(path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::Read as _;
    let f = File::open(path).with_context(|| format!("failed opening {}", path.display()))?;
    let mut buf = Vec::new();
    let n = f
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {}", path.display()))?;
    if (n as u64) > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    String::from_utf8(buf).with_context(|| format!("file {} is not valid UTF-8", path.display()))
}

/// Atomically write `bytes` to `path` using a unique `O_CREAT | O_EXCL | 0o600` sibling temp file
/// (preventing symlink clobbering & concurrent in-process temp collisions) and cleaning up on error.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    for _ in 0..32 {
        let seq = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let rnd = OsRng.next_u64() as u32;
        let tmp = parent.join(format!(
            ".{fname}.tmp.{}.{seq}.{rnd:08x}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(bytes).and_then(|()| f.flush()) {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(e).with_context(|| format!("failed writing {}", tmp.display()));
                }
                drop(f);
                if let Err(e) = fs::rename(&tmp, path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e).with_context(|| {
                        format!("failed renaming {} -> {}", tmp.display(), path.display())
                    });
                }
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed creating {}", tmp.display()));
            }
        }
    }
    bail!("failed to create unique temp file next to {}", path.display())
}

/// RAII temporary directory guard guaranteeing atomic `0o700` creation and zero leaked `/tmp/nemesis-*` dirs.
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let n = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
            let rnd = OsRng.next_u64();
            let dir = base.join(format!(
                "nemesis-{prefix}-{}-{n}-{rnd:08x}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        bail!("failed to create unique 0o700 temp directory for prefix {prefix:?}")
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic bootstrap rows seeded by `nemesis-guest-agent` when `bootstrap_durable == true`.
pub fn bootstrap_durable_rows() -> BTreeMap<String, String> {
    let pad = "B".repeat(1500);
    let mut rows = BTreeMap::new();
    for i in 1..=16 {
        rows.insert(format!("k{i:04}"), format!("boot_{i:04}_{pad}"));
    }
    rows
}

/// Deterministic paired delete key for targets that enable `mix_deletes` (DuckDB).
/// Every 3rd op (`op_idx >= 3`) deletes `k{op_idx - 2}` inside the SAME SQL transaction as `INSERT k{op_idx}`.
pub fn delete_target_for_op(op_idx: u64, target: &TargetSpec) -> Option<String> {
    if matches!(
        target,
        TargetSpec::DuckdbWal {
            mix_deletes: true,
            ..
        } | TargetSpec::GenericPack {
            mix_deletes: true,
            ..
        }
    ) && op_idx >= 3
        && op_idx.is_multiple_of(3)
    {
        Some(format!("k{:04}", op_idx - 2))
    } else {
        None
    }
}

/// Reconstruct the exact expected durable KV state, durably-deleted key set, AND
/// `ambiguous_ops` (ops that failed during `continue_after_fault` live fault injection).
pub fn reconstruct_expected_state_with_ambiguous(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    acked_op_count: u64,
    bootstrap_completed: bool,
    ambiguous_op_indices: &[u64],
) -> (BTreeMap<String, String>, BTreeSet<String>, Vec<InFlightTx>) {
    let mut expected = if bootstrap_completed && target.has_bootstrap_durable() {
        bootstrap_durable_rows()
    } else {
        BTreeMap::new()
    };
    let mut deleted = BTreeSet::new();
    let mut ambiguous_txs: Vec<InFlightTx> = Vec::new();
    let amb_set: BTreeSet<u64> = ambiguous_op_indices.iter().copied().collect();
    let max_amb = amb_set.iter().next_back().copied().unwrap_or(0);
    let max_op = acked_op_count.max(max_amb);

    let ops = generate_workload_ops(workload);
    for (idx, (k, v)) in ops.into_iter().enumerate() {
        let op_idx = (idx as u64) + 1;
        if op_idx > max_op {
            break;
        }
        let delete_key = delete_target_for_op(op_idx, target);
        if amb_set.contains(&op_idx) {
            ambiguous_txs.push(InFlightTx {
                put: (k, v),
                delete_key,
            });
            continue;
        }
        if op_idx > acked_op_count {
            continue;
        }
        ambiguous_txs
            .retain(|tx| tx.put.0 != k && tx.delete_key.as_deref() != Some(k.as_str()));
        deleted.remove(&k);
        expected.insert(k, v);
        if let Some(dk) = delete_key {
            ambiguous_txs
                .retain(|tx| tx.put.0 != dk && tx.delete_key.as_deref() != Some(dk.as_str()));
            expected.remove(&dk);
            deleted.insert(dk);
        }
    }
    (expected, deleted, ambiguous_txs)
}

/// Reconstruct the exact expected durable KV state AND durably-deleted key set
/// for a given workload + acked_op_count + bootstrap state.
pub fn reconstruct_expected_state(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    acked_op_count: u64,
    bootstrap_completed: bool,
) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let (expected, deleted, _) = reconstruct_expected_state_with_ambiguous(
        target,
        workload,
        acked_op_count,
        bootstrap_completed,
        &[],
    );
    (expected, deleted)
}

/// Reconstruct the exact expected durable KV state for a given workload + acked_op_count + bootstrap state.
pub fn reconstruct_acknowledged(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    acked_op_count: u64,
    bootstrap_completed: bool,
) -> BTreeMap<String, String> {
    reconstruct_expected_state(target, workload, acked_op_count, bootstrap_completed).0
}

pub fn reconstruct_in_flight(
    target: &TargetSpec,
    workload: &WorkloadSpec,
    in_flight_op: Option<u64>,
) -> Option<InFlightTx> {
    let op_idx = in_flight_op?;
    let ops = generate_workload_ops(workload);
    let put = ops.into_iter().nth((op_idx as usize).saturating_sub(1))?;
    let delete_key = delete_target_for_op(op_idx, target);
    Some(InFlightTx { put, delete_key })
}

/// Resolve a `GenericPack.tools_img` path via the shared content-addressed `ArtifactResolver` (`RC-A`).
pub(super) fn resolve_tools_img_path(
    raw: &str,
    tools_sha256: Option<&str>,
    seed_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> PathBuf {
    ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        seed_dir.map(Path::to_path_buf),
    )
    .resolve_path(raw, tools_sha256, None)
}

/// Validate all guest + target assets (including streaming `tools_sha256` verification for `GenericPack`!).
pub fn validate_target_assets(assets: &GuestAssets, target: &TargetSpec) -> Result<()> {
    if target.is_duckdb() {
        assets.validate_duckdb()?;
    } else {
        assets.validate()?;
    }
    if let TargetSpec::GenericPack {
        name,
        tools_img,
        tools_sha256,
        ..
    } = target
    {
        let p = Path::new(tools_img);
        if !p.is_file() {
            bail!(
                "missing GenericPack `{name}` tools_img at {} — rebuild with `nemesis pack` or `./scripts/build-packs.sh`",
                p.display()
            );
        }
        if let Some(expected) = tools_sha256 {
            let actual = compute_file_sha256(p)?;
            if actual != *expected {
                bail!(
                    "GenericPack `{name}` tools_img SHA-256 mismatch for {}: expected {expected}, got {actual}",
                    p.display()
                );
            }
        }
    }
    Ok(())
}

pub(super) fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_ok = abs + wlen == bytes.len() || !bytes[abs + wlen].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

pub(super) fn looks_like_corruption_error(msg: &str) -> bool {
    msg.contains("checksum")
        || msg.contains("corrupt")
        || msg.contains("malformed")
        || msg.contains("invalid page")
        || msg.contains("bad magic")
        || msg.contains("crc")
}

/// True Linux VFS `-ENOSPC` error matcher (used when `FillDisk` is active without NBD `EIO`).
pub(super) fn is_enospc_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if looks_like_corruption_error(&msg) {
        return false;
    }
    msg.contains("no space")
        || msg.contains("space left")
        || msg.contains("disk full")
        || msg.contains("disk is full")
        || msg.contains("out of space")
        || msg.contains("enospc")
        || msg.contains("sqlite_full")
        || msg.contains("mdb_map_full")
        || msg.contains("nospace")
        || msg.contains("errno=28")
        || msg.contains("errno 28")
        || msg.contains("os error 28")
}

/// Heuristic for errors induced downstream of a prior live NBD `EIO` fault
/// (e.g., ext4 remounted read-only on an earlier write so the next RPC gets `-EROFS` without hitting NBD).
pub(super) fn is_eio_or_ro_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if looks_like_corruption_error(&msg) {
        return false;
    }
    msg.contains("read-only")
        || msg.contains("readonly")
        || msg.contains("erofs")
        || msg.contains("i/o error")
        || msg.contains("input/output")
        || msg.contains("os error 5")
        || msg.contains("errno=5")
        || contains_ascii_word(&msg, "eio")
        || is_enospc_error(err)
}

pub(super) fn is_expected_fault_error(err: &anyhow::Error, faults_now: u64, disk_filled: bool) -> bool {
    if faults_now > 0 {
        is_eio_or_ro_error(err)
    } else if disk_filled {
        is_enospc_error(err)
    } else {
        false
    }
}

pub(super) fn make_vm_config(
    assets: &GuestAssets,
    target: &TargetSpec,
    nbd_sock: PathBuf,
    work_dir: &Path,
    accel: VmAccel,
    fs_type: FsType,
    require_mount_ok: bool,
) -> VmConfig {
    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, work_dir, accel);
    cfg.fs_type = fs_type.as_str().to_string();
    cfg.require_mount_ok = require_mount_ok;
    match target {
        TargetSpec::DuckdbWal { .. } => {
            cfg.tools_disk = Some(assets.tools_duckdb.clone());
            cfg.memory_mb = 384;
        }
        TargetSpec::GenericPack {
            tools_img,
            memory_mb,
            ..
        } => {
            cfg.tools_disk = Some(PathBuf::from(tools_img));
            cfg.memory_mb = (*memory_mb).max(192);
        }
        _ => {}
    }
    cfg
}

/// Emit a synchronized host-driven `OpMarker`: optionally quiesce guest in-flight block I/O
/// before advancing the host `BlockStore` marker so causal NBD matchers & barrier anchors never race.
pub(crate) async fn emit_op_marker(
    vm: &mut RunningVm,
    nbd: &NbdServerHandle,
    trace_records: &mut Vec<TraceRecord>,
    marker_id: &str,
    op_index: Option<u64>,
    fence: MarkerFence,
) {
    if nbd.is_frozen() {
        return;
    }
    let quiesced = if fence != MarkerFence::None {
        let res = tokio::select! {
            biased;
            _ = nbd.wait_until_frozen() => None,
            r = vm.op_marker(marker_id, fence) => Some(r),
        };
        matches!(res, Some(Ok((_, true))))
    } else {
        // No inflight fence requested (e.g. `post_workload`): marker is validly stamped.
        true
    };
    if !nbd.is_frozen() {
        nbd.set_op_marker(Some(marker_id.to_string()), op_index, quiesced);
        trace_records.push(TraceRecord::OpMarker {
            marker_id: marker_id.to_string(),
            op_index,
            quiesced,
        });
    }
}

/// Lazy post-failure read-only forensic `FS_IOC_FIEMAP` attribution (zero mutation of `crashed_snap`,
/// zero overhead on passing trials). Runs ONLY when a trial fails on ext4 and mount succeeded.
/// Evaluates sector durability provenance strictly against `pre_amnesia_durable` (never post-amnesia
/// `KeepAll`/`Torn` snapshots or end-of-run scalar watermarks).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_forensic_fiemap_attribution(
    assets: &GuestAssets,
    accel: VmAccel,
    fs_type: FsType,
    crashed_snap: &DurableSnapshot,
    pre_amnesia_durable: &DurableSnapshot,
    faults_injected: u64,
    first_fault_op_seq: Option<u64>,
    mount_end_op_seq: u64,
) -> Option<FiemapAttribution> {
    if fs_type != FsType::Ext4 {
        return Some(FiemapAttribution::ProvenAppBug {
            row: 7,
            note: "xfs filesystem: proven application bug".to_string(),
        });
    }
    let tmp = TempDirGuard::new("fiemap-forensics").ok()?;
    let nbd_sock = tmp.path().join("nbd-fiemap.sock");
    let store = BlockStore::from_durable_snapshot(crashed_snap.clone().normalize_for_reboot());
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default())
        .await
        .ok()?;
    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, tmp.path(), accel);
    cfg.fs_type = fs_type.as_str().to_string();
    cfg.require_mount_ok = false;
    let mut vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(_) => {
            let _ = nbd.shutdown().await;
            return None;
        }
    };
    let files = if vm.ready_info().mount_ok {
        vm.fiemap_scan(None, 512, true).await.ok().map(|(f, _)| f)
    } else {
        None
    };
    let _ = vm.kill_hard().await;
    let _ = nbd.shutdown().await;
    let files = files?;
    Some(attribute_fiemap_quirk(
        fs_type,
        faults_injected,
        first_fault_op_seq,
        mount_end_op_seq,
        pre_amnesia_durable,
        &files,
    ))
}

/// Shared fs-neutral health check over `FsHealthInfo` (ext4 sysfs + XFS shutdown/syslog).
pub(crate) fn check_post_fs_health(fh: &FsHealthInfo, allowed_baseline: u64) -> Option<String> {
    fh.degraded_reason(allowed_baseline)
}

/// Auto-select the matching `BaseDisk` for `fs_type` and optional `expected_sha256`.
pub fn select_base_disk_for_fs(
    assets: &GuestAssets,
    caller_disk: &BaseDisk,
    fs_type: FsType,
    expected_sha256: Option<&str>,
) -> Result<BaseDisk> {
    if let Some(exp) = expected_sha256 {
        if caller_disk.sha256() == exp {
            return Ok(caller_disk.clone());
        }
        let candidates = [
            Some(assets.base_ext4.clone()),
            assets.base_ext4_256m(),
            Some(assets.base_xfs.clone()),
        ];
        for cand in candidates.into_iter().flatten() {
            if cand.is_file() {
                if let Ok(d) = BaseDisk::from_file(&cand) {
                    if d.sha256() == exp {
                        return Ok(d);
                    }
                }
            }
        }
        bail!(
            "base disk SHA-256 mismatch: seed expects {exp}, local base disk is {} (run `./scripts/build-guest.sh`)",
            caller_disk.sha256()
        );
    }
    match fs_type {
        FsType::Ext4 => Ok(caller_disk.clone()),
        FsType::Xfs => {
            assets.validate_xfs()?;
            BaseDisk::from_file(&assets.base_xfs)
        }
    }
}

/// Build compact `highlighted_decisions` that keep `BugSeed` strictly `<5 KB` and avoid duplicating `ExplicitMask`.
pub(crate) fn build_highlighted_decisions(
    policy: &CrashPolicy,
    decisions: &[CrashDecision],
) -> Vec<CrashDecision> {
    if matches!(policy, CrashPolicy::ExplicitMask { .. }) {
        return Vec::new();
    }
    decisions
        .iter()
        .filter(|d| !matches!(d.action, OpCrashAction::KeepAll))
        .take(4)
        .map(|d| {
            let mut copy = d.clone();
            if let OpCrashAction::KeepSectors { indices } = &mut copy.action {
                if indices.len() > 12 {
                    indices.truncate(12);
                }
            }
            copy
        })
        .collect()
}

pub fn write_bug_seed_with_patch(
    seed: &BugSeed,
    patch: Option<&CowDiskPatch>,
    seed_path: &Path,
) -> Result<Option<PathBuf>> {
    if let Some(parent) = seed_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut to_write = seed.clone();
    if let TargetSpec::GenericPack {
        ref mut config_json,
        ..
    } = to_write.target
    {
        if !config_json.trim().is_empty() {
            *config_json = crate::redact::redact_json_string_secrets(config_json);
        }
    }
    let mut patch_path_out = None;
    if let Some(p) = patch {
        let cow_name = format!(
            "{}.cow.json",
            seed_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("bug.seed")
        );
        let cow_path = seed_path.with_file_name(&cow_name);
        fs::write(&cow_path, serde_json::to_vec(p)?)?;
        to_write.exact_disk_patch_file = Some(cow_name);
        patch_path_out = Some(cow_path);
    }
    let json = serde_json::to_string_pretty(&to_write)?;
    fs::write(seed_path, json)?;
    Ok(patch_path_out)
}

pub struct TrialArtifacts {
    pub report: RunReport,
    pub pre_crash_durable: DurableSnapshot,
    pub volatile_ops: Vec<VolatileOp>,
    pub crash_outcome: CrashOutcome,
    pub acknowledged: BTreeMap<String, String>,
    pub deleted: BTreeSet<String>,
    pub recovered: BTreeMap<String, String>,
    pub in_flight: Option<InFlightTx>,
    pub in_flight_op: Option<u64>,
    pub ambiguous_ops: Vec<InFlightTx>,
    pub ambiguous_op_indices: Vec<u64>,
    pub acked_op_count: u64,
    pub bootstrap_completed: bool,
    pub frozen_by_barrier: bool,
    pub vm_boots: u32,
    pub trace_records: Vec<TraceRecord>,
    pub bug_seed: Option<BugSeed>,
    pub exact_disk_patch: Option<CowDiskPatch>,
}

impl TrialArtifacts {
    /// Canonical single builder shared by `run_trial`, CoW branch failures in `run_campaign`,
    /// `run_barrier_sweep` (single & nested crashes), and `apply_shrink`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assemble_from_outcome(
        target: TargetSpec,
        workload: WorkloadSpec,
        crash: CrashSpec,
        boot1_ms: u64,
        boot2_ms: u64,
        total_wall_ms: u64,
        guest_write_cache: String,
        guest_sqlite_version: Option<String>,
        guest_duckdb_version: Option<String>,
        nbd_metrics: StoreMetrics,
        pre_crash_durable: DurableSnapshot,
        volatile_ops: Vec<VolatileOp>,
        crash_outcome: CrashOutcome,
        nested: Option<(CrashOutcome, NestedCrashSummary)>,
        acknowledged: BTreeMap<String, String>,
        deleted: BTreeSet<String>,
        in_flight: Option<InFlightTx>,
        in_flight_op: Option<u64>,
        acked_op_count: u64,
        bootstrap_completed: bool,
        frozen_by_barrier: bool,
        mut verdict: OracleVerdict,
        recovered: BTreeMap<String, String>,
        mut trace_records: Vec<TraceRecord>,
        shrink: Option<ShrinkReport>,
        fiemap_attribution: Option<FiemapAttribution>,
        barrier_op_marker_id: Option<String>,
    ) -> Result<Self> {
        let base_sha = pre_crash_durable.base().sha256().to_string();
        let final_snapshot = nested
            .as_ref()
            .map(|(n_out, _)| &n_out.snapshot)
            .unwrap_or(&crash_outcome.snapshot);
        let final_post_sha = nested
            .as_ref()
            .map(|(n_out, _)| n_out.post_crash_disk_sha256.clone())
            .unwrap_or_else(|| crash_outcome.post_crash_disk_sha256.clone());

        let mut fiemap_quirk = false;
        let mut partial_note: Option<String> = None;
        if let Some(attr) = &fiemap_attribution {
            match attr {
                FiemapAttribution::KernelFsQuirk { reason, .. } => {
                    // Advisory-only diagnostic: NEVER silently downgrade real application failures
                    // to `Inconclusive` or pollute `failure_signature.violation_kinds` without an
                    // explicit `--fs xfs` differential test (block-level NBD FLUSH cannot prove
                    // inode-specific fsync).
                    fiemap_quirk = true;
                    partial_note = Some(reason.clone());
                    trace_records.push(TraceRecord::FiemapForensics {
                        fs_type: crash.fs_type,
                        quirk_detected: true,
                        detail: reason.clone(),
                    });
                }
                FiemapAttribution::DioreadNolockSuspect { note, .. } => {
                    partial_note = Some(note.clone());
                    trace_records.push(TraceRecord::FiemapForensics {
                        fs_type: crash.fs_type,
                        quirk_detected: false,
                        detail: note.clone(),
                    });
                }
                FiemapAttribution::ProvenAppBug { row, note } => {
                    trace_records.push(TraceRecord::FiemapForensics {
                        fs_type: crash.fs_type,
                        quirk_detected: false,
                        detail: format!("row {row}: {note}"),
                    });
                }
            }
        }

        // Compute semantic v2 BarrierAnchor for verify-fix replay stability.
        if let Some(sig) = &mut verdict.failure_signature {
            if sig.barrier_anchor.is_none() {
                let anchor_marker = barrier_op_marker_id.or_else(|| {
                    if let Some(op) = in_flight_op {
                        Some(format!("op:{op}"))
                    } else if acked_op_count > 0 {
                        Some(format!("after_op:{acked_op_count}"))
                    } else if bootstrap_completed {
                        Some("init".to_string())
                    } else {
                        Some("post_workload".to_string())
                    }
                });
                let feat = nemesis_search::analyze_volatile_window(
                    crash.freeze_before_flush.unwrap_or(nbd_metrics.flushes),
                    &pre_crash_durable,
                    &volatile_ops,
                );
                sig.barrier_anchor = Some(BarrierAnchor {
                    op_marker_id: anchor_marker,
                    barrier_class: Some(feat.class.as_str().to_string()),
                    extent_hash: Some(format!("{:016x}", feat.extent_hash)),
                });
            }
        }

        let nbd_summary = NbdSummary {
            base_disk_sha256: base_sha,
            pre_crash_durable_sha256: crash_outcome.pre_crash_durable_sha256.clone(),
            post_crash_disk_sha256: final_post_sha,
            writes: nbd_metrics.writes,
            fua_writes: nbd_metrics.fua_writes,
            flushes: nbd_metrics.flushes,
            volatile_ops_total: crash_outcome.volatile_ops_total,
            volatile_ops_kept: crash_outcome.volatile_ops_kept,
            volatile_ops_dropped: crash_outcome.volatile_ops_dropped,
            volatile_ops_torn: crash_outcome.volatile_ops_torn,
            dirty_sectors_post_crash: final_snapshot.dirty_sector_count(),
            faults_injected: nbd_metrics.faults_injected,
        };

        // Ensure trace_records ends with the exact PowerCut (+ optional NestedPowerCut) + OracleResult
        while matches!(
            trace_records.last(),
            Some(
                TraceRecord::PowerCut { .. }
                    | TraceRecord::NestedPowerCut { .. }
                    | TraceRecord::OracleResult { .. }
            )
        ) {
            trace_records.pop();
        }
        trace_records.push(TraceRecord::PowerCut {
            acked_ops: acked_op_count,
            frozen_by_barrier,
            policy: crash.policy.clone(),
            pre_crash_durable_sha256: crash_outcome.pre_crash_durable_sha256.clone(),
            post_crash_disk_sha256: crash_outcome.post_crash_disk_sha256.clone(),
            volatile_ops_total: crash_outcome.volatile_ops_total,
            volatile_ops_kept: crash_outcome.volatile_ops_kept,
            volatile_ops_dropped: crash_outcome.volatile_ops_dropped,
            volatile_ops_torn: crash_outcome.volatile_ops_torn,
            decisions: crash_outcome.decisions.clone(),
        });
        if let (Some((n_out, n_sum)), Some(n_spec)) = (&nested, &crash.nested_crash) {
            trace_records.push(TraceRecord::NestedPowerCut {
                recovery_flush_target: n_sum.recovery_flush_target,
                frozen_by_barrier: n_sum.frozen_by_barrier,
                policy: n_spec.policy.clone(),
                pre_nested_durable_sha256: n_out.pre_crash_durable_sha256.clone(),
                post_nested_disk_sha256: n_out.post_crash_disk_sha256.clone(),
                volatile_ops_total: n_out.volatile_ops_total,
                volatile_ops_kept: n_out.volatile_ops_kept,
                volatile_ops_dropped: n_out.volatile_ops_dropped,
                volatile_ops_torn: n_out.volatile_ops_torn,
            });
        }
        trace_records.push(TraceRecord::OracleResult {
            passed: verdict.passed,
            acknowledged_count: acknowledged.len(),
            recovered_count: recovered.len(),
            failure_signature: verdict.failure_signature.clone(),
            missing_keys: verdict.missing_keys.clone(),
            integrity_output: verdict.integrity_output.clone(),
            recovered_sample: recovered
                .iter()
                .take(5)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        });

        let (bug_seed, exact_disk_patch) = if let Some(sig) = &verdict.failure_signature {
            let highlighted = build_highlighted_decisions(&crash.policy, &crash_outcome.decisions);
            let mut seed = BugSeed {
                schema_version: SCHEMA_VERSION,
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                target: target.clone(),
                workload: workload.clone(),
                crash: crash.clone(),
                acked_op_count,
                in_flight_op,
                bootstrap_completed,
                acknowledged_count: acknowledged.len(),
                expected_failure: sig.clone(),
                nbd_summary: nbd_summary.clone(),
                exact_disk_patch_file: None,
                ambiguous_op_indices: Vec::new(),
                highlighted_decisions: highlighted,
                config_sha256: None,
                workload_sha256: None,
            };
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
            let patch = CowDiskPatch::from_snapshot(final_snapshot)?;
            (Some(seed), Some(patch))
        } else {
            (None, None)
        };

        let nested_summary = nested.map(|(_, s)| s);

        let nested_unhit = nested_summary
            .as_ref()
            .is_some_and(|ns| !ns.frozen_by_barrier);
        let explicit_inconclusive = if nested_unhit {
            Some("armed nested_crash recovery_flush barrier never fired during recovery".to_string())
        } else {
            None
        };
        let cov = CoverageProof {
            ops_attempted: workload.crash_after_op,
            ops_committed: acked_op_count + u64::from(bootstrap_completed),
            nbd_writes_workload: nbd_metrics.writes,
            barriers_captured: 0,
            barriers_evaluated: 1,
            barriers_dropped: nbd_metrics.barriers_dropped,
            volatile_bytes_evicted: nbd_metrics.volatile_bytes_evicted,
            trace_events_dropped: nbd_metrics.trace_events_dropped,
            crash_states_evaluated: 1,
            crash_states_failed: usize::from(!verdict.passed),
            faults_expected: crash.fault_schedule.is_some(),
            faults_injected: nbd_metrics.faults_injected,
            freeze_expected: crash.freeze_before_flush.is_some(),
            frozen_by_barrier,
            torn_required: false,
            volatile_ops_torn: crash_outcome.volatile_ops_torn,
            oracle_budget_exceeded: false,
            fiemap_quirk,
            partial_coverage_note: partial_note,
            ..Default::default()
        };
        let reqs = CoverageRequirements {
            min_committed_ops: if verdict.passed { 1 } else { 0 },
            require_nbd_writes: false,
            require_crash_states_evaluated: true,
            require_faults_fired: crash.fault_schedule.is_some(),
            require_freeze_hit: crash.freeze_before_flush.is_some(),
            require_torn_ops: false,
            require_exhaustive_window: false,
            require_artifact_changed: false,
            accel_parity: None,
            ..Default::default()
        };
        let (trial_verdict, _) = TrialVerdict::finalize(
            target.short_name(),
            crash.accel,
            crash.fs_type,
            total_wall_ms,
            Some("recovery".to_string()),
            verdict.violations.clone(),
            explicit_inconclusive,
            cov,
            &reqs,
            ArtifactPaths::default(),
            None,
        );

        let report = RunReport {
            schema_version: SCHEMA_VERSION,
            nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
            target,
            workload,
            crash,
            passed: trial_verdict.is_pass(),
            frozen_by_barrier,
            boot1_ms,
            boot2_ms,
            total_wall_ms,
            guest_write_cache,
            guest_sqlite_version,
            guest_duckdb_version,
            acked_op_count,
            acknowledged_count: acknowledged.len(),
            recovered_count: recovered.len(),
            nbd_metrics,
            nbd_summary,
            nested_summary,
            verdict,
            shrink,
            trial_verdict: Some(trial_verdict),
        };

        Ok(Self {
            report,
            pre_crash_durable,
            volatile_ops,
            crash_outcome,
            acknowledged,
            deleted,
            recovered,
            in_flight,
            in_flight_op,
            ambiguous_ops: Vec::new(),
            ambiguous_op_indices: Vec::new(),
            acked_op_count,
            bootstrap_completed,
            frozen_by_barrier,
            vm_boots: 2,
            trace_records,
            bug_seed,
            exact_disk_patch,
        })
    }

    /// Replace crash outcome/verdict/seed/trace atomically after shrinking so CLI stdout, JSON,
    /// `trace.jsonl`, and `bug.seed` are 100% consistent.
    pub fn apply_shrunk(
        self,
        new_policy: CrashPolicy,
        new_outcome: CrashOutcome,
        new_verdict: OracleVerdict,
        new_recovered: BTreeMap<String, String>,
        shrink_report: ShrinkReport,
    ) -> Result<Self> {
        let mut new_crash = self.report.crash.clone();
        new_crash.policy = new_policy;
        let saved_amb_ops = self.ambiguous_ops;
        let saved_amb_idx = self.ambiguous_op_indices;
        let saved_boots = self.vm_boots;
        let mut out = Self::assemble_from_outcome(
            self.report.target,
            self.report.workload,
            new_crash,
            self.report.boot1_ms,
            self.report.boot2_ms,
            self.report.total_wall_ms + shrink_report.wall_ms,
            self.report.guest_write_cache,
            self.report.guest_sqlite_version,
            self.report.guest_duckdb_version,
            self.report.nbd_metrics,
            self.pre_crash_durable,
            self.volatile_ops,
            new_outcome,
            None,
            self.acknowledged,
            self.deleted,
            self.in_flight,
            self.in_flight_op,
            self.acked_op_count,
            self.bootstrap_completed,
            self.frozen_by_barrier,
            new_verdict,
            new_recovered,
            self.trace_records,
            Some(shrink_report),
            None,
            None,
        )?;
        out.set_ambiguous_and_boots(saved_amb_ops, saved_amb_idx, saved_boots)?;
        Ok(out)
    }

    pub(crate) fn set_ambiguous_and_boots(
        &mut self,
        ambiguous_ops: Vec<InFlightTx>,
        ambiguous_op_indices: Vec<u64>,
        vm_boots: u32,
    ) -> Result<()> {
        self.ambiguous_ops = ambiguous_ops;
        self.ambiguous_op_indices = ambiguous_op_indices.clone();
        self.vm_boots = vm_boots;
        if let Some(seed) = &mut self.bug_seed {
            seed.ambiguous_op_indices = ambiguous_op_indices;
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
        }
        Ok(())
    }

    pub fn write_trace_jsonl(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let f = File::create(path)?;
        let mut w = BufWriter::new(f);
        for rec in &self.trace_records {
            writeln!(w, "{}", serde_json::to_string(rec)?)?;
        }
        w.flush()?;
        Ok(())
    }

    pub fn write_bug_seed(&self, seed_path: &Path, save_exact_disk: bool) -> Result<Option<PathBuf>> {
        let Some(seed) = &self.bug_seed else {
            return Ok(None);
        };
        let patch = if save_exact_disk {
            self.exact_disk_patch.as_ref()
        } else {
            None
        };
        write_bug_seed_with_patch(seed, patch, seed_path)
    }
}

/// Deterministic key-value workload generator.
pub fn generate_workload_ops(spec: &WorkloadSpec) -> Vec<(String, String)> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.workload_seed);
    let mut ops = Vec::with_capacity(spec.total_ops as usize);
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

    for i in 1..=spec.total_ops {
        let key = format!("k{:04}", i);
        let prefix = format!("op{i:04}_");
        let target_len = spec.value_bytes.max(prefix.len());
        let mut val = String::with_capacity(target_len);
        val.push_str(&prefix);
        while val.len() < target_len {
            let idx = rng.gen_range(0..alphabet.len());
            val.push(alphabet[idx] as char);
        }
        val.truncate(target_len);
        ops.push((key, val));
    }
    ops
}

pub(super) fn drain_nbd_trace(
    nbd: &NbdServerHandle,
    last_len: &mut usize,
    out: &mut Vec<TraceRecord>,
) -> (u64, u64, u64, usize) {
    nbd.with_store(|st| {
        let trace = st.trace();
        if trace.len() > *last_len {
            for ev in &trace[*last_len..] {
                out.push(TraceRecord::NbdEvent { event: ev.clone() });
            }
            *last_len = trace.len();
        }
        (
            st.trace_seq(),
            st.op_seq(),
            st.flush_epoch(),
            st.volatile_ops().len(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_confined_rel_path_handles_empty_parent_as_cwd() -> Result<()> {
        let p = resolve_confined_rel_path(Path::new(""), "Cargo.toml")?;
        assert!(p.is_absolute());
        assert!(p.ends_with("Cargo.toml"));
        assert!(resolve_confined_rel_path(Path::new(""), "../outside").is_err());
        Ok(())
    }
}


