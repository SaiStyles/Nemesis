//! 100% Rootless, Hardened OCI / Docker-Archive -> Deterministic Read-Only EROFS Converter.
//!
//! Zero Docker daemon, zero `sudo`, zero host `unshare`, and zero host-filesystem extraction of
//! untrusted container layers.

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

pub mod pull;
pub use pull::{parse_oci_image_ref, pull_oci_image, OciImageRef};

pub const OCI_EPOCH: u64 = 1_765_929_600;
pub const OCI_EROFS_UUID: &str = "55555555-6666-4777-8888-999999999999";
/// Bump whenever OCI whiteout/usrmerge/EROFS conversion semantics change so stale cached `.erofs`
/// files are automatically rebuilt instead of masking fixes.
pub const OCI_CONVERTER_VERSION: u32 = 2;

const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB cumulative across all layers
const MAX_SINGLE_FILE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_INODES: usize = 250_000;
const MAX_TOTAL_TAR_ENTRIES: usize = 1_000_000;
const MAX_PATH_COMPONENTS: usize = 256;
const MAX_STAGED_PATH_BYTES: usize = 64 * 1024 * 1024; // 64 MiB Phase-1 staging memory cap
const MAX_SYMLINK_DEPTH: usize = 16;
const MAX_SYMLINK_HOPS: usize = 32;
const MAX_PATH_LEN: usize = 4096;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempFileGuard {
    path: PathBuf,
    disarmed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unique_tmp_path(dir: &Path, prefix: &str, ext: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{prefix}.{}.{seq}.{}.{ext}", std::process::id(), now_nanos()))
}

struct BudgetReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> BudgetReader<R> {
    fn new(inner: R, budget: u64) -> Self {
        Self {
            inner,
            remaining: budget,
        }
    }
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        if (n as u64) > self.remaining {
            self.remaining = 0;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "container image exceeded cumulative uncompressed stream budget ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
                ),
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Extracted OCI container runtime metadata persisted alongside `<digest>.erofs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OciImageMeta {
    pub digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub erofs_sha256: String,
    #[serde(default)]
    pub converter_version: u32,
    pub os: String,
    pub architecture: String,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub exposed_ports: Vec<u16>,
}

impl OciImageMeta {
    /// Returns deduplicated stateful mount paths combining OCI `Config.Volumes` and last-wins `$PGDATA`
    /// (resolving relative paths against `working_dir` and deduplicating nested mounts such as
    /// Postgres 18's `/var/lib/postgresql` + `/var/lib/postgresql/18/docker`).
    pub fn inferred_data_mounts(&self) -> Vec<String> {
        let mut raw = BTreeSet::new();
        let base_wd = if self.working_dir.trim().is_empty() {
            "/".to_string()
        } else {
            normalize_abs_mount_path(&self.working_dir)
        };
        let resolve_mount = |p: &str| -> String {
            let trimmed = p.trim();
            if trimmed.starts_with('/') {
                normalize_abs_mount_path(trimmed)
            } else {
                normalize_abs_mount_path(&format!("{base_wd}/{trimmed}"))
            }
        };
        for v in &self.volumes {
            let norm = resolve_mount(v);
            if !norm.is_empty() && norm != "/" {
                raw.insert(norm);
            }
        }
        // Last-wins PGDATA in OCI Env so derived images overriding base PGDATA don't leak stale mounts.
        let mut last_pgdata: Option<&str> = None;
        for kv in &self.env {
            if let Some(val) = kv.strip_prefix("PGDATA=") {
                last_pgdata = Some(val);
            }
        }
        if let Some(val) = last_pgdata {
            let norm = resolve_mount(val);
            if !norm.is_empty() && norm != "/" {
                raw.insert(norm);
            }
        }
        // Deduplicate nested mounts: if both `/var/lib/postgresql` and `/var/lib/postgresql/18/docker`
        // exist, bind-mounting the parent `/var/lib/postgresql` already backs the child on NBD ext4!
        let ordered: Vec<String> = raw.into_iter().collect();
        let mut deduped: Vec<String> = Vec::new();
        for p in ordered {
            let covered_by_parent = deduped.iter().any(|parent| {
                p == *parent || (p.starts_with(parent.as_str()) && p.as_bytes().get(parent.len()) == Some(&b'/'))
            });
            if !covered_by_parent {
                deduped.push(p);
            }
        }
        deduped
    }
}

/// Result of importing an OCI / Docker tarball into the content-addressed `.nemesis-cache/oci/` cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedOciImage {
    pub digest: String,
    pub erofs_path: PathBuf,
    pub erofs_sha256: String,
    pub meta_path: PathBuf,
    pub meta: OciImageMeta,
    pub cache_hit: bool,
}

#[derive(Debug, Clone, Copy)]
struct PayloadRef {
    offset: u64,
    len: u64,
    inode_group_id: u64,
}

#[derive(Debug, Clone)]
enum VfsKind {
    Dir,
    File(PayloadRef),
    Symlink(String),
}

#[derive(Debug, Clone)]
struct VfsNode {
    uid: u32,
    gid: u32,
    mode: u32,
    kind: VfsKind,
}

struct BackingStore {
    file: File,
    write_pos: u64,
    next_inode_group: u64,
    total_bytes: u64,
}

impl BackingStore {
    fn new(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("failed creating OCI payload backing store {}", path.display()))?;
        Ok(Self {
            file,
            write_pos: 0,
            next_inode_group: 1,
            total_bytes: 0,
        })
    }

    fn write_payload<R: Read>(&mut self, reader: &mut R, declared_len: u64) -> Result<PayloadRef> {
        if declared_len > MAX_SINGLE_FILE_BYTES {
            bail!(
                "container file exceeds maximum allowed size ({declared_len} > {MAX_SINGLE_FILE_BYTES} bytes)"
            );
        }
        if self
            .total_bytes
            .checked_add(declared_len)
            .is_none_or(|t| t > MAX_TOTAL_UNCOMPRESSED_BYTES)
        {
            bail!(
                "container image exceeds maximum allowed uncompressed size ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
            );
        }
        self.file.seek(SeekFrom::Start(self.write_pos))?;
        let offset = self.write_pos;
        let mut limited = reader.take(declared_len.saturating_add(1));
        let copied = io::copy(&mut limited, &mut self.file)?;
        if copied != declared_len {
            bail!("tar entry truncated or oversized (expected {declared_len}, copied {copied})");
        }
        self.write_pos = self
            .write_pos
            .checked_add(copied)
            .ok_or_else(|| anyhow!("backing store offset overflow"))?;
        self.total_bytes = self
            .total_bytes
            .checked_add(copied)
            .ok_or_else(|| anyhow!("backing store total bytes overflow"))?;
        let group = self.next_inode_group;
        self.next_inode_group += 1;
        Ok(PayloadRef {
            offset,
            len: copied,
            inode_group_id: group,
        })
    }
}

/// Staged non-whiteout operation collected during Pass 1 of a single layer so all
/// `.wh..wh..opq` and `.wh.<name>` whiteouts strictly scope to lower layers (OCI Image Layer Spec).
enum StagedOp {
    Dir {
        clean_comps: Vec<String>,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    File {
        clean_comps: Vec<String>,
        uid: u32,
        gid: u32,
        mode: u32,
        payload: PayloadRef,
    },
    Symlink {
        clean_comps: Vec<String>,
        uid: u32,
        gid: u32,
        target: String,
    },
    Hardlink {
        clean_comps: Vec<String>,
        target_comps: Vec<String>,
    },
}

fn extract_pax_u32_and_sparse<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    raw_path: &str,
) -> Result<(Option<u32>, Option<u32>, bool)> {
    let mut pax_uid: Option<u32> = None;
    let mut pax_gid: Option<u32> = None;
    let mut is_pax_sparse = false;
    if let Ok(Some(exts)) = entry.pax_extensions() {
        for ext_res in exts {
            let ext = ext_res.with_context(|| format!("corrupt PAX extension on {raw_path:?}"))?;
            let key = ext.key().unwrap_or("");
            if key.starts_with("GNU.sparse.") {
                is_pax_sparse = true;
            } else if key == "uid" {
                let s = ext.value().unwrap_or("");
                let v: u64 = s
                    .parse()
                    .with_context(|| format!("invalid PAX uid {s:?} on {raw_path:?}"))?;
                pax_uid = Some(
                    u32::try_from(v)
                        .map_err(|_| anyhow!("PAX uid {v} exceeds u32::MAX on {raw_path:?}"))?,
                );
            } else if key == "gid" {
                let s = ext.value().unwrap_or("");
                let v: u64 = s
                    .parse()
                    .with_context(|| format!("invalid PAX gid {s:?} on {raw_path:?}"))?;
                pax_gid = Some(
                    u32::try_from(v)
                        .map_err(|_| anyhow!("PAX gid {v} exceeds u32::MAX on {raw_path:?}"))?,
                );
            }
        }
    }
    Ok((pax_uid, pax_gid, is_pax_sparse))
}

/// Pure in-memory canonical VFS merger over ordered OCI layers.
struct VfsMerger {
    entries: BTreeMap<String, VfsNode>,
    backing: BackingStore,
    remaining_stream_budget: u64,
    total_tar_entries: usize,
}

impl VfsMerger {
    fn new(backing: BackingStore) -> Self {
        Self {
            entries: BTreeMap::new(),
            backing,
            remaining_stream_budget: MAX_TOTAL_UNCOMPRESSED_BYTES,
            total_tar_entries: 0,
        }
    }

    fn apply_layer<R: Read>(&mut self, layer_reader: R) -> Result<()> {
        // Peek magic bytes to auto-detect gzip (`1f 8b`), zstd (`28 b5 2f fd`), or raw tar.
        let mut buf_reader = BufReader::new(layer_reader);
        let magic = {
            let mut m = [0u8; 4];
            let mut got = 0;
            while got < 4 {
                let n = buf_reader.read(&mut m[got..])?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            (m, got)
        };
        if magic.1 == 0 {
            return Ok(());
        }
        let chained = io::Cursor::new(magic.0[..magic.1].to_vec()).chain(buf_reader);

        let is_gzip = magic.1 >= 2 && magic.0[0] == 0x1f && magic.0[1] == 0x8b;
        let is_zstd =
            magic.1 >= 4 && magic.0[0] == 0x28 && magic.0[1] == 0xb5 && magic.0[2] == 0x2f && magic.0[3] == 0xfd;

        let budget = self.remaining_stream_budget;
        let consumed = if is_gzip {
            let gz = MultiGzDecoder::new(chained);
            let mut br = BudgetReader::new(gz, budget);
            self.apply_uncompressed_tar(&mut br)?;
            budget - br.remaining
        } else if is_zstd {
            let dec = ruzstd::StreamingDecoder::new(chained)
                .map_err(|e| anyhow!("failed initializing pure-Rust ruzstd layer decoder: {e}"))?;
            let mut br = BudgetReader::new(dec, budget);
            self.apply_uncompressed_tar(&mut br)?;
            budget - br.remaining
        } else {
            let mut br = BudgetReader::new(chained, budget);
            self.apply_uncompressed_tar(&mut br)?;
            budget - br.remaining
        };
        self.remaining_stream_budget = self.remaining_stream_budget.saturating_sub(consumed);
        Ok(())
    }

    fn apply_uncompressed_tar<R: Read>(&mut self, reader: R) -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        let mut opaque_dirs: Vec<Vec<String>> = Vec::new();
        let mut whiteouts: Vec<(Vec<String>, String)> = Vec::new();
        let mut staged_ops: Vec<StagedOp> = Vec::new();
        let mut staged_path_bytes = 0usize;

        // Phase 1: Stream this layer's tar entries once, separating whiteouts from additions
        // (payloads go directly into `self.backing` without buffering files in RAM).
        for entry_res in archive.entries().context("failed reading OCI layer tar")? {
            let mut entry = entry_res.context("corrupt OCI layer tar entry")?;
            self.total_tar_entries = self.total_tar_entries.saturating_add(1);
            if self.total_tar_entries > MAX_TOTAL_TAR_ENTRIES {
                bail!("container image exceeded cumulative tar entry cap ({MAX_TOTAL_TAR_ENTRIES})");
            }
            let entry_type = entry.header().entry_type();

            // Skip PAX global/extended metadata pseudo-entries (handled internally by `tar` crate).
            if matches!(
                entry_type,
                tar::EntryType::XGlobalHeader
                    | tar::EntryType::XHeader
                    | tar::EntryType::GNULongName
                    | tar::EntryType::GNULongLink
            ) {
                continue;
            }

            let raw_path = entry
                .path()
                .context("invalid path in OCI layer tar")?
                .to_string_lossy()
                .into_owned();
            staged_path_bytes = staged_path_bytes.saturating_add(raw_path.len() + 128);
            if staged_path_bytes > MAX_STAGED_PATH_BYTES || staged_ops.len() > MAX_INODES * 2 {
                bail!(
                    "container layer exceeded Phase-1 staging memory/entry cap (bytes={staged_path_bytes}, ops={})",
                    staged_ops.len()
                );
            }
            let clean_comps = sanitize_tar_components(&raw_path)?;
            if clean_comps.is_empty() {
                // Root `.` entry — we emit canonical `.` (0:0 0o755) unconditionally.
                continue;
            }

            let (parent_comps, leaf) = clean_comps.split_at(clean_comps.len() - 1);
            let leaf_name = &leaf[0];

            // Collect OCI whiteouts (applied strictly against pre-layer state in Phase 2A!).
            if leaf_name == ".wh..wh..opq" {
                opaque_dirs.push(parent_comps.to_vec());
                continue;
            }
            if let Some(target_name) = leaf_name.strip_prefix(".wh.") {
                if target_name.is_empty()
                    || target_name == "."
                    || target_name == ".."
                    || target_name.contains('/')
                    || target_name.contains('\0')
                {
                    bail!("malicious whiteout entry {raw_path:?}");
                }
                whiteouts.push((parent_comps.to_vec(), target_name.to_string()));
                continue;
            }

            // Strip unsafe special files (char/block device nodes, FIFOs, sockets).
            if matches!(
                entry_type,
                tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
            ) {
                continue;
            }

            let (pax_uid, pax_gid, is_pax_sparse) =
                extract_pax_u32_and_sparse(&mut entry, &raw_path)?;
            let uid = match pax_uid {
                Some(u) => u,
                None => {
                    let raw_u = entry.header().uid().unwrap_or(0);
                    u32::try_from(raw_u)
                        .map_err(|_| anyhow!("tar uid {raw_u} exceeds u32::MAX on {raw_path:?}"))?
                }
            };
            let gid = match pax_gid {
                Some(g) => g,
                None => {
                    let raw_g = entry.header().gid().unwrap_or(0);
                    u32::try_from(raw_g)
                        .map_err(|_| anyhow!("tar gid {raw_g} exceeds u32::MAX on {raw_path:?}"))?
                }
            };
            // Strip SUID/SGID (0o6000), preserve sticky bit (0o1000) & rwx (0o0777).
            let raw_mode = entry.header().mode().unwrap_or(0o644) & 0o1777;

            let is_log_sparse_skip = leaf_name == "lastlog" || leaf_name == "faillog";
            if entry_type == tar::EntryType::GNUSparse || is_pax_sparse {
                if is_log_sparse_skip {
                    continue;
                }
                bail!(
                    "unsupported GNU/PAX sparse regular file {raw_path:?} in OCI layer (would corrupt holes)"
                );
            }

            match entry_type {
                tar::EntryType::Directory => {
                    staged_ops.push(StagedOp::Dir {
                        clean_comps,
                        uid,
                        gid,
                        mode: raw_mode,
                    });
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    let declared_len = entry.size();
                    if declared_len > MAX_SINGLE_FILE_BYTES && is_log_sparse_skip {
                        // Only skip if it won't exceed remaining cumulative stream budget.
                        if declared_len <= self.remaining_stream_budget {
                            continue;
                        }
                        bail!("oversized non-sparse {raw_path:?} ({declared_len} bytes) exceeds stream budget");
                    }
                    let payload = self.backing.write_payload(&mut entry, declared_len)?;
                    staged_ops.push(StagedOp::File {
                        clean_comps,
                        uid,
                        gid,
                        mode: raw_mode,
                        payload,
                    });
                }
                tar::EntryType::Symlink => {
                    let link_target = entry
                        .link_name()
                        .context("invalid symlink target in OCI layer")?
                        .ok_or_else(|| anyhow!("symlink {raw_path:?} missing link target"))?
                        .to_string_lossy()
                        .into_owned();
                    if link_target.contains('\0') || link_target.len() > MAX_PATH_LEN {
                        bail!("invalid symlink target on {raw_path:?}");
                    }
                    staged_ops.push(StagedOp::Symlink {
                        clean_comps,
                        uid,
                        gid,
                        target: link_target,
                    });
                }
                tar::EntryType::Link => {
                    let link_raw = entry
                        .link_name()
                        .context("invalid hardlink target in OCI layer")?
                        .ok_or_else(|| anyhow!("hardlink {raw_path:?} missing target"))?
                        .to_string_lossy()
                        .into_owned();
                    let target_comps = sanitize_tar_components(&link_raw)?;
                    if target_comps.is_empty() {
                        bail!("hardlink {raw_path:?} points to root");
                    }
                    staged_ops.push(StagedOp::Hardlink {
                        clean_comps,
                        target_comps,
                    });
                }
                _ => {}
            }
        }

        // Phase 2A: Apply all opaque-dir and individual whiteouts against PRE-LAYER state ONLY.
        for opq_parent in opaque_dirs {
            let resolved_parent = self.resolve_parent_dir(&opq_parent)?;
            self.prune_children(&resolved_parent);
        }
        for (wh_parent, target_name) in whiteouts {
            let resolved_parent = self.resolve_parent_dir(&wh_parent)?;
            let victim = join_vfs(&resolved_parent, &target_name);
            self.remove_path_and_subtree(&victim);
        }

        // Phase 2B: Apply all non-whiteout additions in tar order so same-layer dotfiles/files survive!
        for op in staged_ops {
            match op {
                StagedOp::Dir {
                    clean_comps,
                    uid,
                    gid,
                    mode,
                } => {
                    let (parent_comps, leaf) = clean_comps.split_at(clean_comps.len() - 1);
                    let resolved_parent = self.resolve_parent_dir(parent_comps)?;
                    let full_path = join_vfs(&resolved_parent, &leaf[0]);
                    self.ensure_parent_dirs(&resolved_parent)?;
                    match self.entries.get(&full_path) {
                        Some(existing) if matches!(existing.kind, VfsKind::Dir) => {
                            if let Some(node) = self.entries.get_mut(&full_path) {
                                node.uid = uid;
                                node.gid = gid;
                                node.mode = mode;
                            }
                        }
                        Some(existing) if matches!(existing.kind, VfsKind::Symlink(_)) => {
                            // Preserve Debian/Ubuntu usrmerge & /var/run -> /run symlinks pointing to dirs!
                            let resolved_target = self.resolve_parent_dir(&clean_comps)?;
                            if let Some(target_node) = self.entries.get_mut(&resolved_target) {
                                if matches!(target_node.kind, VfsKind::Dir) {
                                    target_node.uid = uid;
                                    target_node.gid = gid;
                                    target_node.mode = mode;
                                    continue;
                                }
                            }
                            self.remove_path_and_subtree(&full_path);
                            self.check_inode_cap(&full_path)?;
                            self.entries.insert(
                                full_path,
                                VfsNode {
                                    uid,
                                    gid,
                                    mode,
                                    kind: VfsKind::Dir,
                                },
                            );
                        }
                        _ => {
                            self.remove_path_and_subtree(&full_path);
                            self.check_inode_cap(&full_path)?;
                            self.entries.insert(
                                full_path,
                                VfsNode {
                                    uid,
                                    gid,
                                    mode,
                                    kind: VfsKind::Dir,
                                },
                            );
                        }
                    }
                }
                StagedOp::File {
                    clean_comps,
                    uid,
                    gid,
                    mode,
                    payload,
                } => {
                    let (parent_comps, leaf) = clean_comps.split_at(clean_comps.len() - 1);
                    let resolved_parent = self.resolve_parent_dir(parent_comps)?;
                    let full_path = join_vfs(&resolved_parent, &leaf[0]);
                    self.ensure_parent_dirs(&resolved_parent)?;
                    self.remove_path_and_subtree(&full_path);
                    self.check_inode_cap(&full_path)?;
                    self.entries.insert(
                        full_path,
                        VfsNode {
                            uid,
                            gid,
                            mode,
                            kind: VfsKind::File(payload),
                        },
                    );
                }
                StagedOp::Symlink {
                    clean_comps,
                    uid,
                    gid,
                    target,
                } => {
                    let (parent_comps, leaf) = clean_comps.split_at(clean_comps.len() - 1);
                    let resolved_parent = self.resolve_parent_dir(parent_comps)?;
                    let full_path = join_vfs(&resolved_parent, &leaf[0]);
                    self.ensure_parent_dirs(&resolved_parent)?;
                    self.remove_path_and_subtree(&full_path);
                    self.check_inode_cap(&full_path)?;
                    self.entries.insert(
                        full_path,
                        VfsNode {
                            uid,
                            gid,
                            mode: 0o777,
                            kind: VfsKind::Symlink(target),
                        },
                    );
                }
                StagedOp::Hardlink {
                    clean_comps,
                    target_comps,
                } => {
                    let (parent_comps, leaf) = clean_comps.split_at(clean_comps.len() - 1);
                    let resolved_parent = self.resolve_parent_dir(parent_comps)?;
                    let full_path = join_vfs(&resolved_parent, &leaf[0]);
                    let (lp, ll) = target_comps.split_at(target_comps.len() - 1);
                    let resolved_lp = self.resolve_parent_dir(lp)?;
                    let resolved_target = join_vfs(&resolved_lp, &ll[0]);
                    let cloned_node = match self.entries.get(&resolved_target) {
                        Some(node)
                            if matches!(node.kind, VfsKind::File(_) | VfsKind::Symlink(_)) =>
                        {
                            node.clone()
                        }
                        _ => {
                            bail!(
                                "hardlink {full_path:?} -> {resolved_target:?} does not reference an existing file or symlink"
                            );
                        }
                    };
                    self.ensure_parent_dirs(&resolved_parent)?;
                    self.remove_path_and_subtree(&full_path);
                    self.check_inode_cap(&full_path)?;
                    self.entries.insert(full_path, cloned_node);
                }
            }
        }
        Ok(())
    }

    fn check_inode_cap(&self, path: &str) -> Result<()> {
        if self.entries.len() >= MAX_INODES && !self.entries.contains_key(path) {
            bail!("container image exceeds maximum allowed inode count ({MAX_INODES})");
        }
        Ok(())
    }

    /// Resolve intermediate directory symlinks inside the virtual root (bounded depth/hops,
    /// strictly confined to `/` — never touches the host filesystem).
    fn resolve_parent_dir(&self, comps: &[String]) -> Result<String> {
        let mut stack: Vec<String> = Vec::with_capacity(comps.len());
        let mut queue: Vec<String> = comps.iter().rev().cloned().collect();
        let mut total_hops = 0usize;

        while let Some(comp) = queue.pop() {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                stack.pop();
                continue;
            }
            stack.push(comp);
            let cur = stack.join("/");
            if let Some(VfsNode {
                kind: VfsKind::Symlink(target),
                ..
            }) = self.entries.get(&cur)
            {
                total_hops += 1;
                if total_hops > MAX_SYMLINK_HOPS || stack.len() > MAX_SYMLINK_DEPTH * 4 {
                    bail!("symlink loop or excessive symlink depth resolving virtual path {cur:?}");
                }
                // Pop the symlink component itself; if target is absolute, reset to virtual `/`.
                stack.pop();
                if target.starts_with('/') {
                    stack.clear();
                }
                let mut target_parts: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .map(|s| s.to_string())
                    .collect();
                if target_parts.len() > MAX_SYMLINK_DEPTH * 4 {
                    bail!("excessive symlink target component count on {cur:?}");
                }
                // Push in reverse so the first component of target is popped next.
                while let Some(part) = target_parts.pop() {
                    queue.push(part);
                }
            }
        }
        Ok(stack.join("/"))
    }

    fn ensure_parent_dirs(&mut self, dir: &str) -> Result<()> {
        if dir.is_empty() {
            return Ok(());
        }
        let mut cur = String::new();
        for part in dir.split('/') {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(part);
            let needs_insert = match self.entries.get(&cur) {
                Some(VfsNode {
                    kind: VfsKind::Dir, ..
                }) => false,
                Some(_) => {
                    // Replace conflicting non-directory ancestor cleanly so EROFS tree stays valid.
                    self.remove_path_and_subtree(&cur);
                    true
                }
                None => true,
            };
            if needs_insert {
                self.check_inode_cap(&cur)?;
                self.entries.insert(
                    cur.clone(),
                    VfsNode {
                        uid: 0,
                        gid: 0,
                        mode: 0o755,
                        kind: VfsKind::Dir,
                    },
                );
            }
        }
        Ok(())
    }

    fn prune_children(&mut self, dir: &str) {
        if dir.is_empty() {
            self.entries.clear();
            return;
        }
        let start = format!("{dir}/");
        let end = format!("{dir}0"); // ASCII '0' == '/' + 1
        let to_remove: Vec<String> = self
            .entries
            .range(start..end)
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_remove {
            self.entries.remove(&k);
        }
    }

    fn remove_path_and_subtree(&mut self, path: &str) {
        self.entries.remove(path);
        self.prune_children(path);
    }

    /// Stream canonical sorted PAX tar (with entry #0 = `.` `0:0 0o755`) into `writer`.
    fn write_canonical_tar<W: Write>(&mut self, writer: W) -> Result<()> {
        let mut builder = tar::Builder::new(writer);
        builder.mode(tar::HeaderMode::Deterministic);

        // Entry #0: explicit `.` root dir so `mkfs.erofs --tar=f` NEVER leaks host UID/0777 onto `/`.
        let mut root_hdr = tar::Header::new_ustar();
        root_hdr.set_entry_type(tar::EntryType::Directory);
        root_hdr.set_size(0);
        root_hdr.set_uid(0);
        root_hdr.set_gid(0);
        root_hdr.set_mode(0o755);
        root_hdr.set_mtime(OCI_EPOCH);
        root_hdr.set_path(".")?;
        root_hdr.set_cksum();
        builder.append(&root_hdr, io::empty())?;

        let mut emitted_inodes: HashMap<u64, String> = HashMap::new();
        let mut buf = vec![0u8; 64 * 1024];

        for (path, node) in &self.entries {
            match &node.kind {
                VfsKind::Dir => {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Directory);
                    hdr.set_size(0);
                    hdr.set_uid(node.uid as u64);
                    hdr.set_gid(node.gid as u64);
                    hdr.set_mode(node.mode);
                    hdr.set_mtime(OCI_EPOCH);
                    builder.append_data(&mut hdr, path, io::empty())?;
                }
                VfsKind::Symlink(target) => {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Symlink);
                    hdr.set_size(0);
                    hdr.set_uid(node.uid as u64);
                    hdr.set_gid(node.gid as u64);
                    hdr.set_mode(0o777);
                    hdr.set_mtime(OCI_EPOCH);
                    builder.append_link(&mut hdr, path, target)?;
                }
                VfsKind::File(payload) => {
                    if let Some(first_path) = emitted_inodes.get(&payload.inode_group_id) {
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_entry_type(tar::EntryType::Link);
                        hdr.set_size(0);
                        hdr.set_uid(node.uid as u64);
                        hdr.set_gid(node.gid as u64);
                        hdr.set_mode(node.mode);
                        hdr.set_mtime(OCI_EPOCH);
                        builder.append_link(&mut hdr, path, first_path)?;
                    } else {
                        emitted_inodes.insert(payload.inode_group_id, path.clone());
                        self.backing.file.seek(SeekFrom::Start(payload.offset))?;
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_entry_type(tar::EntryType::Regular);
                        hdr.set_size(payload.len);
                        hdr.set_uid(node.uid as u64);
                        hdr.set_gid(node.gid as u64);
                        hdr.set_mode(node.mode);
                        hdr.set_mtime(OCI_EPOCH);
                        // Read directly via slice reader to avoid cloning big files into RAM.
                        let slice_reader = SliceReader {
                            file: &mut self.backing.file,
                            remaining: payload.len,
                            _scratch: &mut buf,
                        };
                        builder.append_data(&mut hdr, path, slice_reader)?;
                    }
                }
            }
        }

        builder.finish()?;
        Ok(())
    }
}

struct SliceReader<'a> {
    file: &'a mut File,
    remaining: u64,
    _scratch: &'a mut [u8],
}

impl Read for SliceReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let max = (self.remaining as usize).min(out.len());
        let n = self.file.read(&mut out[..max])?;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

fn sanitize_tar_components(raw: &str) -> Result<Vec<String>> {
    if raw.contains('\0') {
        bail!("NUL byte in tar path");
    }
    if raw.len() > MAX_PATH_LEN {
        bail!("tar path exceeds {MAX_PATH_LEN} bytes");
    }
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    let mut comps = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            bail!("path traversal '..' rejected in tar entry {raw:?}");
        }
        comps.push(seg.to_string());
        if comps.len() > MAX_PATH_COMPONENTS {
            bail!("tar path exceeds max depth ({MAX_PATH_COMPONENTS} components): {raw:?}");
        }
    }
    Ok(comps)
}

fn join_vfs(parent: &str, leaf: &str) -> String {
    if parent.is_empty() {
        leaf.to_string()
    } else {
        format!("{parent}/{leaf}")
    }
}

fn normalize_abs_mount_path(raw: &str) -> String {
    let mut out = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            out.pop();
            continue;
        }
        out.push(seg);
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", out.join("/"))
    }
}

fn validate_archive_member_path(p: &str) -> Result<String> {
    let comps = sanitize_tar_components(p)?;
    if comps.is_empty() {
        bail!("empty archive member path {p:?}");
    }
    Ok(comps.join("/"))
}

fn sha256_open_file(file: &mut File) -> Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hex_encode(&hasher.finalize()))
}

/// Auto-detect and import a `docker-archive` or `oci-archive` tarball into `.nemesis-cache/oci/`.
/// Opens the tarball ONCE and hashes & parses that same file handle (zero TOCTOU race).
pub fn import_oci_tar_file(cache_dir: &Path, tar_path: &Path) -> Result<ImportedOciImage> {
    if !tar_path.is_file() {
        let fname = tar_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(".nemesis-app.tar");
        bail!(
            "OCI/Docker tarball not found: {} (hint: build and export your container first via `docker build --platform linux/amd64 -t app:nemesis . && docker save app:nemesis -o {}`, or use `nemesis init --binary ./app` for static Linux binaries)",
            tar_path.display(),
            fname
        );
    }
    let mut f = File::open(tar_path)
        .with_context(|| format!("failed opening tarball {}", tar_path.display()))?;
    let input_sha = sha256_open_file(&mut f)?;
    if let Some(cached) = try_load_cached_lenient(cache_dir, &input_sha)? {
        return Ok(cached);
    }
    import_from_staged_tar(cache_dir, tar_path, f, &input_sha)
}

/// Stream a `docker save <image>` or `oci-archive` tarball directly from `reader` (e.g., stdin)
/// without leaving a permanent uncompressed `.tar` copy on disk (prevents GHA 14 GB SSD bloat!).
pub fn import_oci_tar_stream<R: Read>(cache_dir: &Path, mut reader: R) -> Result<ImportedOciImage> {
    let oci_dir = cache_dir.join("oci");
    fs::create_dir_all(&oci_dir)?;
    let tmp_tar = unique_tmp_path(&oci_dir, "import-stream", "tar.tmp");
    let _tar_guard = TempFileGuard::new(tmp_tar.clone());
    let mut out = File::create(&tmp_tar)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow!("stream length overflow"))?;
        if total > MAX_TOTAL_UNCOMPRESSED_BYTES {
            bail!("OCI import stream exceeded {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes");
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    drop(out);

    let input_sha = hex_encode(&hasher.finalize());
    if let Some(cached) = try_load_cached_lenient(cache_dir, &input_sha)? {
        return Ok(cached);
    }
    let f = File::open(&tmp_tar)?;
    import_from_staged_tar(cache_dir, &tmp_tar, f, &input_sha)
}

/// Load a previously imported OCI image from `.nemesis-cache/oci/` by its 64-hex SHA-256 digest.
pub fn load_cached_oci_image(cache_dir: &Path, digest: &str) -> Result<ImportedOciImage> {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid OCI image digest {digest:?} (expected 64-char hex or sha256:<hex>)");
    }
    let lower = hex.to_ascii_lowercase();
    try_load_cached(cache_dir, &lower)?.ok_or_else(|| {
        anyhow!(
            "cached OCI image {lower} not found in {} — import it first via `nemesis oci-import`",
            cache_dir.join("oci").display()
        )
    })
}

/// Save a lightweight named tag pointer under `.nemesis-cache/oci/tags/<name>.json` so `nemesis.toml`
/// can reference `image = "oci:<name>"` without storing huge uncompressed `.tar` files in the repo.
pub fn save_oci_tag(cache_dir: &Path, tag: &str, img: &ImportedOciImage) -> Result<PathBuf> {
    validate_oci_tag(tag)?;
    let tags_dir = cache_dir.join("oci").join("tags");
    fs::create_dir_all(&tags_dir)?;
    let tag_path = tags_dir.join(format!("{tag}.json"));
    let tmp_path = unique_tmp_path(&tags_dir, tag, "json.tmp");
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let doc = serde_json::json!({
        "digest": img.digest,
        "erofs_sha256": img.erofs_sha256,
    });
    fs::write(&tmp_path, serde_json::to_string_pretty(&doc)?)?;
    fs::rename(&tmp_path, &tag_path)?;
    tmp_guard.disarm();
    Ok(tag_path)
}

/// Load a named OCI tag previously saved via `save_oci_tag` (`nemesis oci-import --name <tag>`).
pub fn load_oci_tag(cache_dir: &Path, tag: &str) -> Result<ImportedOciImage> {
    validate_oci_tag(tag)?;
    let tag_path = cache_dir.join("oci").join("tags").join(format!("{tag}.json"));
    let raw = fs::read_to_string(&tag_path).with_context(|| {
        format!(
            "OCI tag {tag:?} not found ({}) — import it via `docker save ... | nemesis oci-import --name {tag}`",
            tag_path.display()
        )
    })?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let digest = val
        .get("digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("corrupt OCI tag file {}: missing `digest`", tag_path.display()))?;
    let loaded = load_cached_oci_image(cache_dir, digest)?;
    if let Some(expected_sha) = val.get("erofs_sha256").and_then(|v| v.as_str()) {
        if !expected_sha.is_empty() && loaded.erofs_sha256 != expected_sha {
            bail!(
                "OCI EROFS SHA-256 mismatch for tag {tag:?}: tag expects {expected_sha}, cached file {} has {}",
                loaded.erofs_path.display(),
                loaded.erofs_sha256
            );
        }
    }
    Ok(loaded)
}

pub fn validate_oci_tag(tag: &str) -> Result<()> {
    if tag.is_empty()
        || tag.len() > 64
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || tag.contains("..")
    {
        bail!("invalid OCI tag {tag:?}: must be 1..=64 ASCII [A-Za-z0-9_.-] without `..`");
    }
    Ok(())
}

fn try_load_cached(cache_dir: &Path, digest: &str) -> Result<Option<ImportedOciImage>> {
    try_load_cached_inner(cache_dir, digest, false)
}

fn try_load_cached_lenient(cache_dir: &Path, digest: &str) -> Result<Option<ImportedOciImage>> {
    try_load_cached_inner(cache_dir, digest, true)
}

fn try_load_cached_inner(
    cache_dir: &Path,
    digest: &str,
    lenient_corrupt_meta: bool,
) -> Result<Option<ImportedOciImage>> {
    let oci_dir = cache_dir.join("oci");
    let erofs_path = oci_dir.join(format!("{digest}.erofs"));
    let meta_path = oci_dir.join(format!("{digest}.meta.json"));
    if erofs_path.is_file() && meta_path.is_file() {
        let raw = match fs::read_to_string(&meta_path) {
            Ok(s) => s,
            Err(_) if lenient_corrupt_meta => {
                let _ = fs::remove_file(&meta_path);
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let meta: OciImageMeta = match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(_) if lenient_corrupt_meta => {
                let _ = fs::remove_file(&meta_path);
                return Ok(None);
            }
            Err(e) => {
                return Err(anyhow!(
                    "corrupt OCI meta cache {}: {e}",
                    meta_path.display()
                ));
            }
        };
        if meta.converter_version != OCI_CONVERTER_VERSION || meta.digest != digest {
            return Ok(None);
        }
        let erofs_sha256 = sha256_file(&erofs_path)?;
        if !meta.erofs_sha256.is_empty() && meta.erofs_sha256 != erofs_sha256 {
            if lenient_corrupt_meta {
                let _ = fs::remove_file(&erofs_path);
                let _ = fs::remove_file(&meta_path);
                return Ok(None);
            }
            bail!(
                "OCI EROFS SHA-256 mismatch for cached digest {digest}: meta expects {}, file {} has {}",
                meta.erofs_sha256,
                erofs_path.display(),
                erofs_sha256
            );
        }
        return Ok(Some(ImportedOciImage {
            digest: digest.to_string(),
            erofs_path,
            erofs_sha256,
            meta_path,
            meta,
            cache_hit: true,
        }));
    }
    Ok(None)
}

fn write_file_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct OuterMemberRange {
    offset: u64,
    size: u64,
}

fn resolve_outer_link_target(member_norm: &str, raw_target: &str, is_symlink: bool) -> Result<String> {
    if raw_target.contains('\0') || raw_target.len() > MAX_PATH_LEN {
        bail!("invalid outer archive link target for {member_norm:?}");
    }
    if !is_symlink || raw_target.starts_with('/') {
        return validate_archive_member_path(raw_target);
    }
    // Relative symlink inside outer archive: resolve against member's parent dir without escaping root.
    let mut stack: Vec<String> = match member_norm.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => {
            parent.split('/').map(|s| s.to_string()).collect()
        }
        _ => Vec::new(),
    };
    for seg in raw_target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                bail!("outer archive symlink {member_norm:?} -> {raw_target:?} escapes archive root");
            }
            continue;
        }
        stack.push(seg.to_string());
    }
    if stack.is_empty() {
        bail!("outer archive symlink {member_norm:?} -> {raw_target:?} points to root");
    }
    Ok(stack.join("/"))
}

fn import_from_staged_tar(
    cache_dir: &Path,
    tar_path: &Path,
    mut file: File,
    input_sha: &str,
) -> Result<ImportedOciImage> {
    // Pass 1: Index all members (including docker-archive hardlink/symlink layer deduplication!)
    // without extracting any file to the host filesystem. Use BTreeMap for deterministic alias order.
    let mut members: HashMap<String, OuterMemberRange> = HashMap::new();
    let mut outer_links: BTreeMap<String, String> = BTreeMap::new();
    {
        let mut archive = tar::Archive::new(&mut file);
        for entry_res in archive
            .entries()
            .with_context(|| format!("failed reading outer archive {}", tar_path.display()))?
        {
            let entry = entry_res.context("corrupt outer archive tar entry")?;
            let et = entry.header().entry_type();
            let raw_p = entry.path()?.to_string_lossy().into_owned();
            if matches!(et, tar::EntryType::Regular | tar::EntryType::Continuous) {
                let norm = validate_archive_member_path(&raw_p)?;
                members.insert(
                    norm,
                    OuterMemberRange {
                        offset: entry.raw_file_position(),
                        size: entry.size(),
                    },
                );
            } else if matches!(et, tar::EntryType::Link | tar::EntryType::Symlink) {
                let norm = validate_archive_member_path(&raw_p)?;
                if let Ok(Some(target)) = entry.link_name() {
                    let t_str = target.to_string_lossy().into_owned();
                    let resolved =
                        resolve_outer_link_target(&norm, &t_str, et == tar::EntryType::Symlink)?;
                    outer_links.insert(norm, resolved);
                }
            }
        }
    }
    for (alias, initial_target) in &outer_links {
        if members.contains_key(alias) {
            continue;
        }
        let mut cur = initial_target.as_str();
        for _ in 0..8 {
            if let Some(range) = members.get(cur).copied() {
                members.insert(alias.clone(), range);
                break;
            }
            if let Some(next) = outer_links.get(cur) {
                cur = next.as_str();
            } else {
                break;
            }
        }
    }

    // Auto-detect `oci-archive` vs `docker-archive`. Each layer entry carries an optional
    // expected compressed SHA-256 hex digest (populated for `oci-archive` descriptors).
    let (config_bytes, layer_specs): (Vec<u8>, Vec<(String, Option<String>)>) =
        if members.contains_key("oci-layout") && members.contains_key("index.json") {
            parse_oci_archive_plan(&mut file, &members)?
        } else if members.contains_key("manifest.json") {
            let (cfg, paths) = parse_docker_archive_plan(&mut file, &members)?;
            (cfg, paths.into_iter().map(|p| (p, None)).collect())
        } else {
            bail!(
                "unrecognized container archive {}: expected either `oci-layout` + `index.json` (oci-archive) or `manifest.json` (docker-archive)",
                tar_path.display()
            );
        };

    let mut meta = parse_image_config_json(&config_bytes, input_sha)?;
    if !meta.os.is_empty() && meta.os != "linux" {
        bail!(
            "unsupported container OS {:?} (expected \"linux\"); rebuild with `docker build --platform linux/amd64`",
            meta.os
        );
    }
    if !meta.architecture.is_empty() && meta.architecture != "amd64" {
        bail!(
            "unsupported container architecture {:?} (expected \"amd64\"); rebuild with `docker build --platform linux/amd64`",
            meta.architecture
        );
    }
    meta.digest = input_sha.to_string();
    meta.converter_version = OCI_CONVERTER_VERSION;

    let oci_dir = cache_dir.join("oci");
    fs::create_dir_all(&oci_dir)?;
    let backing_path = unique_tmp_path(&oci_dir, "backing", "bin.tmp");
    let _backing_guard = TempFileGuard::new(backing_path.clone());
    let backing = BackingStore::new(&backing_path)?;
    let mut merger = VfsMerger::new(backing);

    for (lp, expected_hex) in &layer_specs {
        let range = members.get(lp).copied().ok_or_else(|| {
            anyhow!("container archive missing referenced layer {lp:?}")
        })?;
        if let Some(exp_hex) = expected_hex {
            file.seek(SeekFrom::Start(range.offset))?;
            let mut hasher = Sha256::new();
            let mut lr = (&mut file).take(range.size);
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = lr.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = hex_encode(&hasher.finalize());
            if &actual != exp_hex {
                bail!("OCI layer blob SHA-256 mismatch for {lp:?}: expected {exp_hex}, got {actual}");
            }
        }
        file.seek(SeekFrom::Start(range.offset))?;
        let limited = (&mut file).take(range.size);
        merger
            .apply_layer(limited)
            .with_context(|| format!("failed applying container layer {lp:?}"))?;
    }

    let erofs_path = oci_dir.join(format!("{input_sha}.erofs"));
    let erofs_tmp = unique_tmp_path(&oci_dir, input_sha, "erofs.tmp");
    let mut erofs_guard = TempFileGuard::new(erofs_tmp.clone());
    let meta_path = oci_dir.join(format!("{input_sha}.meta.json"));
    let meta_tmp = unique_tmp_path(&oci_dir, input_sha, "meta.json.tmp");
    let mut meta_guard = TempFileGuard::new(meta_tmp.clone());

    pipe_vfs_to_mkfs_erofs(cache_dir, &mut merger, &erofs_tmp)?;
    drop(merger);

    let erofs_sha256 = sha256_file(&erofs_tmp)?;
    meta.erofs_sha256 = erofs_sha256.clone();
    if let Ok(f) = File::open(&erofs_tmp) {
        let _ = f.sync_all();
    }
    fs::rename(&erofs_tmp, &erofs_path)?;
    erofs_guard.disarm();
    write_file_synced(&meta_tmp, serde_json::to_string_pretty(&meta)?.as_bytes())?;
    fs::rename(&meta_tmp, &meta_path)?;
    meta_guard.disarm();

    Ok(ImportedOciImage {
        digest: input_sha.to_string(),
        erofs_path,
        erofs_sha256,
        meta_path,
        meta,
        cache_hit: false,
    })
}

fn read_member_bytes(
    file: &mut File,
    members: &HashMap<String, OuterMemberRange>,
    name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let range = members
        .get(name)
        .copied()
        .ok_or_else(|| anyhow!("missing archive member {name:?}"))?;
    if range.size > max_bytes {
        bail!("archive metadata member {name:?} exceeds cap ({} > {max_bytes})", range.size);
    }
    file.seek(SeekFrom::Start(range.offset))?;
    let mut out = vec![0u8; range.size as usize];
    file.read_exact(&mut out)?;
    Ok(out)
}

#[derive(Deserialize)]
struct DockerManifestItem {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

fn parse_docker_archive_plan(
    file: &mut File,
    members: &HashMap<String, OuterMemberRange>,
) -> Result<(Vec<u8>, Vec<String>)> {
    let raw = read_member_bytes(file, members, "manifest.json", 16 * 1024 * 1024)?;
    let items: Vec<DockerManifestItem> =
        serde_json::from_slice(&raw).context("failed parsing docker-archive manifest.json")?;
    let first = items
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("docker-archive manifest.json is empty"))?;
    let cfg_path = validate_archive_member_path(&first.config)?;
    let cfg_bytes = read_member_bytes(file, members, &cfg_path, 16 * 1024 * 1024)?;
    let mut layers = Vec::with_capacity(first.layers.len());
    for l in first.layers {
        layers.push(validate_archive_member_path(&l)?);
    }
    Ok((cfg_bytes, layers))
}

#[derive(Deserialize)]
struct OciDescriptor {
    digest: String,
    #[serde(rename = "mediaType", default)]
    media_type: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Deserialize)]
struct OciIndex {
    manifests: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct OciManifest {
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

fn oci_blob_path_and_hex(digest: &str) -> Result<(String, String)> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow!("unsupported OCI digest format {digest:?} (expected sha256:<hex>)"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 OCI digest {digest:?}");
    }
    let lower = hex.to_ascii_lowercase();
    Ok((format!("blobs/sha256/{lower}"), lower))
}

fn read_verified_oci_blob(
    file: &mut File,
    members: &HashMap<String, OuterMemberRange>,
    digest: &str,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let (blob_path, expected_hex) = oci_blob_path_and_hex(digest)?;
    let bytes = read_member_bytes(file, members, &blob_path, max_bytes)?;
    let actual_hex = hex_encode(&Sha256::digest(&bytes));
    if actual_hex != expected_hex {
        bail!("OCI blob SHA-256 mismatch for {blob_path:?}: expected {expected_hex}, got {actual_hex}");
    }
    Ok(bytes)
}

type OciArchivePlan = (Vec<u8>, Vec<(String, Option<String>)>);

fn parse_oci_archive_plan(
    file: &mut File,
    members: &HashMap<String, OuterMemberRange>,
) -> Result<OciArchivePlan> {
    let idx_raw = read_member_bytes(file, members, "index.json", 16 * 1024 * 1024)?;
    let idx: OciIndex = serde_json::from_slice(&idx_raw).context("failed parsing oci-archive index.json")?;
    if idx.manifests.is_empty() {
        bail!("oci-archive index.json has no manifests");
    }

    // Pick linux/amd64 descriptor if platform is present, else first entry.
    let chosen = idx
        .manifests
        .iter()
        .find(|d| {
            d.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
        })
        .unwrap_or(&idx.manifests[0]);

    let mut blob_bytes = read_verified_oci_blob(file, members, &chosen.digest, 16 * 1024 * 1024)?;

    // Support nested OCI Image Index / Docker Manifest List (max 1 indirection).
    if chosen.media_type.contains("index") || chosen.media_type.contains("manifest.list") {
        let nested: OciIndex =
            serde_json::from_slice(&blob_bytes).context("failed parsing nested OCI image index")?;
        let plat = nested
            .manifests
            .iter()
            .find(|d| {
                d.platform
                    .as_ref()
                    .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
            })
            .or_else(|| {
                if nested.manifests.len() == 1 && nested.manifests[0].platform.is_none() {
                    Some(&nested.manifests[0])
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                anyhow!("OCI image index has no linux/amd64 manifest; rebuild with `--platform linux/amd64`")
            })?;
        blob_bytes = read_verified_oci_blob(file, members, &plat.digest, 16 * 1024 * 1024)?;
    }

    let manifest: OciManifest =
        serde_json::from_slice(&blob_bytes).context("failed parsing OCI image manifest")?;
    let cfg_bytes = read_verified_oci_blob(file, members, &manifest.config.digest, 16 * 1024 * 1024)?;
    let mut layers = Vec::with_capacity(manifest.layers.len());
    for l in &manifest.layers {
        let (path, hex) = oci_blob_path_and_hex(&l.digest)?;
        layers.push((path, Some(hex)));
    }
    Ok((cfg_bytes, layers))
}

#[derive(Deserialize)]
struct RawImageConfigDoc {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    config: Option<RawContainerConfig>,
}

#[derive(Deserialize, Default)]
struct RawContainerConfig {
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "User", default)]
    user: Option<String>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
    #[serde(rename = "Volumes", default)]
    volumes: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "ExposedPorts", default)]
    exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
}

fn parse_image_config_json(bytes: &[u8], digest: &str) -> Result<OciImageMeta> {
    let doc: RawImageConfigDoc =
        serde_json::from_slice(bytes).context("failed parsing OCI image config JSON")?;
    let cfg = doc.config.unwrap_or_default();
    let volumes = cfg
        .volumes
        .unwrap_or_default()
        .into_keys()
        .collect::<Vec<_>>();
    let mut exposed_ports = Vec::new();
    for k in cfg.exposed_ports.unwrap_or_default().into_keys() {
        let port_str = k.split('/').next().unwrap_or("");
        if let Ok(p) = port_str.parse::<u16>() {
            if p > 0 {
                exposed_ports.push(p);
            }
        }
    }
    exposed_ports.sort_unstable();
    exposed_ports.dedup();
    Ok(OciImageMeta {
        digest: digest.to_string(),
        erofs_sha256: String::new(),
        converter_version: OCI_CONVERTER_VERSION,
        os: doc.os,
        architecture: doc.architecture,
        entrypoint: cfg.entrypoint.unwrap_or_default(),
        cmd: cfg.cmd.unwrap_or_default(),
        env: cfg.env.unwrap_or_default(),
        user: cfg.user.unwrap_or_default(),
        working_dir: cfg.working_dir.unwrap_or_default(),
        volumes,
        exposed_ports,
    })
}

fn pipe_vfs_to_mkfs_erofs(
    cache_dir: &Path,
    merger: &mut VfsMerger,
    out_erofs: &Path,
) -> Result<()> {
    let host_tools = cache_dir.join("host-tools");
    let ld_musl = host_tools.join("lib/ld-musl-x86_64.so.1");
    let lib_dir = host_tools.join("lib");
    let mkfs_erofs = host_tools.join("bin/mkfs.erofs");
    if !ld_musl.is_file() || !mkfs_erofs.is_file() {
        bail!(
            "pinned host-tools mkfs.erofs missing under {} — run `./scripts/build-guest.sh` first",
            host_tools.display()
        );
    }

    // CRITICAL mkfs.erofs gotcha (verified live): omit `-` source arg so `--tar=f` reads stdin!
    // Pin `-b4096 --workers=1` for cross-host single-threaded determinism.
    let mut child = Command::new(&ld_musl)
        .arg("--library-path")
        .arg(&lib_dir)
        .arg(&mkfs_erofs)
        .arg("--tar=f")
        .arg("-b4096")
        .arg("--workers=1")
        .arg("-zlz4")
        .arg("-T")
        .arg(OCI_EPOCH.to_string())
        .arg("-U")
        .arg(OCI_EROFS_UUID)
        .arg("-d0")
        .arg(out_erofs)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .env("SOURCE_DATE_EPOCH", OCI_EPOCH.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning pinned mkfs.erofs")?;

    // Drain stdout & stderr concurrently on bounded reader threads to prevent pipe deadlocks
    // if mkfs.erofs emits >64 KiB of diagnostics before stdin reaches EOF.
    let mut child_stdout = child.stdout.take().expect("mkfs.erofs stdout piped");
    let mut child_stderr = child.stderr.take().expect("mkfs.erofs stderr piped");
    let out_thr = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = (&mut child_stdout).take(256 * 1024).read_to_end(&mut buf);
        let _ = io::copy(&mut child_stdout, &mut io::sink());
        buf
    });
    let err_thr = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = (&mut child_stderr).take(256 * 1024).read_to_end(&mut buf);
        let _ = io::copy(&mut child_stderr, &mut io::sink());
        buf
    });

    let mut stdin = child.stdin.take().expect("mkfs.erofs stdin piped");
    let write_res = merger.write_canonical_tar(&mut stdin);
    drop(stdin);

    let status = child.wait().context("failed waiting on mkfs.erofs")?;
    let stdout_bytes = out_thr.join().unwrap_or_default();
    let stderr_bytes = err_thr.join().unwrap_or_default();
    if let Err(e) = write_res {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        bail!("failed piping canonical tar to mkfs.erofs: {e} (stderr: {stderr})");
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let stdout = String::from_utf8_lossy(&stdout_bytes);
        bail!(
            "mkfs.erofs failed (status={status}): stderr={stderr} stdout={stdout}"
        );
    }
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)
        .with_context(|| format!("failed opening {} for sha256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    type TestTarEntry<'a> = (&'a str, tar::EntryType, u32, u32, u32, &'a [u8], Option<&'a str>);

    fn make_layer_tar(entries: &[TestTarEntry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut b = tar::Builder::new(&mut out);
            for &(path, et, uid, gid, mode, data, link) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(et);
                hdr.set_uid(uid as u64);
                hdr.set_gid(gid as u64);
                hdr.set_mode(mode);
                hdr.set_mtime(OCI_EPOCH);
                if let Some(target) = link {
                    hdr.set_size(0);
                    b.append_link(&mut hdr, path, target).unwrap();
                } else {
                    hdr.set_size(data.len() as u64);
                    b.append_data(&mut hdr, path, data).unwrap();
                }
            }
            b.finish().unwrap();
        }
        out
    }

    fn gz_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn vfs_merger_handles_whiteouts_usrmerge_hardlinks_and_suid_strip() {
        let tmp = std::env::temp_dir().join(format!("nemesis-oci-test-{}", now_nanos()));
        fs::create_dir_all(&tmp).unwrap();
        let backing = BackingStore::new(&tmp.join("backing.bin")).unwrap();
        let mut merger = VfsMerger::new(backing);

        // Layer 1: Debian usrmerge `/bin -> usr/bin`, `/tmp` sticky 0o1777, SUID binary, hardlink target `a.txt` + link `b.txt`, dir `old/`
        let l1 = make_layer_tar(&[
            ("usr", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("usr/bin", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("bin", tar::EntryType::Symlink, 0, 0, 0o777, b"", Some("usr/bin")),
            ("tmp", tar::EntryType::Directory, 0, 0, 0o1777, b"", None),
            ("usr/bin/sudoish", tar::EntryType::Regular, 0, 0, 0o4755, b"bin", None),
            ("a.txt", tar::EntryType::Regular, 999, 999, 0o600, b"payload-v1", None),
            ("b.txt", tar::EntryType::Link, 0, 0, 0o600, b"", Some("a.txt")),
            ("old", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("old/gone.txt", tar::EntryType::Regular, 0, 0, 0o644, b"bye", None),
        ]);
        merger.apply_layer(io::Cursor::new(gz_bytes(&l1))).unwrap();

        // Layer 2: `bin/app` must land under `usr/bin/app` (NOT clobber `/bin` symlink!),
        // whiteout `a.txt` (hardlink `b.txt` must STILL keep `payload-v1`!), opaque `old/`
        let l2 = make_layer_tar(&[
            ("bin/app", tar::EntryType::Regular, 1000, 1000, 0o755, b"hello", None),
            (".wh.a.txt", tar::EntryType::Regular, 0, 0, 0o644, b"", None),
            ("old/.wh..wh..opq", tar::EntryType::Regular, 0, 0, 0o644, b"", None),
            ("old/fresh.txt", tar::EntryType::Regular, 0, 0, 0o644, b"new", None),
        ]);
        merger.apply_layer(io::Cursor::new(l2)).unwrap();

        // Verify usrmerge preserved `/bin -> usr/bin` AND routed `bin/app` -> `usr/bin/app`
        assert!(matches!(
            merger.entries.get("bin"),
            Some(VfsNode { kind: VfsKind::Symlink(t), .. }) if t == "usr/bin"
        ));
        assert!(merger.entries.contains_key("usr/bin/app"));
        assert!(!merger.entries.contains_key("bin/app"));

        // Verify SUID stripped (0o4755 -> 0o0755) while sticky preserved (0o1777)
        assert_eq!(merger.entries.get("usr/bin/sudoish").unwrap().mode, 0o0755);
        assert_eq!(merger.entries.get("tmp").unwrap().mode, 0o1777);

        // Verify whiteout removed `a.txt` & `old/gone.txt`, kept `old/fresh.txt`, and `b.txt` survived intact!
        assert!(!merger.entries.contains_key("a.txt"));
        assert!(!merger.entries.contains_key("old/gone.txt"));
        assert!(merger.entries.contains_key("old/fresh.txt"));
        assert!(merger.entries.contains_key("b.txt"));

        // Verify emitted canonical tar starts with `.` (0:0 0o755) and contains `b.txt` payload
        let mut canon = Vec::new();
        merger.write_canonical_tar(&mut canon).unwrap();
        let mut arch = tar::Archive::new(io::Cursor::new(canon));
        let mut seen = Vec::new();
        let mut b_content = Vec::new();
        for e in arch.entries().unwrap() {
            let mut e = e.unwrap();
            let p = e.path().unwrap().to_string_lossy().into_owned();
            if p == "b.txt" {
                e.read_to_end(&mut b_content).unwrap();
            }
            seen.push((p, e.header().uid().unwrap(), e.header().mode().unwrap()));
        }
        assert_eq!(seen[0], (".".to_string(), 0, 0o755));
        assert_eq!(b_content, b"payload-v1");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_path_traversal_and_infers_pg18_volumes() {
        assert!(sanitize_tar_components("../etc/passwd").is_err());
        assert!(sanitize_tar_components("a/../../b").is_err());
        assert!(sanitize_tar_components("foo\0bar").is_err());

        let meta = OciImageMeta {
            volumes: vec!["/var/lib/postgresql".to_string()],
            env: vec!["PGDATA=/var/lib/postgresql/18/docker".to_string()],
            ..Default::default()
        };
        // Parent `/var/lib/postgresql` covers child `/var/lib/postgresql/18/docker`
        assert_eq!(meta.inferred_data_mounts(), vec!["/var/lib/postgresql".to_string()]);

        let meta_no_vol = OciImageMeta {
            volumes: vec![],
            env: vec!["PGDATA=/var/lib/postgresql/18/docker".to_string()],
            ..Default::default()
        };
        assert_eq!(
            meta_no_vol.inferred_data_mounts(),
            vec!["/var/lib/postgresql/18/docker".to_string()]
        );

        // Last-wins PGDATA + relative path resolved against working_dir
        let meta_override = OciImageMeta {
            working_dir: "/app".to_string(),
            env: vec![
                "PGDATA=/old/ignored".to_string(),
                "PGDATA=pgdata".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(
            meta_override.inferred_data_mounts(),
            vec!["/app/pgdata".to_string()]
        );
    }

    struct TestDirGuard(PathBuf);
    impl Drop for TestDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn same_layer_whiteout_preserves_dotfiles_and_dir_preserves_usrmerge_symlink() {
        let tmp = std::env::temp_dir().join(format!("nemesis-oci-rc4-{}", now_nanos()));
        fs::create_dir_all(&tmp).unwrap();
        let _guard = TestDirGuard(tmp.clone());
        let backing = BackingStore::new(&tmp.join("backing.bin")).unwrap();
        let mut merger = VfsMerger::new(backing);

        // Layer 1: usrmerge `bin -> usr/bin`, `app/stale.txt`, file `conflict`, symlink `sym_src`
        let l1 = make_layer_tar(&[
            ("usr", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("usr/bin", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("bin", tar::EntryType::Symlink, 0, 0, 0o777, b"", Some("usr/bin")),
            ("app", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("app/stale.txt", tar::EntryType::Regular, 0, 0, 0o644, b"old", None),
            ("conflict", tar::EntryType::Regular, 0, 0, 0o644, b"file", None),
            ("sym_src", tar::EntryType::Symlink, 0, 0, 0o777, b"", Some("usr/bin")),
        ]);
        // Split a single tar stream across TWO concatenated gzip members (pigz / RFC 1952) to verify MultiGzDecoder!
        let mid = l1.len() / 2;
        let mut multi_gz = gz_bytes(&l1[..mid]);
        multi_gz.extend_from_slice(&gz_bytes(&l1[mid..]));
        merger.apply_layer(io::Cursor::new(multi_gz)).unwrap();

        // Layer 2: `app/.env` sorts BEFORE `app/.wh..wh..opq`, `bin/` Dir entry over symlink,
        // `conflict/child.txt` replaces file ancestor `conflict`, hardlink to symlink `sym_src`!
        let l2 = make_layer_tar(&[
            ("app/.env", tar::EntryType::Regular, 0, 0, 0o600, b"OK=1", None),
            ("app/.wh..wh..opq", tar::EntryType::Regular, 0, 0, 0o644, b"", None),
            ("bin", tar::EntryType::Directory, 0, 0, 0o755, b"", None),
            ("conflict/child.txt", tar::EntryType::Regular, 0, 0, 0o644, b"ok", None),
            ("sym_hardlink", tar::EntryType::Link, 0, 0, 0o777, b"", Some("sym_src")),
        ]);
        merger.apply_layer(io::Cursor::new(l2)).unwrap();

        assert!(!merger.entries.contains_key("app/stale.txt"));
        assert!(merger.entries.contains_key("app/.env"));
        assert!(matches!(
            merger.entries.get("bin"),
            Some(VfsNode { kind: VfsKind::Symlink(t), .. }) if t == "usr/bin"
        ));
        assert!(matches!(
            merger.entries.get("conflict"),
            Some(VfsNode { kind: VfsKind::Dir, .. })
        ));
        assert!(merger.entries.contains_key("conflict/child.txt"));
        assert!(matches!(
            merger.entries.get("sym_hardlink"),
            Some(VfsNode { kind: VfsKind::Symlink(t), .. }) if t == "usr/bin"
        ));
        let _ = fs::remove_dir_all(&tmp);
    }
}
