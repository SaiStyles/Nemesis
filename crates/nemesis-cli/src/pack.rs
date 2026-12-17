use anyhow::{bail, Context, Result};
use nemesis_oracle::compute_file_sha256;
use serde::Deserialize;
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const PACK_EPOCH_I64: i64 = 1_765_929_600;
const PACK_EPOCH: &str = "1765929600";
const PACK_UUID: &str = "44444444-5555-4666-8777-888888888888";
const PACK_HASH_SEED: &str = "44444444-5555-4666-8777-888888888889";

static PACK_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
pub struct NemesisToml {
    pub target: TomlTarget,
    #[serde(default)]
    pub workload: TomlWorkload,
    #[serde(default)]
    pub sweep: TomlSweep,
    #[serde(default)]
    pub regressions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct TomlTarget {
    pub name: String,
    pub pack_dir: String,
    #[serde(default = "default_adapter")]
    pub adapter: String,
    #[serde(default)]
    pub config_json: String,
    #[serde(default)]
    pub mix_deletes: bool,
    #[serde(default = "default_mem_mb")]
    pub memory_mb: u32,
    #[serde(default)]
    pub size_mb: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct TomlWorkload {
    #[serde(default = "default_ops")]
    pub ops: u64,
    #[serde(default = "default_val_bytes")]
    pub value_bytes: usize,
    #[serde(default = "default_wl_seed")]
    pub workload_seed: u64,
    #[serde(default = "default_true")]
    pub trigger_writeback: bool,
}

impl Default for TomlWorkload {
    fn default() -> Self {
        Self {
            ops: default_ops(),
            value_bytes: default_val_bytes(),
            workload_seed: default_wl_seed(),
            trigger_writeback: true,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct TomlSweep {
    #[serde(default = "default_base_seed")]
    pub base_seed: u64,
    #[serde(default = "default_branches")]
    pub branches_per_barrier: usize,
    #[serde(default = "default_true")]
    pub torn_4k: bool,
    #[serde(default)]
    pub nested_crash: bool,
    #[serde(default = "default_nested")]
    pub max_nested_barriers: usize,
}

impl Default for TomlSweep {
    fn default() -> Self {
        Self {
            base_seed: default_base_seed(),
            branches_per_barrier: default_branches(),
            torn_4k: true,
            nested_crash: false,
            max_nested_barriers: default_nested(),
        }
    }
}

fn default_adapter() -> String {
    "bin/nemesis-adapter".to_string()
}
fn default_mem_mb() -> u32 {
    384
}
fn default_ops() -> u64 {
    8
}
fn default_val_bytes() -> usize {
    512
}
fn default_wl_seed() -> u64 {
    1
}
fn default_base_seed() -> u64 {
    2000
}
fn default_branches() -> usize {
    3
}
fn default_nested() -> usize {
    2
}
fn default_true() -> bool {
    true
}

/// Validate a gate `target.name` so it cannot perform path traversal when constructing `*.tools.img`.
pub fn validate_target_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name == "."
        || name == ".."
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!(
            "invalid target.name {name:?}: must be 1..=64 ASCII [A-Za-z0-9_.-] without path separators or `..`"
        );
    }
    Ok(())
}

/// RAII temp directory cleanup guard so staging directories can never leak on `?` errors.
struct DirCleanupGuard(PathBuf);
impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// RAII temp file cleanup guard disarmed only after atomic `fs::rename` succeeds.
struct FileCleanupGuard {
    path: PathBuf,
    disarmed: bool,
}
impl FileCleanupGuard {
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
impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Measure BOTH 4 KiB-rounded data blocks AND inode count without following symlinks,
/// rejecting FIFOs, sockets, or device nodes before staging.
fn measure_tree(path: &Path) -> Result<(u64, u64)> {
    let mut rounded_bytes = 4096u64; // root dir block
    let mut inodes = 1u64;
    let mut entries: Vec<_> = fs::read_dir(path)
        .with_context(|| format!("failed reading directory {}", path.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .with_context(|| format!("failed lstat on {}", p.display()))?;
        let ft = meta.file_type();
        if ft.is_dir() {
            let (sub_bytes, sub_inodes) = measure_tree(&p)?;
            rounded_bytes = rounded_bytes.saturating_add(sub_bytes);
            inodes = inodes.saturating_add(sub_inodes);
        } else if ft.is_symlink() {
            // Fast symlink <= 60B uses inline inode space, longer symlink uses 1 x 4 KiB block
            let target = fs::read_link(&p)?;
            if target.as_os_str().as_bytes().len() > 60 {
                rounded_bytes = rounded_bytes.saturating_add(4096);
            }
            inodes = inodes.saturating_add(1);
        } else if ft.is_file() {
            let blocks_bytes = meta.len().div_ceil(4096).saturating_mul(4096);
            rounded_bytes = rounded_bytes.saturating_add(blocks_bytes);
            inodes = inodes.saturating_add(1);
        } else {
            bail!(
                "unsupported special file (FIFO/socket/device) in pack directory: {}",
                p.display()
            );
        }
    }
    Ok((rounded_bytes, inodes))
}

/// Set deterministic atime & mtime (`PACK_EPOCH_I64`) via `utimensat(..., AT_SYMLINK_NOFOLLOW)`
/// without depending on external GNU `find`/`touch`.
fn set_fixed_mtime_nofollow(path: &Path) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("interior NUL byte in path {}", path.display()))?;
    let times = [
        libc::timespec {
            tv_sec: PACK_EPOCH_I64,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: PACK_EPOCH_I64,
            tv_nsec: 0,
        },
    ];
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        bail!(
            "utimensat failed on {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Copy `src` into `dst` in sorted order with deterministic umask-immune POSIX modes
/// (`0o755` for dirs & executable files, `0o644` for non-executable files) and pinned mtimes.
/// Records ext4 paths (e.g. `"/bin"`, `"/bin/app"`) into `ext4_paths` for `debugfs` normalization.
fn copy_dir_normalized(
    src: &Path,
    dst: &Path,
    rel_prefix: &str,
    ext4_paths: &mut Vec<String>,
) -> Result<()> {
    fs::create_dir_all(dst)?;
    fs::set_permissions(dst, Permissions::from_mode(0o755))?;

    let mut entries: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let from = entry.path();
        let meta = fs::symlink_metadata(&from)?;
        let ft = meta.file_type();
        let fname = entry.file_name();
        let fname_str = fname.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "non-UTF-8 filename in pack directory is not supported: {}",
                from.display()
            )
        })?;
        let to = dst.join(&fname);
        let rel = if rel_prefix.is_empty() {
            format!("/{fname_str}")
        } else {
            format!("{rel_prefix}/{fname_str}")
        };
        ext4_paths.push(rel.clone());

        if ft.is_dir() {
            copy_dir_normalized(&from, &to, &rel, ext4_paths)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&from)?;
            std::os::unix::fs::symlink(target, &to)?;
            set_fixed_mtime_nofollow(&to)?;
        } else if ft.is_file() {
            fs::copy(&from, &to)?;
            let is_exec = (meta.permissions().mode() & 0o100) != 0;
            let norm_mode = if is_exec { 0o755 } else { 0o644 };
            fs::set_permissions(&to, Permissions::from_mode(norm_mode))?;
            set_fixed_mtime_nofollow(&to)?;
        } else {
            bail!(
                "unsupported special file (FIFO/socket/device) in pack directory: {}",
                from.display()
            );
        }
    }

    // Set directory mtime AFTER populating its children so child creation doesn't bump parent mtime!
    set_fixed_mtime_nofollow(dst)?;
    Ok(())
}

fn escape_debugfs_path(p: &str) -> Result<String> {
    if p.contains('"') || p.contains('\n') || p.contains('\r') {
        bail!("pack filename contains unsupported quote/newline character: {p:?}");
    }
    Ok(format!("\"{p}\""))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    compute_file_sha256(path)
}

/// Build a 100% rootless, cross-host byte-reproducible read-only ext4 `tools.img` from `src_dir`
/// using the pinned Alpine `mke2fs 1.47.4` + `debugfs 1.47.4` staged in `<cache_dir>/host-tools/`.
pub fn build_tools_pack(
    cache_dir: &Path,
    src_dir: &Path,
    out_img: &Path,
    size_mb: Option<u64>,
) -> Result<(PathBuf, String, u64)> {
    if !src_dir.is_dir() {
        bail!("pack source directory does not exist: {}", src_dir.display());
    }
    let host_tools = cache_dir.join("host-tools");
    let loader = host_tools.join("lib/ld-musl-x86_64.so.1");
    let mke2fs = host_tools.join("sbin/mke2fs");
    let debugfs = host_tools.join("sbin/debugfs");
    let lib_dir = host_tools.join("lib");
    let conf = host_tools.join("etc/mke2fs.conf");
    if !loader.is_file() || !mke2fs.is_file() {
        bail!(
            "missing pinned mke2fs host-tools in {} — run `./scripts/build-guest.sh` first",
            host_tools.display()
        );
    }

    let (rounded_bytes, inode_count) = measure_tree(src_dir)?;
    // Account for BOTH 4 KiB-rounded data blocks AND default ext4 inode ratio (16 KiB/inode = 64 inodes/MiB)
    let data_mb = (rounded_bytes.div_ceil(1024 * 1024)) * 13 / 10 + 12;
    let inode_mb = (inode_count.saturating_add(256).saturating_mul(16_384)).div_ceil(1024 * 1024);
    let auto_mb = data_mb.max(inode_mb).max(16);

    let final_mb = match size_mb {
        Some(mb) => {
            if mb < 8 {
                bail!("--size-mb ({mb}) must be >= 8 MiB");
            }
            mb
        }
        None => auto_mb,
    };
    let final_bytes = final_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow::anyhow!("--size-mb ({final_mb}) overflows u64 byte size"))?;

    let seq = PACK_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();

    // Stage into a unique RAII-guarded temp dir with deterministic modes & timestamps
    let stage_path = std::env::temp_dir().join(format!("nemesis-pack-stage-{pid}-{seq}"));
    let _ = fs::remove_dir_all(&stage_path);
    let _stage_guard = DirCleanupGuard(stage_path.clone());
    let mut ext4_paths = Vec::new();
    copy_dir_normalized(src_dir, &stage_path, "", &mut ext4_paths)?;
    ext4_paths.sort();

    if let Some(parent) = out_img.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let out_file_name = out_img
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid output image filename: {}", out_img.display()))?;
    let tmp_img = out_img.with_file_name(format!("{out_file_name}.{pid}.{seq}.tmp"));
    let mut tmp_guard = FileCleanupGuard::new(tmp_img.clone());
    {
        let f = fs::File::create(&tmp_img)?;
        f.set_len(final_bytes)?;
    }

    let out = Command::new(&loader)
        .arg("--library-path")
        .arg(&lib_dir)
        .arg(&mke2fs)
        .args([
            "-t",
            "ext4",
            "-b",
            "4096",
            "-O",
            "^has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum",
            "-E",
            &format!("lazy_itable_init=0,lazy_journal_init=0,nodiscard,no_copy_xattrs,hash_seed={PACK_HASH_SEED},root_owner=0:0"),
            "-U",
            PACK_UUID,
            "-d",
        ])
        .arg(&stage_path)
        .args(["-F", "-q"])
        .arg(&tmp_img)
        .env("MKE2FS_CONFIG", &conf)
        .env("SOURCE_DATE_EPOCH", PACK_EPOCH)
        .env("E2FSPROGS_FAKE_TIME", PACK_EPOCH)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .output()
        .context("failed running pinned Alpine mke2fs")?;

    if !out.status.success() {
        bail!(
            "mke2fs pack failed ({:?}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    // Normalize EVERY populated inode's uid=0, gid=0, ctime/crtime/mtime/atime=@PACK_EPOCH & super wtime
    // via pinned Alpine debugfs 1.47.4 so images are 100% bit-identical across hosts, UIDs, and build times!
    if !debugfs.is_file() {
        bail!(
            "missing pinned debugfs in {} — re-run `./scripts/build-guest.sh`",
            host_tools.display()
        );
    }
    let mut script = String::with_capacity(ext4_paths.len() * 320 + 64);
    for p in &ext4_paths {
        let qp = escape_debugfs_path(p)?;
        script.push_str(&format!(
            "set_inode_field {qp} uid 0\n\
             set_inode_field {qp} gid 0\n\
             set_inode_field {qp} osd2.linux2.l_i_uid_high 0\n\
             set_inode_field {qp} osd2.linux2.l_i_gid_high 0\n\
             set_inode_field {qp} ctime @{PACK_EPOCH}\n\
             set_inode_field {qp} crtime @{PACK_EPOCH}\n\
             set_inode_field {qp} mtime @{PACK_EPOCH}\n\
             set_inode_field {qp} atime @{PACK_EPOCH}\n\
             set_inode_field {qp} ctime_extra 0\n\
             set_inode_field {qp} crtime_extra 0\n\
             set_inode_field {qp} mtime_extra 0\n\
             set_inode_field {qp} atime_extra 0\n"
        ));
    }
    script.push_str(&format!("set_super_value wtime @{PACK_EPOCH}\n"));

    let mut dbg_child = Command::new(&loader)
        .arg("--library-path")
        .arg(&lib_dir)
        .arg(&debugfs)
        .args(["-w", "-f", "-"])
        .arg(&tmp_img)
        .env("SOURCE_DATE_EPOCH", PACK_EPOCH)
        .env("E2FSPROGS_FAKE_TIME", PACK_EPOCH)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning pinned Alpine debugfs")?;
    if let Some(mut stdin) = dbg_child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let dbg_out = dbg_child.wait_with_output()?;
    if !dbg_out.status.success() {
        bail!(
            "pinned debugfs normalization failed ({:?}): {}",
            dbg_out.status,
            String::from_utf8_lossy(&dbg_out.stderr).trim()
        );
    }

    fs::rename(&tmp_img, out_img)?;
    tmp_guard.disarm();
    let sha = sha256_file(out_img)?;
    Ok((out_img.to_path_buf(), sha, final_mb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_target_name_rejects_traversal_and_empty() {
        assert!(validate_target_name("ledger-gate").is_ok());
        assert!(validate_target_name("my_app.v2").is_ok());
        assert!(validate_target_name("").is_err());
        assert!(validate_target_name("..").is_err());
        assert!(validate_target_name("../escape").is_err());
        assert!(validate_target_name("org/svc").is_err());
        assert!(validate_target_name("a b").is_err());
    }

    #[test]
    fn measure_tree_counts_inodes_and_4k_blocks() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("nemesis-pack-measure-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _guard = DirCleanupGuard(dir.clone());
        fs::create_dir_all(dir.join("files"))?;
        for i in 0..100 {
            fs::write(dir.join("files").join(format!("f{i}.txt")), b"x")?;
        }
        let (rounded_bytes, inodes) = measure_tree(&dir)?;
        // 100 tiny files occupy 100 * 4096 bytes on 4K ext4 + 2 dir blocks
        assert!(rounded_bytes >= 100 * 4096);
        assert!(inodes >= 102);
        Ok(())
    }
}
