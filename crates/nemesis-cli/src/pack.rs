use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const PACK_EPOCH: &str = "1765929600";
const PACK_UUID: &str = "44444444-5555-4666-8777-888888888888";
const PACK_HASH_SEED: &str = "44444444-5555-4666-8777-888888888889";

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

fn dir_size_bytes(path: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            total += dir_size_bytes(&entry.path())?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(&from)?;
            std::os::unix::fs::symlink(target, &to)?;
        } else {
            fs::copy(&from, &to)?;
            let perms = entry.metadata()?.permissions();
            fs::set_permissions(&to, perms)?;
        }
    }
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed reading {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Build a 100% rootless, byte-reproducible read-only ext4 `tools.img` from `src_dir`
/// using the pinned Alpine `mke2fs 1.47.4` binary staged in `<cache_dir>/host-tools/`.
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
    let lib_dir = host_tools.join("lib");
    let conf = host_tools.join("etc/mke2fs.conf");
    if !loader.is_file() || !mke2fs.is_file() {
        bail!(
            "missing pinned mke2fs host-tools in {} — run `./scripts/build-guest.sh` first",
            host_tools.display()
        );
    }

    let content_bytes = dir_size_bytes(src_dir)?;
    let auto_mb = ((content_bytes / (1024 * 1024)) * 13 / 10 + 12).max(16);
    let final_mb = size_mb.unwrap_or(auto_mb).max(8);

    // Stage into a clean temp dir and normalize timestamps to PACK_EPOCH so output image is 100% reproducible
    let stage = std::env::temp_dir().join(format!(
        "nemesis-pack-stage-{}-{}",
        std::process::id(),
        final_mb
    ));
    let _ = fs::remove_dir_all(&stage);
    copy_dir_recursive(src_dir, &stage)?;

    let touch_status = Command::new("find")
        .arg(&stage)
        .args(["-exec", "touch", "-h", "-d", &format!("@{PACK_EPOCH}"), "{}", "+"])
        .status()
        .context("failed normalizing pack timestamps with find/touch")?;
    if !touch_status.success() {
        let _ = fs::remove_dir_all(&stage);
        bail!("timestamp normalization failed on {}", stage.display());
    }

    if let Some(parent) = out_img.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_img = out_img.with_extension("img.tmp");
    let _ = fs::remove_file(&tmp_img);
    {
        let f = fs::File::create(&tmp_img)?;
        f.set_len(final_mb * 1024 * 1024)?;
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
            &format!("lazy_itable_init=0,lazy_journal_init=0,nodiscard,hash_seed={PACK_HASH_SEED},root_owner=0:0"),
            "-U",
            PACK_UUID,
            "-d",
        ])
        .arg(&stage)
        .args(["-F", "-q"])
        .arg(&tmp_img)
        .env("MKE2FS_CONFIG", &conf)
        .env("SOURCE_DATE_EPOCH", PACK_EPOCH)
        .env("E2FSPROGS_FAKE_TIME", PACK_EPOCH)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .output()
        .context("failed running pinned Alpine mke2fs")?;

    let _ = fs::remove_dir_all(&stage);
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_img);
        bail!(
            "mke2fs pack failed ({:?}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    fs::rename(&tmp_img, out_img)?;
    let sha = sha256_file(out_img)?;
    Ok((out_img.to_path_buf(), sha, final_mb))
}
