//! Developer Experience & CI Integration primitives:
//! - 64-bit ELF `PT_INTERP` static/musl vs glibc pre-flight check (<1ms, zero external deps)
//! - `nemesis doctor` environment & binary verifier
//! - `nemesis init` minimal `nemesis.toml` + `.github/workflows/nemesis-gate.yml` scaffolder
//! - GitHub Actions `$GITHUB_STEP_SUMMARY` Markdown PR report renderer

use anyhow::{bail, Context, Result};
use nemesis_oracle::{HttpGateReport, Redactor, Violation};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ElfCompat {
    StaticBinary,
    MuslDynamic { interp: String },
    ScriptOrNonElf,
    GlibcDynamic { interp: String },
    UnsupportedArch { machine: u16 },
    MalformedElf { reason: String },
}

/// Inspect a Linux binary's ELF header & `PT_INTERP` program header directly from disk in <1ms.
/// Catches dynamically-linked `glibc` binaries, non-x86_64 binaries, and truncated/malformed ELFs
/// BEFORE booting a musl microVM so users get actionable build commands instead of cryptic guest errors.
pub fn check_elf_binary_compatibility(path: &Path) -> Result<ElfCompat> {
    let mut f = File::open(path)
        .with_context(|| format!("failed to open binary {}", path.display()))?;
    let file_len = f.metadata()?.len();
    if file_len < 4 {
        return Ok(ElfCompat::ScriptOrNonElf);
    }
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic)?;
    if &magic != b"\x7fELF" {
        return Ok(ElfCompat::ScriptOrNonElf);
    }
    if file_len < 64 {
        return Ok(ElfCompat::MalformedElf {
            reason: format!("truncated ELF header ({file_len} < 64 bytes)"),
        });
    }
    let mut ehdr = [0u8; 64];
    ehdr[0..4].copy_from_slice(&magic);
    f.read_exact(&mut ehdr[4..64])?;

    // Require 64-bit little-endian x86_64 ELF (EM_X86_64 = 62).
    if ehdr[4] != 2 || ehdr[5] != 1 {
        return Ok(ElfCompat::MalformedElf {
            reason: format!(
                "unsupported ELF class={} endian={} (expected 64-bit little-endian x86_64)",
                ehdr[4], ehdr[5]
            ),
        });
    }
    let e_machine = u16::from_le_bytes(ehdr[18..20].try_into().unwrap());
    if e_machine != 62 {
        return Ok(ElfCompat::UnsupportedArch { machine: e_machine });
    }
    let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap()) as u64;
    let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap()) as u64;
    if e_phnum == 0 {
        return Ok(ElfCompat::StaticBinary);
    }
    if e_phnum == 0xffff || e_phnum > 1024 {
        return Ok(ElfCompat::MalformedElf {
            reason: format!("unsupported/excessive e_phnum={e_phnum}"),
        });
    }
    if e_phoff == 0 || e_phentsize < 56 {
        return Ok(ElfCompat::MalformedElf {
            reason: format!("invalid program header table (e_phoff={e_phoff}, e_phentsize={e_phentsize})"),
        });
    }

    const PT_INTERP: u32 = 3;
    for i in 0..e_phnum {
        let Some(off) = i.checked_mul(e_phentsize).and_then(|o| e_phoff.checked_add(o)) else {
            return Ok(ElfCompat::MalformedElf {
                reason: "program header offset overflow".to_string(),
            });
        };
        if off.checked_add(56).is_none_or(|end| end > file_len) {
            return Ok(ElfCompat::MalformedElf {
                reason: format!("program header #{i} exceeds file length ({file_len})"),
            });
        }
        f.seek(SeekFrom::Start(off))?;
        let mut ph = [0u8; 56];
        f.read_exact(&mut ph)?;
        let p_type = u32::from_le_bytes(ph[0..4].try_into().unwrap());
        if p_type == PT_INTERP {
            let p_offset = u64::from_le_bytes(ph[8..16].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(ph[32..40].try_into().unwrap());
            if p_filesz == 0 || p_filesz > 4096 {
                return Ok(ElfCompat::MalformedElf {
                    reason: format!("invalid PT_INTERP size ({p_filesz} bytes)"),
                });
            }
            if p_offset.checked_add(p_filesz).is_none_or(|end| end > file_len) {
                return Ok(ElfCompat::MalformedElf {
                    reason: format!("PT_INTERP exceeds file length ({file_len})"),
                });
            }
            let mut buf = vec![0u8; p_filesz as usize];
            f.seek(SeekFrom::Start(p_offset))?;
            f.read_exact(&mut buf)?;
            let nul_slice = buf.split(|&b| b == 0).next().unwrap_or(&[]);
            let interp = String::from_utf8_lossy(nul_slice).to_string();
            if interp.contains("musl") {
                return Ok(ElfCompat::MuslDynamic { interp });
            } else {
                return Ok(ElfCompat::GlibcDynamic { interp });
            }
        }
    }
    Ok(ElfCompat::StaticBinary)
}

pub fn assert_binary_microvm_compatible(path: &Path) -> Result<()> {
    match check_elf_binary_compatibility(path)? {
        ElfCompat::StaticBinary | ElfCompat::MuslDynamic { .. } | ElfCompat::ScriptOrNonElf => {
            Ok(())
        }
        ElfCompat::GlibcDynamic { interp } => {
            bail!(
                "binary {} is dynamically linked against glibc ({interp}), which is not present in the minimal Alpine/musl microVM.\n\
                 Build a static/musl Linux x86_64 binary instead:\n  \
                 - Rust: rustup target add x86_64-unknown-linux-musl && cargo build --release --target x86_64-unknown-linux-musl\n  \
                 - Go:   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o app .\n  \
                 - C/C++: musl-gcc -static -O2 ... (or bundle dynamic libs into pack_dir/lib/)",
                path.display()
            );
        }
        ElfCompat::UnsupportedArch { machine } => {
            bail!(
                "binary {} has unsupported ELF e_machine={machine} (expected x86_64 / EM_X86_64=62 for Linux x86_64 microVM)",
                path.display()
            );
        }
        ElfCompat::MalformedElf { reason } => {
            bail!("binary {} is malformed ELF: {reason}", path.display());
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub accel_detected: String,
    pub checks: Vec<DoctorCheck>,
}

/// Resolve the bundled Agent Skill (`SKILL.md`) across cache and local repo locations.
pub fn find_bundled_skill_path(cache_dir: &Path) -> Option<std::path::PathBuf> {
    let mut candidates = vec![cache_dir.join("skills/nemesis/SKILL.md")];
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        candidates.push(std::path::PathBuf::from(home).join(".nemesis-cache/skills/nemesis/SKILL.md"));
    }
    candidates.push(std::path::PathBuf::from("skills/nemesis/SKILL.md"));
    candidates.into_iter().find(|p| p.is_file())
}

pub fn run_doctor(cache_dir: &Path, binary: Option<&Path>, json: bool) -> Result<bool> {
    let mut checks = Vec::new();

    // 1. QEMU check
    match Command::new("qemu-system-x86_64").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("unknown")
                .trim()
                .to_string();
            checks.push(DoctorCheck {
                name: "qemu-system-x86_64".into(),
                ok: true,
                detail: line,
                fix: None,
            });
        }
        _ => {
            checks.push(DoctorCheck {
                name: "qemu-system-x86_64".into(),
                ok: false,
                detail: "not found on PATH".into(),
                fix: Some("Install QEMU: `sudo apt-get install -y qemu-system-x86` (or distro equivalent)".into()),
            });
        }
    }

    // 2. /dev/kvm vs TCG check
    let kvm_rw = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    let accel_detected = if kvm_rw {
        "kvm (fast ~350ms microVM boots, full barrier + 2-VM network_chaos + torn_4k coverage)"
            .to_string()
    } else {
        "tcg-fast (HTTP/container) / tcg_icount (no /dev/kvm R/W — partial coverage: <=2 barriers, skips 2-VM network_chaos & torn_4k)"
            .to_string()
    };
    checks.push(DoctorCheck {
        name: "virtualization".into(),
        ok: true, // TCG fallback always works cleanly!
        detail: accel_detected.clone(),
        fix: if kvm_rw {
            None
        } else {
            Some("Optional for 20x speed: add user to `kvm` group (`sudo usermod -aG kvm $USER`) or run on KVM-enabled CI".into())
        },
    });

    // 3. Guest cache assets + pinned host-tools
    let required_files = [
        ("guest/vmlinuz-virt", cache_dir.join("guest/vmlinuz-virt")),
        ("guest/initramfs.cpio", cache_dir.join("guest/initramfs.cpio")),
        ("guest/base-ext4-32m.img", cache_dir.join("guest/base-ext4-32m.img")),
        ("host-tools/sbin/mke2fs", cache_dir.join("host-tools/sbin/mke2fs")),
        ("host-tools/sbin/debugfs", cache_dir.join("host-tools/sbin/debugfs")),
        (
            "host-tools/lib/ld-musl-x86_64.so.1",
            cache_dir.join("host-tools/lib/ld-musl-x86_64.so.1"),
        ),
    ];
    let mut missing = Vec::new();
    for (label, path) in &required_files {
        if !path.is_file() {
            missing.push(*label);
        }
    }
    checks.push(DoctorCheck {
        name: "guest-cache".into(),
        ok: missing.is_empty(),
        detail: if missing.is_empty() {
            format!(
                "all {} required assets present in {}",
                required_files.len(),
                cache_dir.display()
            )
        } else {
            format!("missing: {}", missing.join(", "))
        },
        fix: if missing.is_empty() {
            None
        } else {
            Some("Run `./scripts/build-guest.sh` (from source) or the release `install.sh` (or set `--cache-dir` / `$NEMESIS_CACHE_DIR`)".into())
        },
    });

    // 3b. OCI container & DB sidecar runtime assets (mkfs.erofs + 256m ext4)
    let oci_files = [
        ("guest/base-ext4-256m.img", cache_dir.join("guest/base-ext4-256m.img")),
        ("host-tools/bin/mkfs.erofs", cache_dir.join("host-tools/bin/mkfs.erofs")),
    ];
    let mut oci_missing = Vec::new();
    for (label, path) in &oci_files {
        if !path.is_file() {
            oci_missing.push(*label);
        }
    }
    checks.push(DoctorCheck {
        name: "oci-runtime".into(),
        ok: oci_missing.is_empty(),
        detail: if oci_missing.is_empty() {
            "pinned mkfs.erofs + base-ext4-256m.img ready (rootless Python/Node/Postgres containers enabled)".into()
        } else {
            format!("missing: {}", oci_missing.join(", "))
        },
        fix: if oci_missing.is_empty() {
            None
        } else {
            Some("Run `./scripts/build-guest.sh` or the release `install.sh` to stage pinned mkfs.erofs and 256 MiB ext4 base disk".into())
        },
    });

    // 3c. Rootless XFS runtime assets (base-xfs-320m.img + mkfs.xfs)
    let xfs_files = [
        ("guest/base-xfs-320m.img", cache_dir.join("guest/base-xfs-320m.img")),
        ("host-tools/sbin/mkfs.xfs", cache_dir.join("host-tools/sbin/mkfs.xfs")),
    ];
    let mut xfs_missing = Vec::new();
    for (label, path) in &xfs_files {
        if !path.is_file() {
            xfs_missing.push(*label);
        }
    }
    checks.push(DoctorCheck {
        name: "xfs-runtime".into(),
        ok: xfs_missing.is_empty(),
        detail: if xfs_missing.is_empty() {
            "pinned mkfs.xfs + base-xfs-320m.img ready (--fs xfs cross-filesystem testing enabled)".into()
        } else {
            format!("missing: {}", xfs_missing.join(", "))
        },
        fix: if xfs_missing.is_empty() {
            None
        } else {
            Some("Run `./scripts/build-guest.sh` or the release `install.sh` to stage pinned mkfs.xfs and 320 MiB XFS base disk".into())
        },
    });

    // 3d. Depth-1 VM RAM Snapshot & CoW Multiverse capability (`microvm` + `memory-backend-file` + `/dev/shm`)
    let snap_support = Command::new("qemu-system-x86_64")
        .args(["-object", "memory-backend-file,help"])
        .output()
        .map(|o| {
            let txt = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            txt.contains("mem-path") && txt.contains("share")
        })
        .unwrap_or(false);
    let shm_mib = nemesis_oracle::available_fs_bytes(Path::new("/dev/shm"))
        .map(|b| b / (1024 * 1024))
        .unwrap_or(0);
    checks.push(DoctorCheck {
        name: "vm-snapshot".into(),
        ok: snap_support,
        detail: if snap_support {
            format!(
                "QEMU memory-backend-file CoW VM templating ready (/dev/shm free={} MiB; Depth-1 multiverse enabled)",
                shm_mib
            )
        } else {
            "QEMU memory-backend-file unavailable".into()
        },
        fix: if snap_support {
            None
        } else {
            Some("Upgrade QEMU (`qemu-system-x86_64 >= 8.0`) to enable Depth-1 VM RAM snapshot forking".into())
        },
    });

    // 3e. Optional bundled Agent Skill (`skills/nemesis/SKILL.md`)
    let skill_path = find_bundled_skill_path(cache_dir);
    checks.push(DoctorCheck {
        name: "agent-skill".into(),
        ok: true,
        detail: match skill_path {
            Some(p) => format!(
                "{} (run `nemesis skill` to print playbooks for coding agents & humans)",
                p.display()
            ),
            None => "not bundled in cache (run release `install.sh` or `nemesis skill` inside repo checkout)".into(),
        },
        fix: None,
    });

    // 4. Temp dir writable check
    let tmp_dir = std::env::temp_dir();
    let probe = tmp_dir.join(format!("nemesis-doctor-probe-{}", std::process::id()));
    let tmp_ok = fs::write(&probe, b"ok").is_ok();
    let _ = fs::remove_file(&probe);
    checks.push(DoctorCheck {
        name: "temp-dir".into(),
        ok: tmp_ok,
        detail: format!("{} (writable={tmp_ok})", tmp_dir.display()),
        fix: if tmp_ok {
            None
        } else {
            Some("Ensure TMPDIR or /tmp is writable".into())
        },
    });

    // 4b. Cache directory writability check
    let cache_probe_dir = if cache_dir.is_dir() {
        cache_dir.to_path_buf()
    } else {
        cache_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Path::new(".").to_path_buf())
    };
    let cache_probe = cache_probe_dir.join(format!(".nemesis-doctor-probe-{}", std::process::id()));
    let cache_writable = fs::write(&cache_probe, b"ok").is_ok();
    let _ = fs::remove_file(&cache_probe);
    checks.push(DoctorCheck {
        name: "cache-writable".into(),
        ok: cache_writable,
        detail: format!(
            "{} (writable={cache_writable})",
            cache_probe_dir.display()
        ),
        fix: if cache_writable {
            None
        } else {
            Some("Set `--cache-dir` or `$NEMESIS_CACHE_DIR` to a writable directory".into())
        },
    });

    // 4c. zstd CLI check (required by release installer & compressed tarballs; informational for runtime)
    match Command::new("zstd").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("zstd")
                .trim()
                .to_string();
            checks.push(DoctorCheck {
                name: "zstd".into(),
                ok: true,
                detail: line,
                fix: None,
            });
        }
        _ => {
            checks.push(DoctorCheck {
                name: "zstd".into(),
                ok: true,
                detail: "not found on PATH (optional at runtime; required by install.sh / release unpack)".into(),
                fix: Some("Install zstd if unpacking release bundles: `sudo apt-get install -y zstd`".into()),
            });
        }
    }

    // 4d. Docker CLI check (informational only — Nemesis itself never requires Docker daemon at runtime)
    match Command::new("docker").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("docker")
                .trim()
                .to_string();
            checks.push(DoctorCheck {
                name: "docker".into(),
                ok: true,
                detail: format!("{line} (optional: only for exporting OCI tarballs)"),
                fix: None,
            });
        }
        _ => {
            checks.push(DoctorCheck {
                name: "docker".into(),
                ok: true,
                detail: "not found (optional — Nemesis runs rootless microVMs with zero Docker daemon)".into(),
                fix: None,
            });
        }
    }

    // 4e. Free host RAM check (warn below 1024 MiB for Postgres / DB sidecar pods)
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        let avail_kib = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemAvailable:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok());
        if let Some(kib) = avail_kib {
            let avail_mib = kib / 1024;
            let ok = avail_mib >= 512;
            let fix = if avail_mib < 512 {
                Some("Free at least 512 MiB RAM (1024+ MiB recommended for Postgres / multi-VM pods)".into())
            } else if avail_mib < 1024 {
                Some("Below 1024 MiB available: lightweight binary gates work, but Postgres / DB sidecar pods recommend >= 1024 MiB free RAM".into())
            } else {
                None
            };
            checks.push(DoctorCheck {
                name: "free-ram".into(),
                ok,
                detail: format!("{avail_mib} MiB available"),
                fix,
            });
        }
    }

    // 5. Optional ELF binary compatibility pre-flight
    if let Some(bin) = binary {
        if !bin.is_file() {
            checks.push(DoctorCheck {
                name: "binary-elf".into(),
                ok: false,
                detail: format!("file not found: {}", bin.display()),
                fix: Some("Build your Linux x86_64 static/musl binary first".into()),
            });
        } else {
            match check_elf_binary_compatibility(bin)? {
                ElfCompat::StaticBinary => checks.push(DoctorCheck {
                    name: "binary-elf".into(),
                    ok: true,
                    detail: format!("{} is a static ELF64 binary (100% microVM compatible)", bin.display()),
                    fix: None,
                }),
                ElfCompat::MuslDynamic { interp } => checks.push(DoctorCheck {
                    name: "binary-elf".into(),
                    ok: true,
                    detail: format!("{} uses Alpine musl loader ({interp})", bin.display()),
                    fix: None,
                }),
                ElfCompat::ScriptOrNonElf => checks.push(DoctorCheck {
                    name: "binary-elf".into(),
                    ok: true,
                    detail: format!("{} is a script/non-ELF executable", bin.display()),
                    fix: None,
                }),
                ElfCompat::GlibcDynamic { interp } => checks.push(DoctorCheck {
                    name: "binary-elf".into(),
                    ok: false,
                    detail: format!("{} links dynamically against glibc ({interp})", bin.display()),
                    fix: Some("Rebuild statically: Go (`CGO_ENABLED=0 go build`) or Rust (`--target x86_64-unknown-linux-musl`)".into()),
                }),
                ElfCompat::UnsupportedArch { machine } => checks.push(DoctorCheck {
                    name: "binary-elf".into(),
                    ok: false,
                    detail: format!("{} is ELF e_machine={machine} (expected x86_64=62)", bin.display()),
                    fix: Some("Cross-compile for Linux x86_64 (`GOARCH=amd64` / `x86_64-unknown-linux-musl`)".into()),
                }),
                ElfCompat::MalformedElf { reason } => checks.push(DoctorCheck {
                    name: "binary-elf".into(),
                    ok: false,
                    detail: format!("{} is malformed ELF: {reason}", bin.display()),
                    fix: Some("Rebuild your Linux x86_64 binary cleanly".into()),
                }),
            }
        }
    }

    let healthy = checks.iter().all(|c| c.ok);
    let report = DoctorReport {
        healthy,
        accel_detected,
        checks,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== Nemesis Environment Doctor ===");
        for c in &report.checks {
            let icon = if c.ok { "PASS" } else { "FAIL" };
            println!("  [{icon}] {:18} {}", c.name, c.detail);
            if let Some(fix) = &c.fix {
                println!("         -> {fix}");
            }
        }
        println!(
            "Overall: {}",
            if report.healthy {
                "READY"
            } else {
                "NEEDS SETUP (see fixes above)"
            }
        );
    }
    Ok(healthy)
}

const NEMESIS_ACTION_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));

fn sanitize_docker_tag(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in name.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '-' || c == '_');
    if trimmed.is_empty() {
        "nemesis-app".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Verify no path component from `root` down through `rel` is a symlink (defeats dangling-symlink
/// writes outside the target repository during `nemesis init`).
fn ensure_no_symlink_components(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to follow symlink inside target repo: {}",
                            cur.display()
                        );
                    }
                }
            }
            std::path::Component::CurDir => {}
            _ => bail!("unsafe path component in {}", rel.display()),
        }
    }
    Ok(())
}

fn create_dir_all_nosymlink(root: &Path, rel_dir: &Path) -> Result<std::path::PathBuf> {
    ensure_no_symlink_components(root, rel_dir)?;
    let mut cur = root.to_path_buf();
    for comp in rel_dir.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!("refusing to follow symlink directory: {}", cur.display());
                }
                Ok(m) if m.is_dir() => {}
                Ok(_) => bail!("expected directory, found file at {}", cur.display()),
                Err(_) => fs::create_dir(&cur)?,
            }
        }
    }
    Ok(cur)
}

/// Write a file strictly inside `root` without ever following symlinks (`O_NOFOLLOW` + `create_new`).
/// Returns `Ok(true)` if written, `Ok(false)` if an existing regular file was preserved (`!force`).
fn write_file_nofollow(
    root: &Path,
    rel: &Path,
    content: &[u8],
    mode: Option<u32>,
    force: bool,
) -> Result<bool> {
    ensure_no_symlink_components(root, rel)?;
    if let Some(parent) = rel.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_all_nosymlink(root, parent)?;
    }
    let full = root.join(rel);
    match fs::symlink_metadata(&full) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing to write through symlink: {}", full.display());
        }
        Ok(_) if !force => return Ok(false),
        Ok(_) => {
            fs::remove_file(&full)?;
        }
        Err(_) => {}
    }
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(mode.unwrap_or(0o644))
            .open(&full)?
    };
    #[cfg(not(unix))]
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&full)?;
    use std::io::Write as _;
    f.write_all(content)?;
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(m))?;
    }
    Ok(true)
}

fn is_safe_dockerfile_rel_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.starts_with('-')
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn ensure_dockerignore_entries(out_dir: &Path) -> Result<bool> {
    let rel = Path::new(".dockerignore");
    ensure_no_symlink_components(out_dir, rel)?;
    let path = out_dir.join(rel);
    let entries = [
        ".nemesis-app.tar",
        ".nemesis-cache",
        "nemesis-gate-out",
        ".git",
    ];
    let existing = match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing to follow symlink: {}", path.display());
        }
        Ok(m) if m.is_file() => fs::read_to_string(&path)?,
        _ => String::new(),
    };
    let existing_lines: std::collections::BTreeSet<&str> =
        existing.lines().map(str::trim).collect();
    let missing: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|e| !existing_lines.contains(e))
        .collect();
    if missing.is_empty() {
        return Ok(false);
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if updated.is_empty() {
        updated.push_str("# Added by `nemesis init` to avoid recursive image tarballs\n");
    }
    for e in missing {
        updated.push_str(e);
        updated.push('\n');
    }
    write_file_nofollow(out_dir, rel, updated.as_bytes(), Some(0o644), true)?;
    Ok(true)
}

fn normalize_init_binary_path(bin: &Path, out_dir: &Path) -> Result<String> {
    if !bin.is_absolute() {
        // Reject parent traversal (`..`) that `nemesis gate`'s confined resolver will refuse.
        if bin
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!(
                "--binary {} escapes project directory via `..` (nemesis gate requires a repo-relative path inside {})",
                bin.display(),
                out_dir.display()
            );
        }
        return Ok(bin.display().to_string());
    }
    let out_canon = fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
    let bin_canon = fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    if let Ok(rel) = bin_canon.strip_prefix(&out_canon) {
        return Ok(format!("./{}", rel.display()));
    }
    bail!(
        "--binary {} is an absolute path outside project directory {}; pass a relative path inside {} so nemesis.toml passes `nemesis gate` path confinement",
        bin.display(),
        out_dir.display(),
        out_dir.display()
    );
}

fn format_compose_sidecar_hints(compose_services: &[String], primary_name: &str) -> String {
    let mut blocks = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();
    for raw in compose_services {
        let clean: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .take(64)
            .collect();
        if clean.is_empty() || clean.eq_ignore_ascii_case(primary_name) {
            continue;
        }
        let lower = clean.to_ascii_lowercase();
        if !seen_names.insert(lower.clone()) {
            continue;
        }
        let (img, ready_line, extra_lines): (String, String, Option<&str>) = if lower
            .contains("postgres")
            || lower == "pg"
            || lower == "db"
        {
            (
                "docker://postgres:16-alpine".to_string(),
                "# ready_cmd = [\"pg_isready\", \"-U\", \"postgres\", \"-h\", \"127.0.0.1\", \"-p\", \"5432\"]\n"
                    .to_string(),
                Some("# env = { POSTGRES_PASSWORD = \"dev\", POSTGRES_DB = \"app\" }\n"),
            )
        } else if lower.contains("valkey") {
            (
                "docker://valkey/valkey:8-alpine".to_string(),
                "# ready_tcp = \"127.0.0.1:6379\"\n".to_string(),
                None,
            )
        } else if lower.contains("redis") {
            (
                "docker://redis:7-alpine".to_string(),
                "# ready_tcp = \"127.0.0.1:6379\"\n".to_string(),
                None,
            )
        } else if lower.contains("mariadb") {
            (
                "docker://mariadb:11".to_string(),
                "# ready_tcp = \"127.0.0.1:3306\"\n".to_string(),
                Some("# env = { MARIADB_ROOT_PASSWORD = \"dev\", MARIADB_DATABASE = \"app\" }\n"),
            )
        } else if lower.contains("mysql") {
            (
                "docker://mysql:8".to_string(),
                "# ready_tcp = \"127.0.0.1:3306\"\n".to_string(),
                Some("# env = { MYSQL_ROOT_PASSWORD = \"dev\", MYSQL_DATABASE = \"app\" }\n"),
            )
        } else if lower.contains("nats") {
            (
                "docker://nats:2-alpine".to_string(),
                "# ready_tcp = \"127.0.0.1:4222\"\n".to_string(),
                None,
            )
        } else if lower.contains("minio") {
            (
                "docker://minio/minio:latest".to_string(),
                "# ready_tcp = \"127.0.0.1:9000\"\n".to_string(),
                Some("# args = [\"server\", \"/data\"]\n"),
            )
        } else {
            (
                format!("docker://{lower}:latest"),
                "# ready_tcp = \"127.0.0.1:8080\"\n".to_string(),
                None,
            )
        };
        let mut blk = format!(
            "# [[service.sidecars]]\n\
             # name = \"{clean}\"\n\
             # image = \"{img}\"\n\
             {ready_line}"
        );
        if let Some(extra) = extra_lines {
            blk.push_str(extra);
        }
        blocks.push(blk);
    }
    if blocks.is_empty() {
        String::new()
    } else {
        format!(
            "\n# Detected compose services (uncomment any stateful sidecar your service needs):\n{}\n",
            blocks.join("\n")
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_init(
    http: bool,
    container: bool,
    name: &str,
    binary: Option<&Path>,
    port: Option<u16>,
    out_dir: &Path,
    force: bool,
) -> Result<()> {
    if http && container {
        bail!("--http and --container are mutually exclusive on `nemesis init`");
    }
    if port == Some(0) {
        bail!("--port must be in 1..=65535 (got 0)");
    }
    crate::pack::validate_target_name(name)?;
    fs::create_dir_all(out_dir)?;
    let toml_rel = Path::new("nemesis.toml");
    let toml_path = out_dir.join(toml_rel);
    let wf_rel = Path::new(".github/workflows/nemesis-gate.yml");
    let wf_path = out_dir.join(wf_rel);
    let workload_rel = Path::new(".nemesis/scripts/workload.sh");
    let verify_rel = Path::new(".nemesis/scripts/verify.sh");

    // Pre-validate EVERY output path against symlink escapes BEFORE writing any file!
    ensure_no_symlink_components(out_dir, toml_rel)?;
    ensure_no_symlink_components(out_dir, wf_rel)?;
    ensure_no_symlink_components(out_dir, workload_rel)?;
    ensure_no_symlink_components(out_dir, verify_rel)?;
    if fs::symlink_metadata(&toml_path).is_ok() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            toml_path.display()
        );
    }

    let normalized_binary = if let Some(bin) = binary {
        if bin.is_file() {
            assert_binary_microvm_compatible(bin)?;
        }
        Some(normalize_init_binary_path(bin, out_dir)?)
    } else {
        None
    };

    // Language-agnostic static scan (zero hardcoded framework lists or Dockerfile templates).
    let scan = crate::scan::scan_repo(out_dir)?;
    let first_ctr = scan.containers.first();
    let use_container = container || (!http && binary.is_none() && first_ctr.is_some());
    if use_container {
        ensure_no_symlink_components(out_dir, Path::new(".dockerignore"))?;
    }

    let effective_port = port
        .or_else(|| first_ctr.and_then(|c| c.expose.first().copied()))
        .unwrap_or(8080);
    let detected_mounts: Vec<String> = first_ctr
        .map(|c| c.volumes.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["/app/data".to_string()]);
    let mounts_lit = serde_json::to_string(&detected_mounts)?;
    let name_lit = serde_json::to_string(name)?;
    let docker_tag = sanitize_docker_tag(name);
    let dockerfile_flag = first_ctr
        .map(|c| c.path.as_str())
        .filter(|p| *p != "Dockerfile" && is_safe_dockerfile_rel_path(p))
        .map(|p| format!(" -f '{p}'"))
        .unwrap_or_default();

    // Create runnable universal BYO starter scripts under `.nemesis/scripts/` (locked by `byo_scripts_sha256`).
    let workload_script = out_dir.join(workload_rel);
    let verify_script = out_dir.join(verify_rel);
    let workload_body = format!(
        "#!/bin/sh\n\
         set -eu\n\
         BASE_URL=\"http://${{NEMESIS_TARGET_HOST:-127.0.0.1}}:${{NEMESIS_TARGET_PORT:-{effective_port}}}\"\n\
         # Adjust /items/<id> to match your service's real durable write endpoint\n\
         # (or for `oneshot = true` CLI targets, invoke /mnt/tools/bin/app writing under $NEMESIS_DATA).\n\
         for i in 1 2 3; do\n\
           rid=\"item_${{i}}\"\n\
           payload=\"payload_${{i}}\"\n\
           echo \"NEMESIS_MARKER op_${{i}}\"\n\
           /usr/bin/nemesis-http -fsS -X PUT \"${{BASE_URL}}/items/${{rid}}\" -d \"${{payload}}\" >/dev/null\n\
           echo \"NEMESIS_RECEIPT ${{rid}} ${{payload}}\"\n\
         done\n"
    );
    let wrote_workload =
        write_file_nofollow(out_dir, workload_rel, workload_body.as_bytes(), Some(0o755), force)?;
    let verify_body = format!(
        "#!/bin/sh\n\
         set -eu\n\
         BASE_URL=\"http://${{NEMESIS_TARGET_HOST:-127.0.0.1}}:${{NEMESIS_TARGET_PORT:-{effective_port}}}\"\n\
         # Reads every committed receipt from $NEMESIS_RECEIPT (0o444 RAM tmpfs; verified via inotify)\n\
         # and verifies it survived crash recovery intact (also rejects phantom receipts on blank disks).\n\
         # For `oneshot = true` CLI targets, query your database/files under $NEMESIS_DATA instead.\n\
         while IFS=' ' read -r rid expected || [ -n \"${{rid:-}}\" ]; do\n\
           [ -z \"$rid\" ] && continue\n\
           actual=\"$(/usr/bin/nemesis-http -fsS \"${{BASE_URL}}/items/${{rid}}\")\"\n\
           if [ \"$actual\" != \"$expected\" ]; then\n\
             echo \"MISMATCH for ${{rid}}: expected '${{expected}}', got '${{actual}}'\" >&2\n\
             exit 1\n\
           fi\n\
         done < \"$NEMESIS_RECEIPT\"\n"
    );
    let wrote_verify =
        write_file_nofollow(out_dir, verify_rel, verify_body.as_bytes(), Some(0o755), force)?;
    let sidecar_hints = format_compose_sidecar_hints(&scan.compose_services, name);

    let mut updated_dockerignore = false;
    let toml_content = if use_container {
        updated_dockerignore = ensure_dockerignore_entries(out_dir)?;
        format!(
            r#"# Nemesis Rootless Container Crash-Consistency Gate (scan-powered BYO starter)
# Playbooks & recipes (for humans & coding agents): run `nemesis skill` (or read ~/.nemesis-cache/skills/nemesis/SKILL.md)
# Build & test locally (zero sudo, zero Docker daemon inside Nemesis):
#   docker build --platform linux/amd64{dockerfile_flag} -t {docker_tag}:nemesis .
#   docker save {docker_tag}:nemesis -o .nemesis-app.tar
#   nemesis gate nemesis.toml --accel auto
# Or pull any public linux/amd64 OCI image directly without Docker:
#   image = "docker://postgres:16-alpine"  (or `nemesis oci-import --pull <ref> --name <tag>`)

[service]
name = {name_lit}
image = ".nemesis-app.tar"
port = {effective_port}
health = "GET /healthz"
data_mounts = {mounts_lit}
# oneshot = true  # Uncomment for non-HTTP CLI / embedded DB containers (runs PID-1 idle_init)
{sidecar_hints}
[workload.byo]
scripts_dir = ".nemesis/scripts"
workload_cmd = ["/mnt/tools/scripts/workload.sh"]
verify_cmd = ["/mnt/tools/scripts/verify.sh"]
# Containers share the guest microVM network namespace; `guest` provides `/bin/sh` + `/usr/bin/nemesis-http`
# even for `FROM scratch` / distroless images. Switch to `auto` if your scripts invoke in-container tools (psql, python, etc.).
exec_in = "guest"
min_receipts = 1
min_nbd_writes = 1
min_barriers = 1

[faults]
power_cut = true
torn_4k = true
disk_eio = false
enospc = false
branches_per_barrier = 2
"#
        )
    } else {
        let bin_str = normalized_binary
            .clone()
            .unwrap_or_else(|| "./app".to_string());
        let bin_lit = serde_json::to_string(&bin_str)?;
        format!(
            r#"# Nemesis Rootless Binary Crash-Consistency Gate (scan-powered BYO starter)
# Playbooks & recipes (for humans & coding agents): run `nemesis skill` (or read ~/.nemesis-cache/skills/nemesis/SKILL.md)
# Build a static Linux x86_64 binary, edit .nemesis/scripts/{{workload,verify}}.sh, then run:
#   nemesis gate nemesis.toml --accel auto

[service]
name = {name_lit}
binary = {bin_lit}
args = ["--addr", "0.0.0.0:{effective_port}", "--data-dir", "/mnt/data"]
port = {effective_port}
health = "GET /healthz"
# oneshot = true  # Uncomment for non-HTTP CLI / embedded DB binaries (omit port/health)
memory_mb = 256
{sidecar_hints}
[workload.byo]
scripts_dir = ".nemesis/scripts"
workload_cmd = ["/mnt/tools/scripts/workload.sh"]
verify_cmd = ["/mnt/tools/scripts/verify.sh"]
exec_in = "guest"
min_receipts = 1
min_nbd_writes = 1
min_barriers = 1

[faults]
power_cut = true
torn_4k = true
disk_eio = false
enospc = false
branches_per_barrier = 2
"#
        )
    };
    write_file_nofollow(out_dir, toml_rel, toml_content.as_bytes(), Some(0o644), true)?;

    let wf_content = if use_container {
        format!(
            r#"name: Nemesis Crash-Consistency Gate
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write

jobs:
  nemesis-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build container image (linux/amd64)
        run: |
          docker build --platform linux/amd64{dockerfile_flag} -t {docker_tag}:nemesis .
          docker save {docker_tag}:nemesis -o .nemesis-app.tar
      - name: Run Nemesis Deterministic Crash-Consistency Gate
        uses: SaiStyles/Nemesis/nemesis-action@{NEMESIS_ACTION_TAG}
        with:
          config: nemesis.toml
          accel: auto
          version: "{NEMESIS_ACTION_TAG}"
          comment: "true"
"#
        )
    } else {
        format!(
            r#"name: Nemesis Crash-Consistency Gate
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write

jobs:
  nemesis-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Add your project's Linux x86_64 static/musl build step here before running Nemesis.
      - name: Run Nemesis Deterministic Crash-Consistency Gate
        uses: SaiStyles/Nemesis/nemesis-action@{NEMESIS_ACTION_TAG}
        with:
          config: nemesis.toml
          accel: auto
          version: "{NEMESIS_ACTION_TAG}"
          comment: "true"
"#
        )
    };
    let wrote_wf = write_file_nofollow(out_dir, wf_rel, wf_content.as_bytes(), Some(0o644), force)?;

    let mode_label = if use_container { "container" } else { "binary" };
    println!(
        "[INIT] Mode: {mode_label} (scan: {} manifests, {} containers, {} compose services, {} storage signals)",
        scan.manifests.len(),
        scan.containers.len(),
        scan.compose_services.len(),
        scan.storage_signals.len()
    );
    println!("[INIT] Created {}", toml_path.display());
    println!(
        "[INIT] {} {}",
        if wrote_workload { "Created" } else { "Kept existing" },
        workload_script.display()
    );
    println!(
        "[INIT] {} {}",
        if wrote_verify { "Created" } else { "Kept existing" },
        verify_script.display()
    );
    if updated_dockerignore {
        println!("[INIT] Updated {}", out_dir.join(".dockerignore").display());
    }
    println!(
        "[INIT] {} {}",
        if wrote_wf { "Created" } else { "Kept existing" },
        wf_path.display()
    );
    if use_container {
        println!(
            "Next: (1) build & export `.nemesis-app.tar` (`docker build --platform linux/amd64{dockerfile_flag} -t {docker_tag}:nemesis . && docker save {docker_tag}:nemesis -o .nemesis-app.tar`), (2) customize .nemesis/scripts/{{workload,verify}}.sh (run `nemesis skill` for coding-agent playbooks), then (3) run `nemesis gate {} --accel auto`",
            toml_path.display()
        );
    } else {
        println!(
            "Next: (1) customize .nemesis/scripts/{{workload,verify}}.sh (run `nemesis skill` for coding-agent playbooks), then (2) run `nemesis gate {} --accel auto`",
            toml_path.display()
        );
    }
    Ok(())
}

pub fn render_http_gate_markdown(
    report: &HttpGateReport,
    config_path: &Path,
    redactor: &Redactor,
) -> String {
    let mut md = String::new();
    let safe_marker: String = report
        .service_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    md.push_str(&format!("<!-- nemesis-pr-gate:v1:{safe_marker} -->\n"));
    let is_inconclusive = report
        .trial_verdict
        .as_ref()
        .map(|tv| tv.is_inconclusive())
        .unwrap_or(report.budget_exceeded && report.violations.is_empty());
    if report.passed {
        md.push_str(&format!(
            "## Nemesis Gate: PASSED (`{}`)\n\n",
            report.service_name
        ));
    } else if is_inconclusive {
        md.push_str(&format!(
            "## Nemesis Gate: INCONCLUSIVE — Coverage/Budget Precondition Unmet (`{}`)\n\n",
            report.service_name
        ));
        if let Some(reason) = &report.inconclusive_reason {
            let safe_reason = redactor.scrub_untrusted_output(reason);
            md.push_str(&format!("> **Reason:** {safe_reason}\n\n"));
        }
    } else {
        md.push_str(&format!(
            "## Nemesis Gate: FAILED — Merge Blocked (`{}`)\n\n",
            report.service_name
        ));
    }
    if let Some(note) = report
        .trial_verdict
        .as_ref()
        .and_then(|tv| tv.coverage.partial_coverage_note.as_deref())
    {
        let safe_note = redactor.scrub_untrusted_output(note);
        md.push_str(&format!(
            "> **Partial Coverage (TCG):** {safe_note}\n\n"
        ));
    }
    md.push_str("| Metric | Value |\n|---|---|\n");
    md.push_str(&format!("| Config | `{}` |\n", config_path.display()));
    md.push_str(&format!("| Accelerator | `{:?}` |\n", report.accel));
    md.push_str(&format!(
        "| Live Operations | `{}` attempted (`{}` committed) |\n",
        report.live_transfers_attempted, report.live_transfers_committed
    ));
    md.push_str(&format!(
        "| Crash States Evaluated | `{}` (`{}` failed, `{}` NBD barriers) |\n",
        report.crash_states_evaluated, report.crash_states_failed, report.barriers_captured
    ));
    md.push_str(&format!(
        "| Wall Time | `{:.2}s` |\n\n",
        (report.wall_ms as f64) / 1000.0
    ));

    if !report.violations.is_empty() {
        md.push_str("### Invariant Violations Caught\n\n");
        for v in &report.violations {
            let safe_msg = redactor.scrub_untrusted_output(&v.message);
            md.push_str(&format!("- **`{:?}`**: {}\n", v.kind, safe_msg));
        }
        md.push('\n');
    }
    if let Some(seed) = &report.saved_seed {
        md.push_str("### 1-Command Local Replay\n\n```bash\n");
        if report.has_exact_disk_patch {
            md.push_str(&format!(
                "nemesis replay {seed} --exact-disk   # <1.5s deterministic repro\n"
            ));
        }
        md.push_str(&format!(
            "nemesis replay {seed}                # full end-to-end replay\n"
        ));
        md.push_str("```\n\n");

        let primary_kind = report
            .violations
            .first()
            .map(|v| format!("{:?}", v.kind))
            .unwrap_or_else(|| "unknown".to_string());
        let repro_cmd = if report.has_exact_disk_patch {
            format!("nemesis replay {seed} --exact-disk")
        } else {
            format!("nemesis replay {seed}")
        };
        let agent_ctx = serde_json::json!({
            "schema": "nemesis_agent_context_v1",
            "service": report.service_name,
            "config": config_path.display().to_string(),
            "violation_kind": primary_kind,
            "seed_path": seed,
            "has_exact_disk_patch": report.has_exact_disk_patch,
            "repro_cmd": repro_cmd,
            "verify_fix_binary_cmd": format!("nemesis verify-fix {seed} --binary <patched-binary>"),
            "verify_fix_image_cmd": format!("nemesis verify-fix {seed} --image <patched-app.tar>"),
            "full_gate_cmd": format!("nemesis gate {} --accel auto", config_path.display()),
        });
        md.push_str("<details>\n<summary>AI Agent Repair Instructions (Claude Code / Codex / Devin)</summary>\n\n```json\n");
        if let Ok(pretty) = serde_json::to_string_pretty(&agent_ctx) {
            md.push_str(&pretty);
            md.push('\n');
        }
        md.push_str("```\n\n");
        md.push_str("1. Reproduce the failure locally (`exit 0` confirms exact reproduction):\n");
        md.push_str(&format!("   `{repro_cmd}`\n"));
        md.push_str("2. Inspect the recorded fault schedule & NBD barriers:\n");
        md.push_str(&format!("   `nemesis inspect {seed}`\n"));
        md.push_str("3. Patch the bug, rebuild your binary or container tarball, and verify the fix over 100% of the anchored causal barrier window (`exit 0` = verified, `exit 2` = still buggy, `exit 3` = inconclusive, `exit 1` = harness/anti-cheat error):\n");
        md.push_str(&format!(
            "   `nemesis verify-fix {seed} --binary <patched-binary>` (or `--image <patched-app.tar>`)\n"
        ));
        md.push_str(&format!(
            "4. Run the full PR gate (`nemesis gate {} --accel auto`) and push.\n",
            config_path.display()
        ));
        md.push_str("</details>\n");
    }
    md
}

#[allow(clippy::too_many_arguments)]
pub fn render_pack_gate_markdown(
    target_name: &str,
    passed: bool,
    inconclusive_reason: Option<&str>,
    accel: &str,
    states_passed: usize,
    states_failed: usize,
    wall_ms: u64,
    violations: &[Violation],
    bug_seed: Option<&str>,
    redactor: &Redactor,
) -> String {
    let mut md = String::new();
    let safe_marker: String = target_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    md.push_str(&format!("<!-- nemesis-pr-gate:v1:{safe_marker} -->\n"));
    let status = if passed {
        "PASSED"
    } else if inconclusive_reason.is_some() && violations.is_empty() {
        "INCONCLUSIVE — Coverage/Budget Precondition Unmet"
    } else {
        "FAILED — Merge Blocked"
    };
    md.push_str(&format!("## Nemesis Gate: {status} (`{target_name}`)\n\n"));
    if let Some(reason) = inconclusive_reason {
        let safe_reason = redactor.scrub_untrusted_output(reason);
        md.push_str(&format!("> **Reason:** {safe_reason}\n\n"));
    }
    md.push_str("| Metric | Value |\n|---|---|\n");
    md.push_str(&format!("| Accelerator | `{accel}` |\n"));
    md.push_str(&format!(
        "| Crash States | `{states_passed}/{}` passed (`{states_failed}` failed) |\n",
        states_passed + states_failed
    ));
    md.push_str(&format!(
        "| Wall Time | `{:.2}s` |\n\n",
        (wall_ms as f64) / 1000.0
    ));
    if !violations.is_empty() {
        md.push_str("### Invariant Violations Caught\n\n");
        for v in violations {
            let safe_msg = redactor.scrub_untrusted_output(&v.message);
            md.push_str(&format!("- **`{:?}`**: {}\n", v.kind, safe_msg));
        }
        md.push('\n');
    }
    if let Some(seed) = bug_seed {
        md.push_str("### 1-Command Local Replay\n\n```bash\n");
        md.push_str(&format!("nemesis replay {seed} --exact-disk\n"));
        md.push_str(&format!("nemesis replay {seed}\n"));
        md.push_str("```\n");
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use nemesis_oracle::{Violation, ViolationKind};

    #[test]
    fn markdown_reports_scrub_secrets_from_violation_messages() {
        let redactor = Redactor::default();
        let viols = vec![Violation {
            kind: ViolationKind::RecoveryHealthViolation,
            message: "HTTP 500: failed with Bearer tok_live_987654 and postgres://admin:TopSecret99@db:5432/app and sk_live_abc123".into(),
        }];
        let report = HttpGateReport {
            passed: false,
            budget_exceeded: false,
            inconclusive_reason: Some("probe failed with Bearer inc_secret_777".into()),
            service_name: "demo".into(),
            accel: nemesis_vm::VmAccel::Kvm,
            live_transfers_attempted: 1,
            live_transfers_committed: 1,
            crash_states_evaluated: 1,
            crash_states_failed: 1,
            barriers_captured: 1,
            wall_ms: 100,
            violations: viols.clone(),
            failure_signature: None,
            saved_seed: None,
            has_exact_disk_patch: false,
            trial_verdict: None,
        };
        let http_md = render_http_gate_markdown(&report, Path::new("nemesis.toml"), &redactor);
        assert!(!http_md.contains("tok_live_987654"));
        assert!(!http_md.contains("TopSecret99"));
        assert!(!http_md.contains("sk_live_abc123"));
        assert!(http_md.contains("<REDACTED>"));

        let inc_report = HttpGateReport {
            budget_exceeded: true,
            violations: Vec::new(),
            ..report
        };
        let inc_md = render_http_gate_markdown(&inc_report, Path::new("nemesis.toml"), &redactor);
        assert!(!inc_md.contains("inc_secret_777"));
        assert!(inc_md.contains("<REDACTED>"));

        let pack_md = render_pack_gate_markdown(
            "demo",
            false,
            None,
            "kvm",
            0,
            1,
            100,
            &viols,
            None,
            &redactor,
        );
        assert!(!pack_md.contains("tok_live_987654"));
        assert!(!pack_md.contains("TopSecret99"));
        assert!(!pack_md.contains("sk_live_abc123"));
        assert!(pack_md.contains("<REDACTED>"));
    }

    #[test]
    fn scan_powered_init_emits_universal_byo_for_container_and_binary() {
        let tmp = crate::pack::create_private_temp_dir("dx-init-test").unwrap();
        let ctr_dir = tmp.join("ctr");
        fs::create_dir_all(&ctr_dir).unwrap();
        fs::write(
            ctr_dir.join("Dockerfile"),
            "FROM scratch\nEXPOSE 9090\nVOLUME [\"/var/lib/app\"]\n",
        )
        .unwrap();
        fs::write(
            ctr_dir.join("docker-compose.yml"),
            "services:\n  demo-ctr:\n    build: .\n  postgres:\n    image: postgres:16\n  redis:\n    image: redis:7\n  minio:\n    image: minio/minio\n",
        )
        .unwrap();
        run_init(false, false, "demo-ctr", None, None, &ctr_dir, false).unwrap();
        let ctr_toml = fs::read_to_string(ctr_dir.join("nemesis.toml")).unwrap();
        assert!(ctr_toml.contains("[workload.byo]"), "must emit BYO starter");
        assert!(ctr_toml.contains("port = 9090"), "must use Dockerfile EXPOSE");
        assert!(
            ctr_toml.contains("exec_in = \"guest\""),
            "container starter using /usr/bin/nemesis-http must default to exec_in = guest"
        );
        assert!(
            ctr_toml.contains("\"/var/lib/app\""),
            "must use Dockerfile VOLUME"
        );
        assert!(
            ctr_toml.contains("docker://postgres:16-alpine") && ctr_toml.contains("pg_isready"),
            "must emit commented postgres sidecar hint with pg_isready from docker-compose.yml"
        );
        assert!(
            ctr_toml.contains("docker://redis:7-alpine"),
            "must emit commented redis sidecar hint from docker-compose.yml"
        );
        assert!(
            ctr_toml.contains("args = [\"server\", \"/data\"]"),
            "must emit MinIO server /data args hint"
        );
        // Explicit `--port 8080` must NOT be overwritten by Dockerfile EXPOSE 9090!
        run_init(false, false, "demo-ctr", None, Some(8080), &ctr_dir, true).unwrap();
        let ctr_toml_p8080 = fs::read_to_string(ctr_dir.join("nemesis.toml")).unwrap();
        assert!(ctr_toml_p8080.contains("port = 8080"));
        assert!(run_init(false, false, "demo-ctr", None, Some(0), &ctr_dir, true).is_err());

        assert!(ctr_dir.join(".nemesis/scripts/workload.sh").is_file());
        let verify_sh = fs::read_to_string(ctr_dir.join(".nemesis/scripts/verify.sh")).unwrap();
        assert!(
            !verify_sh.contains("TODO:"),
            "verify.sh must be a runnable scaffold, not an unconditional TODO exit 1 stub"
        );
        assert!(verify_sh.contains("/usr/bin/nemesis-http"));
        assert!(verify_sh.contains("$NEMESIS_RECEIPT"));
        assert!(ctr_dir.join(".github/workflows/nemesis-gate.yml").is_file());
        assert!(
            !ctr_dir.join(".nemesis/Dockerfile").exists(),
            "must not emit hardcoded framework Dockerfiles"
        );

        let bin_dir = tmp.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        run_init(
            false,
            false,
            "demo-bin",
            Some(Path::new("./app")),
            Some(7070),
            &bin_dir,
            false,
        )
        .unwrap();
        let bin_toml = fs::read_to_string(bin_dir.join("nemesis.toml")).unwrap();
        assert!(bin_toml.contains("[workload.byo]"));
        assert!(bin_toml.contains("binary = \"./app\""));
        assert!(bin_toml.contains("port = 7070"));
        assert!(bin_dir.join(".nemesis/scripts/workload.sh").is_file());
        assert!(bin_dir.join(".nemesis/scripts/verify.sh").is_file());
        assert_eq!(sanitize_docker_tag("_My__App._1_"), "my-app-1");

        // P0-6: dangling symlink inside target repo MUST be rejected (never writes outside repo)!
        #[cfg(unix)]
        {
            let sym_dir = tmp.join("sym");
            let outside = tmp.join("outside_escape.sh");
            fs::create_dir_all(sym_dir.join(".nemesis/scripts")).unwrap();
            std::os::unix::fs::symlink(
                &outside,
                sym_dir.join(".nemesis/scripts/workload.sh"),
            )
            .unwrap();
            assert!(run_init(false, false, "demo-sym", None, None, &sym_dir, true).is_err());
            assert!(!outside.exists(), "nemesis init must never write through symlinks");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
