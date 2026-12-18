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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedStack {
    ExistingDockerfile,
    Python,
    Node,
    Rust,
    Go,
    GenericPack,
}

fn detect_project_stack(dir: &Path) -> DetectedStack {
    if dir.join("Dockerfile").is_file() {
        DetectedStack::ExistingDockerfile
    } else if dir.join("pyproject.toml").is_file() || dir.join("requirements.txt").is_file() {
        DetectedStack::Python
    } else if dir.join("package.json").is_file() {
        DetectedStack::Node
    } else if dir.join("Cargo.toml").is_file() {
        DetectedStack::Rust
    } else if dir.join("go.mod").is_file() {
        DetectedStack::Go
    } else {
        DetectedStack::GenericPack
    }
}

fn sanitize_docker_tag(name: &str) -> String {
    let cleaned: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() {
        "nemesis-app".to_string()
    } else {
        trimmed.to_string()
    }
}

fn ensure_dockerignore_entries(out_dir: &Path) -> Result<bool> {
    let path = out_dir.join(".dockerignore");
    let entries = [
        ".nemesis-app.tar",
        ".nemesis-cache",
        "nemesis-gate-out",
        ".git",
    ];
    let existing = if path.is_file() {
        fs::read_to_string(&path)?
    } else {
        String::new()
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
    fs::write(&path, updated)?;
    Ok(true)
}

const NEMESIS_ACTION_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));

fn is_safe_bin_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn detect_rust_binary_name(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("Cargo.toml")).ok()?;
    let doc: toml::Value = toml::from_str(&raw).ok()?;
    if let Some(bins) = doc.get("bin").and_then(|v| v.as_array()) {
        for b in bins {
            if let Some(n) = b.get("name").and_then(|v| v.as_str()) {
                if is_safe_bin_name(n) {
                    return Some(n.to_string());
                }
            }
        }
    }
    if let Some(n) = doc
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
    {
        if is_safe_bin_name(n) {
            return Some(n.to_string());
        }
    }
    None
}

fn detect_go_binary_name(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("go.mod")).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("module ") {
            let mod_path = rest.split_whitespace().next()?.trim_matches('"');
            let mut segs = mod_path.split('/').filter(|s| !s.is_empty()).rev();
            let last = segs.next()?;
            // Skip semantic major-version suffix like `/v2`, `/v3` to get the real binary name.
            let candidate = if last.starts_with('v')
                && last.len() >= 2
                && last[1..].bytes().all(|b| b.is_ascii_digit())
            {
                segs.next().unwrap_or(last)
            } else {
                last
            };
            if is_safe_bin_name(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    None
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

#[allow(clippy::too_many_arguments)]
pub fn run_init(
    http: bool,
    container: bool,
    name: &str,
    binary: Option<&Path>,
    port: u16,
    out_dir: &Path,
    force: bool,
) -> Result<()> {
    if http && container {
        bail!("--http and --container are mutually exclusive on `nemesis init`");
    }
    crate::pack::validate_target_name(name)?;
    fs::create_dir_all(out_dir)?;
    let toml_path = out_dir.join("nemesis.toml");
    let wf_dir = out_dir.join(".github/workflows");
    let wf_path = wf_dir.join("nemesis-gate.yml");

    if toml_path.exists() && !force {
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

    let detected = if container {
        if out_dir.join("Dockerfile").is_file() {
            DetectedStack::ExistingDockerfile
        } else if out_dir.join("package.json").is_file() {
            DetectedStack::Node
        } else {
            DetectedStack::Python
        }
    } else if !http && binary.is_none() {
        detect_project_stack(out_dir)
    } else {
        DetectedStack::GenericPack
    };

    let inferred_bin_name = match detected {
        DetectedStack::Rust => detect_rust_binary_name(out_dir),
        DetectedStack::Go => detect_go_binary_name(out_dir),
        _ => None,
    };
    let effective_name = if name == "my-backend" {
        inferred_bin_name.as_deref().unwrap_or(name)
    } else {
        name
    };
    crate::pack::validate_target_name(effective_name)?;
    let name_lit = serde_json::to_string(effective_name)?;
    let docker_tag = sanitize_docker_tag(effective_name);

    let use_container = container
        || (!http
            && binary.is_none()
            && matches!(
                detected,
                DetectedStack::ExistingDockerfile | DetectedStack::Python | DetectedStack::Node
            ));

    let mut generated_dockerfile: Option<std::path::PathBuf> = None;
    let mut updated_dockerignore = false;
    let df_arg = if detected == DetectedStack::ExistingDockerfile {
        String::new()
    } else {
        " -f .nemesis/Dockerfile".to_string()
    };
    let toml_content = if use_container {
        if detected != DetectedStack::ExistingDockerfile {
            let nem_dir = out_dir.join(".nemesis");
            fs::create_dir_all(&nem_dir)?;
            let df_path = nem_dir.join("Dockerfile");
            if !df_path.exists() || force {
                let df_body = match detected {
                    DetectedStack::Node => format!(
                        "FROM node:22-alpine\n\
                         WORKDIR /app\n\
                         COPY package*.json ./\n\
                         RUN npm ci --omit=dev || npm install --omit=dev\n\
                         COPY . .\n\
                         VOLUME [\"/app/data\"]\n\
                         EXPOSE {port}\n\
                         CMD [\"node\", \"server.js\"]\n"
                    ),
                    _ => format!(
                        "FROM python:3.12-slim\n\
                         WORKDIR /app\n\
                         COPY . .\n\
                         RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; fi\n\
                         VOLUME [\"/app/data\"]\n\
                         EXPOSE {port}\n\
                         CMD [\"python3\", \"app.py\"]\n"
                    ),
                };
                fs::write(&df_path, df_body)?;
                generated_dockerfile = Some(df_path);
            }
        }
        updated_dockerignore = ensure_dockerignore_entries(out_dir)?;
        format!(
            r#"# Nemesis Rootless Container Crash-Consistency PR Merge Gate (<5 min setup, zero SDKs)
# Build & test locally (zero sudo, zero Docker daemon needed inside Nemesis):
#   docker build --platform linux/amd64{df_arg} -t {docker_tag}:nemesis .
#   docker save {docker_tag}:nemesis -o .nemesis-app.tar
#   nemesis gate nemesis.toml --accel auto
# Tip: Or stream without saving a .tar: `docker save {docker_tag}:nemesis | nemesis oci-import - --name {docker_tag}` and set `image = "oci:{docker_tag}"`.

[service]
name = {name_lit}
image = ".nemesis-app.tar"
port = {port}
health = "GET /healthz"
data_mounts = ["/app/data"]
# memory_mb = 512  # Auto-sized when omitted: 512 MiB single container, 1024 MiB with DB sidecar

# Optional: uncomment to run a real Postgres 18 sidecar inside the same microVM pod:
# [[service.sidecars]]
# name = "postgres"
# image = "oci:postgres18"
# env = {{ POSTGRES_PASSWORD = "dev", POSTGRES_HOST_AUTH_METHOD = "trust" }}
# args = ["postgres", "-c", "shared_buffers=32MB", "-c", "max_wal_size=32MB", "-c", "wal_init_zero=off", "-c", "wal_recycle=off", "-c", "dynamic_shared_memory_type=mmap"]
# ready_cmd = ["pg_isready", "-U", "postgres", "-h", "127.0.0.1", "-p", "5432"]

[workload]
ops = 8

[workload.webhook]
mutate = "POST /v1/webhooks"
idempotency_header = "Idempotency-Key"
body = '{{"event_id":"{{{{event_id}}}}","seq":{{{{seq}}}}}}'
list = "GET /v1/events"
match_field = "event_id"
check_fields = ["seq"]

[faults]
power_cut = true
network_chaos = true
torn_4k = true
enospc = false
branches_per_barrier = 2

[oracle]
# Optional: uncomment if your container writes SQLite under /app/data/
# sqlite_integrity_check = "/app/data/events.db"
"#
        )
    } else if http {
        let bin_str = normalized_binary
            .clone()
            .unwrap_or_else(|| "./target/x86_64-unknown-linux-musl/release/app".to_string());
        let bin_lit = serde_json::to_string(&bin_str)?;
        format!(
            r#"# Nemesis Zero-Adapter HTTP Backend PR Merge Gate (<5 min setup, zero SDKs)
[service]
name = {name_lit}
binary = {bin_lit}
args = ["--addr", "0.0.0.0:{port}", "--db", "/mnt/data/app.db"]
port = {port}
health = "GET /healthz"
memory_mb = 256

[workload]
ops = 10
accounts = ["acct_alice", "acct_bob", "acct_carol", "acct_dave"]
initial_balance = 10000

[workload.http]
seed = "POST /v1/accounts"
transfer = "POST /v1/transfers"
transfer_body = '{{"from":"{{{{from}}}}","to":"{{{{to}}}}","amount":{{{{amount}}}}}}'
idempotency_header = "Idempotency-Key"
balances = "GET /v1/accounts"
transfer_lookup = "GET /v1/transfers/{{{{idempotency_key}}}}"

[faults]
power_cut = true
network_chaos = true
torn_4k = true
branches_per_barrier = 2

[oracle]
# Optional: uncomment if your HTTP backend stores state in SQLite under /mnt/data/
# sqlite_integrity_check = "/mnt/data/app.db"
"#
        )
    } else if matches!(detected, DetectedStack::Rust | DetectedStack::Go) {
        let bin_name = inferred_bin_name.as_deref().unwrap_or(effective_name);
        let default_bin = if detected == DetectedStack::Go {
            format!("./{bin_name}")
        } else {
            format!("./target/x86_64-unknown-linux-musl/release/{bin_name}")
        };
        let bin_lit = serde_json::to_string(&default_bin)?;
        format!(
            r#"# Nemesis Zero-Adapter Static Binary Crash-Consistency PR Gate ({detected:?} detected)
[service]
name = {name_lit}
binary = {bin_lit}
args = ["--addr", "0.0.0.0:{port}", "--data-dir", "/mnt/data"]
port = {port}
health = "GET /healthz"
memory_mb = 256

[workload]
ops = 8

[workload.webhook]
mutate = "POST /v1/webhooks"
idempotency_header = "Idempotency-Key"
body = '{{"event_id":"{{{{event_id}}}}","seq":{{{{seq}}}}}}'
list = "GET /v1/events"
match_field = "event_id"
check_fields = ["seq"]

[faults]
power_cut = true
network_chaos = true
torn_4k = true
branches_per_barrier = 2
"#
        )
    } else {
        format!(
            r#"# Nemesis GenericPack Crash-Consistency PR Merge Gate
[target]
name = {name_lit}
pack_dir = "pack"
adapter = "bin/nemesis-adapter"
config_json = '{{}}'
mix_deletes = false
memory_mb = 256

[workload]
ops = 8
value_bytes = 512
workload_seed = 1
trigger_writeback = true

[sweep]
base_seed = 4000
branches_per_barrier = 3
torn_4k = true
nested_crash = false
"#
        )
    };

    fs::write(&toml_path, toml_content)?;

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
          docker build --platform linux/amd64{df_arg} -t {docker_tag}:nemesis .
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
    } else if detected == DetectedStack::Rust {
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
      - name: Build static musl binary (x86_64-unknown-linux-musl)
        run: |
          sudo apt-get update && sudo apt-get install -y musl-tools
          rustup target add x86_64-unknown-linux-musl
          cargo build --release --target x86_64-unknown-linux-musl
      - name: Run Nemesis Deterministic Merge Gate
        uses: SaiStyles/Nemesis/nemesis-action@{NEMESIS_ACTION_TAG}
        with:
          config: nemesis.toml
          accel: auto
          version: "{NEMESIS_ACTION_TAG}"
          comment: "true"
"#
        )
    } else if detected == DetectedStack::Go {
        let bin_name = inferred_bin_name.as_deref().unwrap_or(effective_name);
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
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - name: Build static Go binary (linux/amd64)
        run: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ./{bin_name} .
      - name: Run Nemesis Deterministic Merge Gate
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
      - name: Run Nemesis Deterministic Merge Gate
        uses: SaiStyles/Nemesis/nemesis-action@{NEMESIS_ACTION_TAG}
        with:
          config: nemesis.toml
          accel: auto
          version: "{NEMESIS_ACTION_TAG}"
          comment: "true"
"#
        )
    };
    if !wf_path.exists() || force {
        fs::create_dir_all(&wf_dir)?;
        fs::write(&wf_path, wf_content)?;
    }

    println!("[INIT] Detected stack: {detected:?}");
    println!("[INIT] Created {}", toml_path.display());
    if let Some(df) = generated_dockerfile {
        println!("[INIT] Created {}", df.display());
    }
    if updated_dockerignore {
        println!("[INIT] Updated {}", out_dir.join(".dockerignore").display());
    }
    println!("[INIT] Created {}", wf_path.display());
    if use_container {
        println!(
            "Next:\n  docker build --platform linux/amd64{df_arg} -t {docker_tag}:nemesis .\n  docker save {docker_tag}:nemesis -o .nemesis-app.tar\n  # Or stream without a temp tar: docker save {docker_tag}:nemesis | nemesis oci-import - --name {docker_tag}\n  nemesis gate {} --accel auto",
            toml_path.display()
        );
    } else if detected == DetectedStack::Rust {
        println!(
            "Next:\n  rustup target add x86_64-unknown-linux-musl\n  cargo build --release --target x86_64-unknown-linux-musl\n  nemesis gate {} --accel auto",
            toml_path.display()
        );
    } else if detected == DetectedStack::Go {
        let bin_name = inferred_bin_name.as_deref().unwrap_or(effective_name);
        println!(
            "Next:\n  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ./{bin_name} .\n  nemesis gate {} --accel auto",
            toml_path.display()
        );
    } else {
        println!("Next: build your Linux x86_64 static/musl binary, then run `nemesis gate {} --accel auto`", toml_path.display());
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
}
