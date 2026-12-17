//! Developer Experience & CI Integration primitives:
//! - 64-bit ELF `PT_INTERP` static/musl vs glibc pre-flight check (<1ms, zero external deps)
//! - `nemesis doctor` environment & binary verifier
//! - `nemesis init` minimal `nemesis.toml` + `.github/workflows/nemesis-gate.yml` scaffolder
//! - GitHub Actions `$GITHUB_STEP_SUMMARY` Markdown PR report renderer

use anyhow::{bail, Context, Result};
use nemesis_oracle::{HttpGateReport, Violation};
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
        "kvm (fast ~350ms microVM boots)".to_string()
    } else {
        "tcg_icount (deterministic fallback, no /dev/kvm R/W)".to_string()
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
            Some("Run `./scripts/build-guest.sh` to build pinned rootless Alpine guest & host-tools".into())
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

pub fn run_init(
    http: bool,
    name: &str,
    binary: Option<&Path>,
    port: u16,
    out_dir: &Path,
    force: bool,
) -> Result<()> {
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

    if let Some(bin) = binary {
        if bin.is_file() {
            assert_binary_microvm_compatible(bin)?;
        }
    }

    let name_lit = serde_json::to_string(name)?;
    let toml_content = if http {
        let bin_str = binary
            .map(|p| p.display().to_string())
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

    let wf_content = r#"name: Nemesis Crash-Consistency Gate
on:
  pull_request:
  workflow_dispatch:

jobs:
  nemesis-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Nemesis Deterministic Merge Gate
        # For external repos, replace `./nemesis-action` with `<owner>/nemesis/nemesis-action@<commit-sha>`.
        uses: ./nemesis-action
        with:
          config: nemesis.toml
          accel: auto
"#;
    if !wf_path.exists() || force {
        fs::create_dir_all(&wf_dir)?;
        fs::write(&wf_path, wf_content)?;
    }

    println!("[INIT] Created {}", toml_path.display());
    println!("[INIT] Created {}", wf_path.display());
    println!("Next: run `nemesis gate {} --accel auto`", toml_path.display());
    Ok(())
}

pub fn render_http_gate_markdown(report: &HttpGateReport, config_path: &Path) -> String {
    let mut md = String::new();
    if report.passed {
        md.push_str(&format!(
            "## Nemesis Gate: PASSED (`{}`)\n\n",
            report.service_name
        ));
    } else if report.budget_exceeded && report.violations.is_empty() {
        md.push_str(&format!(
            "## Nemesis Gate: INCONCLUSIVE — Oracle Budget Exceeded (`{}`)\n\n",
            report.service_name
        ));
    } else {
        md.push_str(&format!(
            "## Nemesis Gate: FAILED — Merge Blocked (`{}`)\n\n",
            report.service_name
        ));
    }
    md.push_str("| Metric | Value |\n|---|---|\n");
    md.push_str(&format!("| Config | `{}` |\n", config_path.display()));
    md.push_str(&format!("| Accelerator | `{:?}` |\n", report.accel));
    md.push_str(&format!(
        "| Live Transfers | `{}` attempted (`{}` committed) |\n",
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
            md.push_str(&format!("- **`{:?}`**: {}\n", v.kind, v.message));
        }
        md.push('\n');
    }
    if let Some(seed) = &report.saved_seed {
        md.push_str("### 1-Command Local Replay\n\n```bash\n");
        md.push_str(&format!("nemesis replay {seed}\n"));
        md.push_str("```\n");
    }
    md
}

#[allow(clippy::too_many_arguments)]
pub fn render_pack_gate_markdown(
    target_name: &str,
    passed: bool,
    accel: &str,
    states_passed: usize,
    states_failed: usize,
    wall_ms: u64,
    violations: &[Violation],
    bug_seed: Option<&str>,
) -> String {
    let mut md = String::new();
    let status = if passed {
        "PASSED"
    } else {
        "FAILED — Merge Blocked"
    };
    md.push_str(&format!("## Nemesis Gate: {status} (`{target_name}`)\n\n"));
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
            md.push_str(&format!("- **`{:?}`**: {}\n", v.kind, v.message));
        }
        md.push('\n');
    }
    if let Some(seed) = bug_seed {
        md.push_str("### 1-Command Local Replay\n\n```bash\n");
        md.push_str(&format!("nemesis replay {seed}\n"));
        md.push_str("```\n");
    }
    md
}
