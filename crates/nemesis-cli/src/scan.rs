//! Language-agnostic, `<200ms`, hard `<= 2048 B` static Persistence Surface Scanner (`nemesis scan --json`).
//!
//! Zero framework lists, zero external crates, zero `.env` value reads (key names only), and
//! deterministic progressive shedding so coding agents and `nemesis init` always receive a bounded,
//! high-signal manifest in a single cheap tool call.

use anyhow::{bail, Result};
use nemesis_oracle::Redactor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Hard maximum serialized JSON byte budget for `nemesis scan --json`.
pub const MAX_SCAN_JSON_BYTES: usize = 2048;

const MAX_FILE_READ_BYTES: u64 = 256 * 1024;
const SOFT_WALK_BUDGET: Duration = Duration::from_millis(150);
const MAX_SCAN_DEPTH: usize = 10;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".nemesis-cache",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".cache",
    ".mypy_cache",
    ".pytest_cache",
    "coverage",
    "nemesis-gate-out",
];

const MANIFEST_NAMES: &[&str] = &[
    "Cargo.toml",
    "go.mod",
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "Gemfile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "mix.exs",
    "CMakeLists.txt",
    "Makefile",
    "flake.nix",
    "deno.json",
    "deno.jsonc",
    "composer.json",
    "nemesis.toml",
];

const STORAGE_KEYWORDS: &[&str] = &[
    "sqlite",
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "redis",
    "valkey",
    "rocksdb",
    "leveldb",
    "lmdb",
    "redb",
    "sled",
    "pebble",
    "badger",
    "bbolt",
    "duckdb",
    "mongodb",
    "clickhouse",
    "qdrant",
    "etcd",
    "raft",
    "wal",
    "mmap",
    "o_direct",
    "fsync",
    "fdatasync",
    "minio",
    "s3",
];

const SYNC_TOKENS: &[(&str, &str)] = &[
    ("fdatasync", "fdatasync"),
    ("fsync", "fsync"),
    ("sync_all", "sync_all"),
    ("sync_data", "sync_data"),
    ("fsyncSync", "fsyncSync"),
    ("PRAGMA synchronous", "PRAGMA synchronous"),
    ("PRAGMA journal_mode", "PRAGMA journal_mode"),
    ("Durability::", "Durability"),
    ("O_SYNC", "O_SYNC"),
    ("O_DSYNC", "O_DSYNC"),
    ("fallocate", "fallocate"),
    ("ftruncate", "ftruncate"),
    ("set_len(", "set_len"),
    ("msync(", "msync"),
    (".persist(", "persist"),
    ("os.replace(", "os.replace"),
    ("os.Rename(", "os.Rename"),
    ("fs::rename(", "fs::rename"),
];

const API_MARKERS: &[&str] = &[
    "@app.",
    "@router.",
    "http.Handle",
    "Router::new",
    ".route(",
    "app.post(",
    "app.get(",
    "app.put(",
    "app.delete(",
    "fastify.",
    "gin.Default",
    "echo.New",
    "rpc ",
    "service ",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedContainer {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceSurfaceManifest {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ScannedContainer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migrations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_sites: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_hints: Vec<String>,
    pub truncated: bool,
    pub wall_ms: u64,
}

/// Scan `root` statically and deterministically into a `<= 2048 B` [`PersistenceSurfaceManifest`].
pub fn scan_repo(root: &Path) -> Result<PersistenceSurfaceManifest> {
    if !root.is_dir() {
        bail!("scan target is not a directory: {}", root.display());
    }
    let start = Instant::now();
    let deadline = start + SOFT_WALK_BUDGET;
    let redactor = Redactor::new();

    let mut manifests = BTreeSet::new();
    let mut containers: Vec<ScannedContainer> = Vec::new();
    let mut compose_services = BTreeSet::new();
    let mut entrypoints = BTreeSet::new();
    let mut migrations = BTreeSet::new();
    let mut storage_signals = BTreeSet::new();
    let mut sync_sites = BTreeSet::new();
    let mut api_files = BTreeSet::new();
    let mut external_hints = BTreeSet::new();
    let mut truncated = false;

    // Iterative sorted DFS stack: `(abs_path, rel_path, depth)`
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    let mut files_inspected = 0usize;

    while let Some((dir, rel_dir, depth)) = stack.pop() {
        if Instant::now() >= deadline {
            truncated = true;
            break;
        }
        if depth > MAX_SCAN_DEPTH {
            truncated = true;
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());

        let mut subdirs: Vec<(PathBuf, String, usize)> = Vec::new();
        for entry in entries {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let rel = if rel_dir.is_empty() {
                name.to_string()
            } else {
                format!("{rel_dir}/{name}")
            };

            if ft.is_dir() {
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
                if is_migration_dir(name) {
                    migrations.insert(format!("{rel}/"));
                }
                subdirs.push((p, rel, depth + 1));
                continue;
            }
            if !ft.is_file() {
                continue;
            }

            let lower = name.to_ascii_lowercase();
            // Never read secret `.env` files! Only inspect `.env.example` / `.env.sample` / `.env.template` key names.
            if lower == ".env" || (lower.starts_with(".env.") && !is_env_template(&lower)) {
                continue;
            }

            if depth <= 2 && MANIFEST_NAMES.contains(&name) {
                manifests.insert(rel.clone());
            }
            if is_entrypoint_file(&rel, name, depth) {
                entrypoints.insert(rel.clone());
            }
            if is_migration_file(&rel, &lower) {
                migrations.insert(rel.clone());
            }

            if meta.len() == 0 || meta.len() > MAX_FILE_READ_BYTES {
                continue;
            }
            if files_inspected >= 1500 {
                truncated = true;
                break;
            }

            let is_dockerfile =
                lower == "dockerfile" || lower.starts_with("dockerfile.") || lower == "containerfile";
            let is_compose = (lower.starts_with("docker-compose") || lower.starts_with("compose"))
                && (lower.ends_with(".yml") || lower.ends_with(".yaml"));
            let is_env_tpl = is_env_template(&lower);
            let is_manifest = MANIFEST_NAMES.contains(&name);
            let is_code = is_text_source_ext(&lower);

            if !(is_dockerfile || is_compose || is_env_tpl || is_manifest || is_code) {
                continue;
            }

            files_inspected += 1;
            let Some(text) = read_small_text_file(&p) else {
                continue;
            };

            if is_dockerfile {
                containers.push(parse_dockerfile(&rel, &text, &redactor));
            }
            if is_compose {
                parse_compose_services(&text, &mut compose_services, &mut external_hints);
            }
            if is_env_tpl {
                extract_env_template_keys(&text, &mut external_hints);
            }
            if is_manifest || is_code {
                scan_text_signals(
                    &rel,
                    &text,
                    is_code,
                    &mut storage_signals,
                    &mut sync_sites,
                    &mut api_files,
                    &mut external_hints,
                );
            }
        }

        // Push subdirectories in reverse sorted order so DFS pops in lexicographic order.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    // Prefer root `Dockerfile`, then shallowest path, then lexicographical order.
    containers.sort_by(|a, b| {
        (a.path != "Dockerfile", a.path.matches('/').count(), &a.path).cmp(&(
            b.path != "Dockerfile",
            b.path.matches('/').count(),
            &b.path,
        ))
    });
    let mut manifest = PersistenceSurfaceManifest {
        schema: "nemesis_scan_v1".to_string(),
        manifests: manifests.into_iter().collect(),
        containers,
        compose_services: compose_services.into_iter().collect(),
        entrypoints: entrypoints.into_iter().collect(),
        migrations: migrations.into_iter().collect(),
        storage_signals: storage_signals.into_iter().collect(),
        sync_sites: sync_sites.into_iter().collect(),
        api_files: api_files.into_iter().collect(),
        external_hints: external_hints.into_iter().collect(),
        truncated,
        wall_ms: start.elapsed().as_millis() as u64,
    };

    enforce_json_byte_budget(&mut manifest)?;
    Ok(manifest)
}

fn is_env_template(lower: &str) -> bool {
    matches!(
        lower,
        ".env.example" | ".env.sample" | ".env.template" | "env.example"
    )
}

fn is_migration_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "migrations" | "alembic" | "prisma" | "migrate"
    )
}

fn is_migration_file(rel: &str, lower: &str) -> bool {
    lower.ends_with(".sql")
        && (rel.contains("migration") || rel.contains("schema") || rel.contains("sql/"))
}

fn is_entrypoint_file(rel: &str, name: &str, depth: usize) -> bool {
    if depth > 3 {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("");
    matches!(stem, "main" | "server" | "app" | "index" | "cli")
        && is_text_source_ext(&name.to_ascii_lowercase())
        && !rel.contains("test")
}

fn is_text_source_ext(lower: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs", ".go", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".c", ".cc", ".cpp", ".h",
        ".hpp", ".java", ".kt", ".rb", ".ex", ".exs", ".zig", ".cs", ".php", ".sh", ".proto",
        ".toml", ".json", ".yaml", ".yml",
    ];
    EXTS.iter().any(|e| lower.ends_with(e))
}

fn read_small_text_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_FILE_READ_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let probe = &buf[..buf.len().min(512)];
    if probe.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_dockerfile(rel: &str, text: &str, redactor: &Redactor) -> ScannedContainer {
    let mut from = Vec::new();
    let mut expose = Vec::new();
    let mut volumes = Vec::new();
    let mut cmd: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(instr) = parts.next() else { continue };
        let rest = parts.next().unwrap_or("").trim();
        if rest.is_empty() {
            continue;
        }
        match instr.to_ascii_uppercase().as_str() {
            "FROM" => {
                // Skip `--platform=...` flags and take image token.
                let img = rest
                    .split_whitespace()
                    .find(|t| !t.starts_with("--"))
                    .unwrap_or("");
                if !img.is_empty() && !from.iter().any(|x| x == img) {
                    from.push(redactor.scrub_text(img));
                }
            }
            "EXPOSE" => {
                for tok in rest.split_whitespace() {
                    let port_part = tok.split('/').next().unwrap_or(tok);
                    if let Ok(p) = port_part.parse::<u16>() {
                        if p > 0 && !expose.contains(&p) {
                            expose.push(p);
                        }
                    }
                }
            }
            "VOLUME" => {
                let cleaned = rest.trim_matches(&['[', ']'][..]);
                for tok in cleaned.split([',', ' ']) {
                    let v = tok.trim().trim_matches('"').trim_matches('\'');
                    if v.starts_with('/') && !volumes.iter().any(|x| x == v) {
                        volumes.push(v.to_string());
                    }
                }
            }
            "CMD" | "ENTRYPOINT" => {
                // Emit ONLY the executable token (`argv[0]`) — NEVER CLI argument values
                // (prevents leaking `--requirepass X`, `--password X`, `-pPW`, `-u user:pw`)!
                if let Some(exec_tok) = extract_dockerfile_cmd_executable(rest) {
                    let scrubbed = redactor.scrub_text(&exec_tok);
                    cmd = Some(cap_utf8_bytes(&scrubbed, 80));
                }
            }
            _ => {}
        }
    }

    ScannedContainer {
        path: rel.to_string(),
        from,
        expose,
        volumes,
        cmd,
    }
}

fn cap_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let keep = max_bytes.saturating_sub(3);
    let mut end = keep.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Extract ONLY the executable token (`argv[0]`) from a Dockerfile `CMD` / `ENTRYPOINT` directive,
/// stripping JSON array brackets and dropping all subsequent arguments so inline secrets never leak.
fn extract_dockerfile_cmd_executable(rest: &str) -> Option<String> {
    let trimmed = rest.trim();
    if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(trimmed) {
            let first = arr.into_iter().next()?.trim().to_string();
            return if first.is_empty() { None } else { Some(first) };
        }
        let inner = trimmed.trim_start_matches('[').trim_end_matches(']');
        let first = inner
            .split(',')
            .next()?
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim();
        return if first.is_empty() {
            None
        } else {
            Some(first.to_string())
        };
    }
    let first = trimmed
        .split_whitespace()
        .next()?
        .trim_matches('"')
        .trim_matches('\'');
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > hb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric();
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_word(hb[abs - 1]);
        let right_idx = abs + wb.len();
        let right_ok = right_idx == hb.len() || !is_word(hb[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn parse_compose_services(
    text: &str,
    services: &mut BTreeSet<String>,
    external_hints: &mut BTreeSet<String>,
) {
    let mut in_services = false;
    let mut service_indent: Option<usize> = None;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 {
            in_services = trimmed == "services:";
            service_indent = None;
            continue;
        }
        if in_services {
            if let Some(si) = service_indent {
                if indent == si {
                    if let Some(key) = trimmed.strip_suffix(':') {
                        let k = key.trim();
                        if !k.is_empty() && !k.contains(' ') {
                            services.insert(k.to_string());
                        }
                    }
                }
            } else if let Some(key) = trimmed.strip_suffix(':') {
                let k = key.trim();
                if !k.is_empty() && !k.contains(' ') {
                    service_indent = Some(indent);
                    services.insert(k.to_string());
                }
            }
        }
        extract_env_hint_names_from_line(trimmed, external_hints);
    }
}

fn extract_env_template_keys(text: &str, hints: &mut BTreeSet<String>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cleaned = line.strip_prefix("export ").unwrap_or(line);
        if let Some((k, _)) = cleaned.split_once('=') {
            let key = k.trim();
            if is_interesting_env_key(key) {
                hints.insert(key.to_string());
            }
        }
    }
}

fn extract_env_hint_names_from_line(line: &str, hints: &mut BTreeSet<String>) {
    // Extract uppercase IDENT_NAME tokens that look like external/DB endpoint env keys (never values!).
    for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if tok.len() >= 6 && tok.len() <= 48 && is_interesting_env_key(tok) {
            hints.insert(tok.to_string());
        }
    }
}

fn is_interesting_env_key(k: &str) -> bool {
    if k.is_empty()
        || !k
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    k == "DATABASE_URL"
        || k == "REDIS_URL"
        || k == "PGDATA"
        || k.ends_with("_URL")
        || k.ends_with("_ENDPOINT")
        || k.ends_with("_API_KEY")
        || k.starts_with("STRIPE_")
        || k.starts_with("OPENAI_")
        || k.starts_with("ANTHROPIC_")
        || k.starts_with("POSTGRES_")
        || k.starts_with("WEBHOOK_")
}

fn scan_text_signals(
    rel: &str,
    text: &str,
    is_code: bool,
    storage_signals: &mut BTreeSet<String>,
    sync_sites: &mut BTreeSet<String>,
    api_files: &mut BTreeSet<String>,
    external_hints: &mut BTreeSet<String>,
) {
    let lower_all = text.to_ascii_lowercase();
    for kw in STORAGE_KEYWORDS {
        if contains_ascii_word(&lower_all, kw) {
            storage_signals.insert((*kw).to_string());
        }
    }
    if !is_code {
        return;
    }
    let mut found_api = false;
    let mut sync_for_file = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if !found_api && API_MARKERS.iter().any(|m| line.contains(m)) {
            api_files.insert(rel.to_string());
            found_api = true;
        }
        if sync_for_file < 3 && sync_sites.len() < 48 {
            for &(needle, label) in SYNC_TOKENS {
                if line.contains(needle) {
                    sync_sites.insert(format!("{rel}:{}:{label}", idx + 1));
                    sync_for_file += 1;
                    break;
                }
            }
        }
        if external_hints.len() < 32 {
            extract_env_hint_names_from_line(line, external_hints);
        }
    }
}

/// Deterministically shed lower-priority entries until compact JSON strictly fits `<= 2048 B`.
fn enforce_json_byte_budget(m: &mut PersistenceSurfaceManifest) -> Result<()> {
    // Initial conservative caps before exact byte loop so serialization stays tiny.
    let cap_vec = |v: &mut Vec<String>, max: usize, trunc: &mut bool| {
        if v.len() > max {
            v.truncate(max);
            *trunc = true;
        }
    };
    cap_vec(&mut m.sync_sites, 20, &mut m.truncated);
    cap_vec(&mut m.api_files, 12, &mut m.truncated);
    cap_vec(&mut m.migrations, 8, &mut m.truncated);
    cap_vec(&mut m.entrypoints, 8, &mut m.truncated);
    cap_vec(&mut m.external_hints, 12, &mut m.truncated);
    cap_vec(&mut m.storage_signals, 16, &mut m.truncated);
    cap_vec(&mut m.compose_services, 8, &mut m.truncated);
    cap_vec(&mut m.manifests, 12, &mut m.truncated);
    if m.containers.len() > 4 {
        m.containers.truncate(4);
        m.truncated = true;
    }

    while serde_json::to_string(m)?.len() > MAX_SCAN_JSON_BYTES {
        m.truncated = true;
        if m.sync_sites.len() > 4 {
            m.sync_sites.pop();
        } else if m.api_files.len() > 3 {
            m.api_files.pop();
        } else if m.external_hints.len() > 4 {
            m.external_hints.pop();
        } else if m.migrations.len() > 2 {
            m.migrations.pop();
        } else if m.entrypoints.len() > 2 {
            m.entrypoints.pop();
        } else if m.storage_signals.len() > 6 {
            m.storage_signals.pop();
        } else if m.containers.iter().any(|c| c.cmd.is_some()) {
            for c in &mut m.containers {
                c.cmd = None;
            }
        } else if m.containers.len() > 1 {
            m.containers.pop();
        } else if !m.sync_sites.is_empty() {
            m.sync_sites.pop();
        } else if !m.api_files.is_empty() {
            m.api_files.pop();
        } else if !m.migrations.is_empty() {
            m.migrations.pop();
        } else if !m.external_hints.is_empty() {
            m.external_hints.pop();
        } else if !m.entrypoints.is_empty() {
            m.entrypoints.pop();
        } else if !m.storage_signals.is_empty() {
            m.storage_signals.pop();
        } else if !m.compose_services.is_empty() {
            m.compose_services.pop();
        } else if !m.manifests.is_empty() {
            m.manifests.pop();
        } else if !m.containers.is_empty() {
            m.containers.pop();
        } else {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::create_private_temp_dir;

    #[test]
    fn scan_repo_extracts_surface_never_reads_dotenv_and_enforces_2048b_cap() -> Result<()> {
        let dir = create_private_temp_dir("scan-test")?;
        fs::write(
            dir.join("Dockerfile"),
            "FROM python:3.12-slim\nEXPOSE 9090\nVOLUME [\"/var/lib/mydb\"]\nCMD [\"python3\", \"server.py\"]\n",
        )?;
        fs::write(
            dir.join("docker-compose.yml"),
            "services:\n  api:\n    image: app\n  postgres:\n    image: postgres:18\n",
        )?;
        fs::write(
            dir.join(".env"),
            "STRIPE_API_KEY=sk_live_SUPERSECRET_MUST_NOT_APPEAR\nDATABASE_URL=postgres://user:pass@db/app\n",
        )?;
        fs::write(
            dir.join(".env.example"),
            "STRIPE_API_KEY=placeholder\nOPENAI_API_KEY=placeholder\n",
        )?;
        fs::create_dir_all(dir.join("src"))?;
        fs::write(
            dir.join("src/server.py"),
            "import os, sqlite3\n@app.post('/orders')\ndef create():\n  os.fsync(1)\n",
        )?;
        // Also populate 120 noisy files to force progressive shedding <= 2048 B.
        fs::create_dir_all(dir.join("src/extra"))?;
        for i in 0..120 {
            fs::write(
                dir.join(format!("src/extra/mod_{i:03}_very_long_filename_here.rs")),
                format!("// sqlite rocksdb\nfn f_{i}() {{ file.sync_all(); fs::rename(a, b); }}\n"),
            )?;
        }

        let m = scan_repo(&dir)?;
        let _ = fs::remove_dir_all(&dir);

        let json = serde_json::to_string(&m)?;
        assert!(
            json.len() <= MAX_SCAN_JSON_BYTES,
            "scan JSON exceeded 2048B: {} bytes",
            json.len()
        );
        assert!(m.truncated);
        assert!(!json.contains("SUPERSECRET_MUST_NOT_APPEAR"));
        assert!(!json.contains("user:pass"));
        assert_eq!(m.containers.len(), 1);
        assert_eq!(m.containers[0].expose, vec![9090]);
        assert_eq!(m.containers[0].volumes, vec!["/var/lib/mydb"]);
        assert!(m.compose_services.contains(&"postgres".to_string()));
        assert!(m.storage_signals.contains(&"sqlite".to_string()));
        assert!(m.external_hints.contains(&"STRIPE_API_KEY".to_string()));
        Ok(())
    }

    #[test]
    fn scan_handles_non_ascii_cmd_strips_secret_args_prefers_root_dockerfile_and_word_bounds()
    -> Result<()> {
        let dir = create_private_temp_dir("scan-audit-test")?;
        fs::create_dir_all(dir.join(".devcontainer"))?;
        fs::write(
            dir.join(".devcontainer/Dockerfile"),
            "FROM alpine:3.20\nEXPOSE 1111\n",
        )?;
        fs::write(
            dir.join("Dockerfile"),
            "FROM redis:7\nEXPOSE 6379\nCMD [\"redis-server\", \"--requirepass\", \"TopSecretPass99\", \"🚀🔥\", \"--appendonly\", \"yes\"]\n",
        )?;
        fs::write(
            dir.join("notes.rs"),
            "// draft walking talking (neither consensus nor log engine)\n",
        )?;

        let m = scan_repo(&dir)?;
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(m.containers[0].path, "Dockerfile");
        assert_eq!(m.containers[0].cmd.as_deref(), Some("redis-server"));
        let json = serde_json::to_string(&m)?;
        assert!(!json.contains("TopSecretPass99"));
        assert!(!m.storage_signals.contains(&"raft".to_string()));
        assert!(!m.storage_signals.contains(&"wal".to_string()));
        Ok(())
    }
}
