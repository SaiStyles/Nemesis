//! Unified content-addressed artifact & sidecar resolver (`RC-A`).
//!
//! Eliminates host-absolute `.nemesis-cache/...` path baking in seeds and unifies resolution across
//! `engine`, `http_gate`, and `cluster` (`--sidecar name=path`, SHA-addressed cache lookup,
//! seed-relative lookup, and `*/.nemesis-cache/` rebasing).

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Streaming SHA-256 hex digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("failed to open {} for SHA-256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Normalize a disk/EROFS path before recording it into a portable `bug.seed`:
/// converts any `/abs/path/.nemesis-cache/<rest>` into `.nemesis-cache/<rest>` so seeds never
/// embed runner-specific home directories.
pub fn normalize_artifact_path_for_seed(raw: &str, cache_dir: Option<&Path>) -> String {
    if let Some(cdir) = cache_dir {
        if let Ok(rel) = Path::new(raw).strip_prefix(cdir) {
            let rel_s = rel.to_string_lossy();
            if !rel_s.is_empty() {
                return format!(".nemesis-cache/{rel_s}");
            }
        }
    }
    if let Some(suffix) = strip_any_cache_prefix(raw) {
        return format!(".nemesis-cache/{suffix}");
    }
    raw.to_string()
}

/// Extract `<rest>` from `.nemesis-cache/<rest>`, `./.nemesis-cache/<rest>`, or `/any/host/.nemesis-cache/<rest>`.
pub fn strip_any_cache_prefix(raw: &str) -> Option<&str> {
    if let Some(rest) = raw
        .strip_prefix(".nemesis-cache/")
        .or_else(|| raw.strip_prefix("./.nemesis-cache/"))
    {
        return Some(rest);
    }
    if let Some(idx) = raw.find("/.nemesis-cache/") {
        return Some(&raw[idx + "/.nemesis-cache/".len()..]);
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactResolver {
    pub cache_dir: Option<PathBuf>,
    pub seed_dir: Option<PathBuf>,
    pub sidecar_overrides: BTreeMap<String, PathBuf>,
}

impl ArtifactResolver {
    pub fn new(cache_dir: Option<PathBuf>, seed_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            seed_dir,
            sidecar_overrides: BTreeMap::new(),
        }
    }

    pub fn with_sidecar_overrides(mut self, overrides: BTreeMap<String, PathBuf>) -> Self {
        self.sidecar_overrides = overrides;
        self
    }

    /// Resolve a tools image or OCI EROFS disk using deterministic portability fallbacks:
    /// 1. Explicit `--sidecar <name>=<path>` override
    /// 2. Direct path if it exists as a file
    /// 3. Content-addressed SHA lookup inside `<cache_dir>/oci/` (and `by-sha/`)
    /// 4. Relative to `seed_dir` (`<seed_dir>/<raw>` and `<seed_dir>/<basename>`)
    /// 5. Rebased `*/.nemesis-cache/<suffix>` against `<cache_dir>` and `~/.nemesis-cache`
    pub fn resolve_path(
        &self,
        raw: &str,
        expected_sha256: Option<&str>,
        sidecar_name: Option<&str>,
    ) -> PathBuf {
        if let Some(name) = sidecar_name {
            if let Some(over) = self.sidecar_overrides.get(name) {
                return over.clone();
            }
        }

        let direct = PathBuf::from(raw);
        if direct.is_file() {
            return direct;
        }

        // Content-addressed SHA lookup in cache_dir (`oci/<sha>.erofs` or `oci/by-sha/<sha>.erofs`).
        if let (Some(cdir), Some(sha)) = (&self.cache_dir, expected_sha256) {
            for cand in [
                cdir.join("oci").join(format!("{sha}.erofs")),
                cdir.join("oci").join("by-sha").join(format!("{sha}.erofs")),
            ] {
                if cand.is_file() {
                    return cand;
                }
            }
        }

        // Seed-directory relative lookup (`<seed_dir>/<raw>` if relative, or `<seed_dir>/<basename>`).
        if let Some(sdir) = &self.seed_dir {
            if !direct.is_absolute() {
                let joined = sdir.join(raw);
                if joined.is_file() {
                    return joined;
                }
            }
            if let Some(fname) = direct.file_name() {
                let by_name = sdir.join(fname);
                if by_name.is_file() {
                    return by_name;
                }
            }
        }

        // Rebase any `*/.nemesis-cache/<suffix>` (even host-absolute CI runner paths!) onto configured cache_dir or HOME.
        if let Some(suffix) = strip_any_cache_prefix(raw) {
            if let Some(cdir) = &self.cache_dir {
                let rebased = cdir.join(suffix);
                if rebased.is_file() {
                    return rebased;
                }
            }
            if let Ok(home) = std::env::var("HOME") {
                let home_cache = PathBuf::from(home).join(".nemesis-cache").join(suffix);
                if home_cache.is_file() {
                    return home_cache;
                }
            }
        }

        // Also check `<cache_dir>/packs/<basename>` or `<cache_dir>/<basename>` as a final local cache hit.
        if let (Some(cdir), Some(fname)) = (&self.cache_dir, direct.file_name()) {
            for cand in [cdir.join("packs").join(fname), cdir.join(fname)] {
                if cand.is_file() {
                    return cand;
                }
            }
        }

        // Preserve non-absolute fallback under seed_dir for clear error messages when missing.
        if !direct.is_absolute() {
            if let Some(sdir) = &self.seed_dir {
                return sdir.join(direct);
            }
        }
        direct
    }

    /// Resolve a disk path and optionally verify its SHA-256 digest.
    pub fn resolve_and_verify(
        &self,
        label: &str,
        raw: &str,
        expected_sha256: Option<&str>,
        sidecar_name: Option<&str>,
        verify_sha: bool,
    ) -> Result<(PathBuf, String)> {
        let resolved = self.resolve_path(raw, expected_sha256, sidecar_name);
        if !resolved.is_file() {
            let hint = if let Some(name) = sidecar_name {
                format!(
                    " (pass `--sidecar {name}=<image_or_erofs>` or set `NEMESIS_CACHE_DIR`)"
                )
            } else {
                " (set `NEMESIS_CACHE_DIR`, pass `--image`/`--binary`, or rebuild the pack)"
                    .to_string()
            };
            bail!("missing {label} at {}{hint}", resolved.display());
        }
        let actual_sha = compute_file_sha256(&resolved)?;
        if verify_sha {
            if let Some(expected) = expected_sha256 {
                ensure!(
                    actual_sha == expected,
                    "{label} SHA-256 mismatch for {}: expected {expected}, got {actual_sha}",
                    resolved.display()
                );
            }
        }
        Ok((resolved, actual_sha))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_host_absolute_cache_paths_and_resolves_by_sha() {
        let tmp = crate::engine::TempDirGuard::new("nemesis-artifacts-test").unwrap();
        let cache = tmp.path().join("my-cache");
        let oci_dir = cache.join("oci");
        std::fs::create_dir_all(&oci_dir).unwrap();
        let sha = "a".repeat(64);
        let erofs_file = oci_dir.join(format!("{sha}.erofs"));
        std::fs::write(&erofs_file, b"erofs-bytes").unwrap();

        let host_abs = format!("/home/runner/work/app/.nemesis-cache/oci/{sha}.erofs");
        assert_eq!(
            normalize_artifact_path_for_seed(&host_abs, None),
            format!(".nemesis-cache/oci/{sha}.erofs")
        );

        let resolver = ArtifactResolver::new(Some(cache.clone()), None);
        // Resolves even when original host-absolute path does not exist!
        let found = resolver.resolve_path(&host_abs, Some(&sha), None);
        assert_eq!(found, erofs_file);

        // Sidecar override wins over everything.
        let custom = tmp.path().join("custom.erofs");
        std::fs::write(&custom, b"override").unwrap();
        let mut overrides = BTreeMap::new();
        overrides.insert("db".into(), custom.clone());
        let resolver2 = resolver.with_sidecar_overrides(overrides);
        assert_eq!(
            resolver2.resolve_path("/nonexistent/db.erofs", None, Some("db")),
            custom
        );
    }
}
