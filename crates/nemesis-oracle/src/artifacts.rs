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

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_safe_relative_subpath(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    let p = Path::new(raw);
    !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, std::path::Component::Normal(_) | std::path::Component::CurDir))
}

fn is_canonical_within(candidate: &Path, allowed_root: &Path) -> bool {
    let Ok(root) = std::fs::canonicalize(allowed_root) else {
        return false;
    };
    let Ok(cand) = std::fs::canonicalize(candidate) else {
        return false;
    };
    cand.starts_with(&root)
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactResolver {
    pub cache_dir: Option<PathBuf>,
    pub seed_dir: Option<PathBuf>,
    pub sidecar_overrides: BTreeMap<String, PathBuf>,
    /// When true (used by untrusted-seed consumers such as `nemesis diff`), resolution is strictly
    /// confined to canonicalized `cache_dir` and `seed_dir`, unpinned (`expected_sha256 == None`)
    /// disk images are refused when `verify_sha == true`, and mismatch errors omit computed host
    /// file SHA-256 digests so seeds cannot probe host files as a hash oracle.
    pub confined: bool,
}

impl ArtifactResolver {
    pub fn new(cache_dir: Option<PathBuf>, seed_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            seed_dir,
            sidecar_overrides: BTreeMap::new(),
            confined: false,
        }
    }

    /// Strictly confined resolver for untrusted seeds (e.g. `nemesis diff`): only allows files
    /// whose canonical path lies inside `cache_dir` or `seed_dir`, refuses unpinned disk images
    /// when `verify_sha == true`, and hides computed digests on mismatch.
    pub fn new_confined(cache_dir: Option<PathBuf>, seed_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            seed_dir,
            sidecar_overrides: BTreeMap::new(),
            confined: true,
        }
    }

    pub fn with_sidecar_overrides(mut self, overrides: BTreeMap<String, PathBuf>) -> Self {
        self.sidecar_overrides = overrides;
        self
    }

    fn is_allowed_in_confined_mode(&self, path: &Path) -> bool {
        if !self.confined {
            return true;
        }
        if let Some(cdir) = &self.cache_dir {
            if is_canonical_within(path, cdir) {
                return true;
            }
        }
        if let Some(sdir) = &self.seed_dir {
            if is_canonical_within(path, sdir) {
                return true;
            }
        }
        false
    }

    /// Resolve a tools image or OCI EROFS disk using deterministic portability fallbacks:
    /// 1. Explicit `--sidecar <name>=<path>` override
    /// 2. Direct path if it exists as a file (subject to confinement when `self.confined`)
    /// 3. Content-addressed SHA lookup inside `<cache_dir>/oci/` (and `by-sha/`)
    /// 4. Relative to `seed_dir` (`<seed_dir>/<raw>` and `<seed_dir>/<basename>`)
    /// 5. Rebased `*/.nemesis-cache/<suffix>` against `<cache_dir>` (and `~/.nemesis-cache` if unconfined)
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
        if direct.is_file() && self.is_allowed_in_confined_mode(&direct) {
            return direct;
        }

        // Content-addressed SHA lookup in cache_dir (`oci/<sha>.erofs` or `oci/by-sha/<sha>.erofs`).
        if let (Some(cdir), Some(sha)) = (&self.cache_dir, expected_sha256) {
            if is_valid_sha256_hex(sha) {
                for cand in [
                    cdir.join("oci").join(format!("{sha}.erofs")),
                    cdir.join("oci").join("by-sha").join(format!("{sha}.erofs")),
                ] {
                    if cand.is_file() && self.is_allowed_in_confined_mode(&cand) {
                        return cand;
                    }
                }
            }
        }

        // Seed-directory relative lookup (`<seed_dir>/<raw>` if relative without `..`, or `<seed_dir>/<basename>`).
        let has_parent_dir = direct
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        if let Some(sdir) = &self.seed_dir {
            if !direct.is_absolute() && !has_parent_dir {
                let joined = sdir.join(raw);
                if joined.is_file() && self.is_allowed_in_confined_mode(&joined) {
                    return joined;
                }
            }
            if !has_parent_dir {
                if let Some(fname) = direct.file_name() {
                    let by_name = sdir.join(fname);
                    if by_name.is_file() && self.is_allowed_in_confined_mode(&by_name) {
                        return by_name;
                    }
                }
            }
        }

        // Rebase any `*/.nemesis-cache/<suffix>` (even host-absolute CI runner paths!) onto configured cache_dir or HOME.
        if let Some(suffix) = strip_any_cache_prefix(raw) {
            if is_safe_relative_subpath(suffix) {
                if let Some(cdir) = &self.cache_dir {
                    let rebased = cdir.join(suffix);
                    if rebased.is_file() && self.is_allowed_in_confined_mode(&rebased) {
                        return rebased;
                    }
                }
                if !self.confined {
                    if let Ok(home) = std::env::var("HOME") {
                        let home_cache = PathBuf::from(home).join(".nemesis-cache").join(suffix);
                        if home_cache.is_file() {
                            return home_cache;
                        }
                    }
                }
            }
        }

        // Also check `<cache_dir>/packs/<basename>` or `<cache_dir>/<basename>` as a final local cache hit.
        if let (Some(cdir), Some(fname)) = (&self.cache_dir, direct.file_name()) {
            for cand in [cdir.join("packs").join(fname), cdir.join(fname)] {
                if cand.is_file() && self.is_allowed_in_confined_mode(&cand) {
                    return cand;
                }
            }
        }

        // Preserve non-absolute fallback under seed_dir for clear error messages when missing.
        if !direct.is_absolute() && !has_parent_dir {
            if let Some(sdir) = &self.seed_dir {
                return sdir.join(direct);
            }
        }
        if self.confined {
            return PathBuf::from("<confined-path-rejected>");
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
        if self.confined && verify_sha {
            let Some(exp) = expected_sha256 else {
                bail!(
                    "refusing unpinned {label} (missing expected SHA-256 in seed); re-run with --crashed-only"
                );
            };
            ensure!(
                is_valid_sha256_hex(exp),
                "invalid expected SHA-256 for {label}"
            );
        }
        let resolved = self.resolve_path(raw, expected_sha256, sidecar_name);
        if !resolved.is_file() || !self.is_allowed_in_confined_mode(&resolved) {
            let hint = if let Some(name) = sidecar_name {
                format!(
                    " (pass `--sidecar {name}=<image_or_erofs>` or set `NEMESIS_CACHE_DIR`)"
                )
            } else {
                " (set `NEMESIS_CACHE_DIR`, pass `--image`/`--binary`, or rebuild the pack)"
                    .to_string()
            };
            bail!("missing or unconfined {label} at {}{hint}", resolved.display());
        }
        let actual_sha = compute_file_sha256(&resolved)?;
        if verify_sha {
            if let Some(expected) = expected_sha256 {
                if actual_sha != expected {
                    if self.confined {
                        bail!("{label} SHA-256 mismatch (expected pinned digest does not match local file)");
                    }
                    bail!(
                        "{label} SHA-256 mismatch for {}: expected {expected}, got {actual_sha}",
                        resolved.display()
                    );
                }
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

    #[test]
    fn confined_resolver_blocks_host_escape_unpinned_and_hash_oracle() {
        let tmp = crate::engine::TempDirGuard::new("art-conf").unwrap();
        let cache = tmp.path().join("cache");
        let seed_dir = tmp.path().join("seed");
        let secret_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&seed_dir).unwrap();
        std::fs::create_dir_all(&secret_dir).unwrap();
        let outside_file = secret_dir.join("id_rsa");
        std::fs::write(&outside_file, b"top-secret-key").unwrap();
        let seed_file = seed_dir.join("app.tools.img");
        std::fs::write(&seed_file, b"legit-tools").unwrap();
        let seed_sha = compute_file_sha256(&seed_file).unwrap();

        let confined = ArtifactResolver::new_confined(Some(cache), Some(seed_dir));

        // 1. Arbitrary host path outside cache/seed is blocked even with a valid SHA!
        let outside_sha = compute_file_sha256(&outside_file).unwrap();
        let err = confined
            .resolve_and_verify(
                "erofs",
                &outside_file.display().to_string(),
                Some(&outside_sha),
                None,
                true,
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("unconfined") || format!("{err:#}").contains("missing"));

        // 2. Unpinned image (expected_sha256 = None) is refused in confined mode.
        assert!(confined
            .resolve_and_verify("tools", "app.tools.img", None, None, true)
            .is_err());

        // 3. Mismatch error NEVER leaks actual file SHA-256 (blocks SHA oracle).
        let dummy_sha = "0".repeat(64);
        let mismatch_err = confined
            .resolve_and_verify("tools", "app.tools.img", Some(&dummy_sha), None, true)
            .unwrap_err();
        assert!(!format!("{mismatch_err:#}").contains(&seed_sha));

        // 4. Legitimate confined + pinned seed-dir artifact resolves & verifies cleanly.
        let (ok_path, ok_sha) = confined
            .resolve_and_verify("tools", "app.tools.img", Some(&seed_sha), None, true)
            .unwrap();
        assert_eq!(ok_path, seed_file);
        assert_eq!(ok_sha, seed_sha);
    }
}
