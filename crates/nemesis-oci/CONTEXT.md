# nemesis-oci Contract

## Responsibility
100% rootless host-side OCI Distribution v2 puller (`pull.rs`) and OCI/Docker tarball -> deterministic read-only EROFS converter:
- `pull.rs`: Rootlessly pulls public `linux/amd64` OCI/Docker images via `curl` (`nemesis oci-import --pull <ref>` and `image = "docker://..."`) with zero HTTP/TLS crate bloat in `Cargo.toml`. Enforces HTTPS-only (`--proto =https --proto-redir =https`), public DNS registries/realms (blocking localhost, `.local`, `.internal`, IP literals, and userinfo `@`), manual bounded redirect loop stripping `Authorization` on cross-origin hops, stdin-only `--config -` Bearer header config (never in `argv`), streaming byte caps (16 MiB meta, 1 GiB layer, 2 GiB total), attestation filtering, and end-to-end SHA-256 verification of manifests, config, and every layer blob before feeding into `VfsMerger`.
- Auto-detects `docker-archive` (`manifest.json`) and `oci-archive` (`oci-layout` + `index.json`) from file or stdin without Docker daemon, `sudo`, or host `unshare`.
- Enforces `linux/amd64`, path-traversal / symlink-cycle / Phase-1 path-depth (256) & 64 MiB staged-path caps / cumulative 4 GiB decompression-bomb / sparse-file caps, two-phase O(k) OCI whiteouts, Debian/Ubuntu usrmerge symlink preservation, cross-layer hardlinks, SUID/SGID stripping, and end-to-end SHA-256 verification of all `oci-archive` manifest/config/layer blobs using pure-Rust `ruzstd` + `MultiGzDecoder` (zero C deps so `nemesis` links as a 100% static musl ELF).
- Streams canonical sorted PAX tar (with explicit `.` `0:0 0o755` root) into pinned Alpine `mkfs.erofs --tar=f -zlz4 -b4096 --workers=1` and caches `<digest>.{erofs,meta.json}` (`OCI_CONVERTER_VERSION = 2`) under `.nemesis-cache/oci/` via single-open hashing with SHA-256 tag/pointer verification.

## Key Invariants
- NEVER extract untrusted container layers onto the host filesystem.
- Deterministic output across hosts & umasks (`SOURCE_DATE_EPOCH = 1765929600`, fixed EROFS UUID).
- Auto-extracts `Entrypoint`, `Cmd`, `Env`, `User`, `WorkingDir`, `Volumes`, and `$PGDATA` into `OciImageMeta`.
