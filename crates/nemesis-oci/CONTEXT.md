# nemesis-oci Contract

## Responsibility
100% rootless host-side OCI/Docker tarball -> deterministic read-only EROFS converter:
- Auto-detects `docker-archive` (`manifest.json`) and `oci-archive` (`oci-layout` + `index.json`) from file or stdin without Docker daemon, `sudo`, or host `unshare`.
- Enforces `linux/amd64`, path-traversal / symlink-cycle / decompression-bomb / sparse-file caps, O(k) OCI whiteouts, Debian/Ubuntu usrmerge symlink resolution, cross-layer hardlinks, and SUID/SGID stripping.
- Streams canonical sorted PAX tar (with explicit `.` `0:0 0o755` root) into pinned Alpine `mkfs.erofs --tar=f -zlz4` and caches `<digest>.{erofs,meta.json}` under `.nemesis-cache/oci/`.

## Key Invariants
- NEVER extract untrusted container layers onto the host filesystem.
- Deterministic output across hosts & umasks (`SOURCE_DATE_EPOCH = 1765929600`, fixed EROFS UUID).
- Auto-extracts `Entrypoint`, `Cmd`, `Env`, `User`, `WorkingDir`, `Volumes`, and `$PGDATA` into `OciImageMeta`.
