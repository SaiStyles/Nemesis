# nemesis-cli — Context Contract (ICM)

## Purpose
User-facing Apache-2.0 `nemesis` CLI wrapping `nemesis-nbd`, `nemesis-net`, `nemesis-oci`, `nemesis-vm`, `nemesis-search`, and `nemesis-oracle`.

## Commands
- `nemesis run` — Single live crash trial (`kv-*`, `sqlite-wal-*`, `duckdb-wal-*`, `pack`), supporting `--policy torn-4k`, `--fail-write-at`/`--fail-flush-at`/`--io-error eio|enospc`, `--fill-disk-after-op` (true `-ENOSPC`), `--nested-crash`, `--accel auto|kvm|tcg|tcg-fast`, `--shrink`, `--out-seed`.
- `nemesis campaign` — Multi-seed randomized crash campaign (`--accel auto|kvm|tcg|tcg-fast`, default `auto`, `--seeds`, `--stop-on-fail`).
- `nemesis sweep` — Gap-free bounded parallel KVM (`--jobs N`) NBD-Barrier CoW sweep (`--torn-4k`, `--nested-crash`, `--include-init-barriers`, `--stop-on-fail`).
- `nemesis search` — UCB1 Guided Fault Optimizer (`nemesis-search`) prioritizing high-risk >4 KiB in-place barriers (`--budget`, `--torn-4k`).
- `nemesis cluster` — Multi-node rootless distributed cluster chaos runner (`--nodes 1..=5`, `--preset none|split-brain|asym-partition|power-cut-leader|partition-and-cut|fsyncgate-eio`, `--schedule-file`, `--data-disk-img`) with Wing-Gong/Porcupine linearizability verification and `<5 KB` `cluster.seed` emission.
- `nemesis pack <dir> --out <tools.img>` — Rootless byte-reproducible read-only ext4 image packager using staged pinned Alpine `mke2fs 1.47.4` + `debugfs 1.47.4` script-file normalization (`E2FSPROGS_FAKE_TIME`).
- `nemesis oci-import [tar|-] [--name <tag>] [--out <ptr.oci.json>] [--json]` — Rootlessly converts a `docker save` or `oci-archive` tarball (file or stdin stream) into a deterministic cached LZ4 EROFS image in `.nemesis-cache/oci/` with optional `oci:<tag>` pointer.
- `nemesis gate <nemesis.toml> [--markdown <path>]` — CI/PR merge gate supporting `[target]` (`GenericPack`), `[service]` static binaries, and `[service]` OCI containers + multi-container `[[service.sidecars]]` pods (auto-resolves `$NEMESIS_CACHE_DIR` -> `./.nemesis-cache` -> `~/.nemesis-cache`, auto-selects `base-ext4-256m.img` & `1024 MiB` RAM for DB containers, cgroup-v2-aware `--jobs` capping, supports `[workload.http]` ledger and `[workload.webhook]` generic durability/dedup oracles, emits sticky PR Markdown with `nemesis_agent_context_v1` AI repair instructions, exits `2` on violation / `3` on inconclusive).
- `nemesis doctor [--binary <elf>]` / `nemesis init [--http | --container]` — Pre-flight host/guest/`mkfs.erofs`/ELF `PT_INTERP` static-musl readiness check and smart auto-detecting (`Dockerfile`/Python/Node/Rust/Go) `nemesis.toml` + `.dockerignore` + `.github/workflows/nemesis-gate.yml` scaffolder.
- `nemesis net-smoke` — Live 3-node rootless microVM cluster smoke test over `nemesis-net`.
- `nemesis replay <seed> [--exact-disk] [--check-history] [--binary <bin> | --image <tar|oci:tag>] [--env KEY=VAL] [--retries N] [--accel auto|kvm|tcg|tcg-fast|seed]` / `nemesis inspect <bug.seed>` — Auto-detects `BugSeed`, `HttpServiceSeed`, and `ClusterSeed` (`--binary`/`--image` verify-fix exits `0` when patched, `2` when still buggy, `3` when inconclusive; `--env` injects redacted secrets at replay time; `--check-history` runs `<10ms` offline Porcupine verification).
