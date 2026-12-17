# nemesis-cli — Context Contract (ICM)

## Purpose
User-facing Apache-2.0 `nemesis` CLI wrapping `nemesis-nbd`, `nemesis-net`, `nemesis-vm`, `nemesis-search`, and `nemesis-oracle`.

## Commands
- `nemesis run` — Single live crash trial (`kv-*`, `sqlite-wal-*`, `duckdb-wal-*`, `pack`), supporting `--policy torn-4k`, `--fail-write-at`/`--fail-flush-at`/`--io-error eio|enospc`, `--nested-crash`, `--accel auto|kvm|tcg`, `--shrink`, `--out-seed`.
- `nemesis campaign` — Multi-seed randomized crash campaign (`--accel auto|kvm|tcg`, default `auto`, `--seeds`, `--stop-on-fail`).
- `nemesis sweep` — Gap-free bounded parallel KVM (`--jobs N`) NBD-Barrier CoW sweep (`--torn-4k`, `--nested-crash`, `--include-init-barriers`, `--stop-on-fail`).
- `nemesis search` — UCB1 Guided Fault Optimizer (`nemesis-search`) prioritizing high-risk >4 KiB in-place barriers (`--budget`, `--torn-4k`).
- `nemesis cluster` — Multi-node rootless distributed cluster chaos runner (`--nodes 1..=5`, `--preset none|split-brain|asym-partition|power-cut-leader|partition-and-cut|fsyncgate-eio`, `--schedule-file`, `--data-disk-img`) with Wing-Gong/Porcupine linearizability verification and `<5 KB` `cluster.seed` emission.
- `nemesis pack <dir> --out <tools.img>` — Rootless byte-reproducible read-only ext4 image packager using staged pinned Alpine `mke2fs 1.47.4` + `debugfs 1.47.4` script-file normalization (`E2FSPROGS_FAKE_TIME`).
- `nemesis gate <nemesis.toml> [--markdown <path>]` — CI/PR merge gate supporting BOTH `[target]` (`GenericPack`) AND zero-adapter `[service]` HTTP APIs (auto-packs binary, runs asymmetric blackhole + concurrent retry + NBD-Barrier CoW sweep + post-crash reboot retry, writes `$GITHUB_STEP_SUMMARY` Markdown, exits `2` with `<5 KB` seed on violation).
- `nemesis doctor [--binary <elf>]` / `nemesis init [--http]` — Pre-flight host/guest/ELF `PT_INTERP` static-musl readiness check and 1-command `nemesis.toml` + GitHub Actions scaffolder.
- `nemesis net-smoke` — Live 3-node rootless microVM cluster smoke test over `nemesis-net`.
- `nemesis replay <seed> [--exact-disk] [--check-history] [--retries N] [--accel auto|kvm|tcg|seed]` / `nemesis inspect <bug.seed>` — Auto-detects `BugSeed`, `HttpServiceSeed`, and `ClusterSeed` (`--check-history` runs `<10ms` offline Porcupine verification).
