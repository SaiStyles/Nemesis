# nemesis-cli — Context Contract (ICM)

## Purpose
User-facing Apache-2.0 `nemesis` CLI wrapping `nemesis-nbd`, `nemesis-net`, `nemesis-vm`, `nemesis-search`, and `nemesis-oracle`.

## Commands
- `nemesis run` — Single live crash trial (`kv-*`, `sqlite-wal-*`, `duckdb-wal-*`, `pack`), supporting `--policy torn-4k`, `--fail-write-at`/`--fail-flush-at`/`--io-error eio|enospc`, `--nested-crash`, `--accel auto|kvm|tcg`, `--shrink`, `--out-seed`.
- `nemesis sweep` — Bounded parallel KVM (`--jobs N`) NBD-Barrier CoW sweep (`--torn-4k`, `--nested-crash`, `--include-init-barriers`, `--stop-on-fail`).
- `nemesis search` — UCB1 Guided Fault Optimizer (`nemesis-search`) prioritizing high-risk >4 KiB in-place barriers (`--budget`, `--torn-4k`).
- `nemesis pack <dir> --out <tools.img>` — Rootless byte-reproducible read-only ext4 image packager using staged pinned Alpine `mke2fs 1.47.4`.
- `nemesis gate <nemesis.toml>` — CI/PR merge gate: auto-packs target, replays regressions, runs KVM sweep or deterministic TCG smoke (`--accel auto`), exits `2` with `<5 KB` `bug.seed` on violation.
- `nemesis net-smoke` — Live 3-node rootless microVM cluster test over `nemesis-net` (mesh, asymmetric partition, duplication, simultaneous dual-node power-cut & reboot).
- `nemesis replay <bug.seed>` / `nemesis inspect <bug.seed>` — Deterministic `<2s` live / `<1s` `--exact-disk` reproducer and trace inspector.
