# Nemesis

**Open-Core, Local-First, 100% Rootless Deterministic Crash-Consistency, Chaos-Replay & AI-Agent PR Verification Engine for Unmodified Linux Binaries.**

- **Zero `sudo`, zero Docker, zero host kernel patches, zero host `/dev/nbd0`.**
- Runs unmodified Linux databases, storage engines, and stateful backends inside fast **~305–390 ms KVM `microvm`** guests (or deterministic single-vCPU `TCG -icount` fallback for free GitHub Actions `ubuntu-latest`) backed by a custom async Rust **NBD server over a local Unix socket**.
- Captures **100% of `mmap(MAP_SHARED)` dirty flushes, `ext4` journal writes, and `fsync`/`fdatasync` (`NBD_CMD_FLUSH` / `NBD_CMD_FLAG_FUA`) barriers** as exact 512-byte sector operations, with strictly 4 KiB-page-atomic `TornWrite4K` and live `EIO`/`ENOSPC` block fault injection.
- **Parallel KVM NBD-Barrier CoW Sweeps (`--jobs N`), UCB1 Guided Fault Search (`nemesis search`), Recursive Nested Recovery Crashes (`--nested-crash`), and Rootless Multi-Node Distributed Chaos (`nemesis cluster` + Wing-Gong/Porcupine Linearizability Oracle).**
- **Zero-Adapter HTTP Service Merge Gate (`[service]` in `nemesis.toml`), `nemesis doctor`, `nemesis init`, `nemesis pack`, and GitHub Action (`nemesis-action/`):** test any unmodified Linux binary or HTTP API PR in CI (`$GITHUB_STEP_SUMMARY`) with `<5 KB` 1-command reproducible `.seed` artifacts (`nemesis replay bug.seed` in `<1.5s`).

## Real Upstream Crash-Consistency Reproducers Caught Automatically

Across **6,750+ clean 4 KiB-atomic, `io_uring`, live-`EIO`, nested-recovery, and 3-node Raft verification states (`0` false positives)** across `SQLite 3.54.1`, `DuckDB v2.0.1`, `PostgreSQL 18.7`, `Qdrant v1.20.4`, `etcd v3.7.5`, `Fjall 3.1.13`, `Redb 5.0.1`, `Valkey 9.2.2`, `Litestream v0.5.21`, `NATS Server v2.15.4`, `Tantivy v0.27.0`, and `Turso v0.8.4`, Nemesis independently caught **5 real crash-consistency bugs** — including **3 currently unfixed on upstream `main`** (`Turso v0.8.4` `fsyncgate`, `Valkey 9.2.2` `#1148`, `Tantivy v0.27.0` `#3276`) and **2 broken in latest stable releases** (`DuckDB v2.0.1` `#27837`, `Turso v0.8.4` MVCC `#7480`):

| Target (Version) | Upstream Status (Verified Live 2026-12-17) | Discovery Time | Replay (`--exact-disk` / live) | Reproducer (`<2.5 KB`) |
|---|---|---|---|---|
| **Turso `v0.8.4`** (`turso_core`) | **UNFIXED on `main` & broken in `v0.8.4`** — Linux `fsyncgate` 1-shot `EIO` during `PRAGMA wal_checkpoint(TRUNCATE)` zeroes pages 2–5 & truncates WAL (`Invalid page type: 0`, 4/4 lost); independently confirms open unmerged PRs [`#12816`](https://github.com/tursodatabase/turso/pull/12816) & [`#11877`](https://github.com/tursodatabase/turso/pull/11877) AND exposes a still-unaddressed `data_sync_retry=off` bypass in `SyncDbFile` (`pager.rs:5395-5424`), `SyncWal` & `truncate_log` omitted by `#12816` | **0.79 s** (1-shot `EIO`) | `402 ms` / `819 ms` | [turso-0.8.4-checkpoint-fsyncgate-eio.seed](docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed) |
| **DuckDB `v2.0.1`** | **Broken in stable `v2.0.1`** ([`duckdb/duckdb#27837`](https://github.com/duckdb/duckdb/issues/27837), closed `2026-12-17`) — Block-0 in-place multi-page overwrite corruption (`TornWrite4K` `head_only`) | **1.25 s** (**1 boot** via UCB1 `nemesis search`!) | `494 ms` / `1.07 s` | [duckdb-v2.0.1-block0-inplace-corruption.seed](docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed) |
| **Valkey `9.2.2`** | **OPEN** ([`valkey-io/valkey#1148`](https://github.com/valkey-io/valkey/issues/1148)) — ext4 `dioread_nolock` unwritten extent `(0[u])` NUL-pads `incr.aof`, bricking boot (`Bad file format`) with 0 torn sectors | **6.88 s** | `411 ms` (`--exact-disk`\*) | [valkey-9.2.2-aof-zero-pad-1148.seed](docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed) |
| **Tantivy `v0.27.0`** | **OPEN** ([`quickwit-oss/tantivy#3276`](https://github.com/quickwit-oss/tantivy/issues/3276)) — `save_metas()` omits trailing `sync_directory()`, silently losing acknowledged `IndexWriter::commit()` docs on `DropAllUnflushed` | **24.7 s** | `404 ms` / `801 ms` | [tantivy-0.27.0-save-metas-lost-commit-3276.seed](docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed) |
| **Turso `v0.8.4`** | **Broken in stable `v0.8.4`** ([`tursodatabase/turso#7480`](https://github.com/tursodatabase/turso/issues/7480), fixed on `main`) — MVCC `wal_checkpoint(TRUNCATE)` truncates `.db-log` before `.db-wal`, bricking reopen on clean power-cut | **5.67 s** (`4` ops) | `427 ms` / `846 ms` | [turso-0.8.4-mvcc-truncate-ckpt-7480.seed](docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed) |

\*Valkey `#1148` uses `--exact-disk` (committed `.cow.json` disk image) for 100% single-run determinism because `BGREWRITEAOF` forks an asynchronous child process. Build the SHA-256-pinned target packs (`.nemesis-cache/packs/*.img`) once with `./scripts/build-packs.sh` (or `--all` for Week-4 `qdrant`, `pg18`, and 3-node cluster packs).

Full forensic reports & byte-level `debugfs` evidence: [docs/WEEK2_DUCKDB_HUNT.md](docs/WEEK2_DUCKDB_HUNT.md), [docs/WEEK3_HUNT.md](docs/WEEK3_HUNT.md), and [docs/WEEK4_HUNT.md](docs/WEEK4_HUNT.md).

## Quickstart (Linux x86_64 with `/dev/kvm` or TCG)

```bash
# 1. Build reproducible, SHA-256 pinned rootless Alpine microvm guest + ext4 base disk + DuckDB v2.0.1 tools disk
./scripts/build-guest.sh

# 2. Build the CLI
cargo build --release --bin nemesis

# 3. Optional: build reproducible SHA-256-pinned target packs (Valkey, Tantivy, Turso, Fjall, Redb, Litestream, NATS)
./scripts/build-packs.sh valkey tantivy turso

# 4. UCB1 Guided Fault Search (catches DuckDB #27837 in 1 boot / ~1.3s under 4 KiB-page-atomic --torn-4k)
./target/release/nemesis search --target duckdb-wal-standard --ops 8 --checkpoint-every 2 --torn-4k --budget 20 --stop-on-fail

# 5. Reproduce any bug.seed in one command (<1.5s live, or <0.5s bit-exact disk replay; works with --accel tcg too!)
./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk
./target/release/nemesis replay docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed --exact-disk

# 6. Parallel KVM NBD-Barrier CoW Sweep + Nested Recovery Crashes (0 FP on SQLite 3.54.1 WAL FULL)
./target/release/nemesis sweep --target sqlite-wal-full --bootstrap-durable --ops 12 --checkpoint-every 4 --torn-4k --nested-crash --jobs 6

# 7. Boot a live 3-node rootless KVM cluster on nemesis-net (~360ms boot, asymmetric partition, duplication, dual power-cut reboot)
./target/release/nemesis net-smoke

# 8. Check host & ELF64 musl compatibility or scaffold a zero-adapter HTTP gate in 1 command
./target/release/nemesis doctor
./target/release/nemesis init --http --name my-ledger --binary ./target/x86_64-unknown-linux-musl/release/my-ledger --port 8080

# 9. Run the Zero-Adapter HTTP Payment Ledger AI-PR Merge Gate (unmodified binary, 28-line nemesis.toml)
./target/release/nemesis gate examples/ai-pr-ledger-gate/http-ledger/nemesis-pr-double-charge.toml --accel auto   # exits 2 + <5 KB bug.seed
./target/release/nemesis gate examples/ai-pr-ledger-gate/http-ledger/nemesis-fixed.toml --accel auto             # exits 0

# 10. Run a live 3-node rootless KVM distributed cluster chaos trial + offline Porcupine history check
./target/release/nemesis cluster --tools-img .nemesis-cache/packs/etcd-cluster.img --data-disk-img .nemesis-cache/base-ext4-256m.img --preset split-brain --cas-pct 20 --run-pack-verify
./target/release/nemesis replay --check-history docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed
./target/release/nemesis inspect docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed
```

## Workspace Architecture

| Crate / Dir | Layer | Responsibility |
|---|---|---|
| `crates/nemesis-protocol` | Wire | Pure-Rust framed NDJSON `nemesis.ctl` v6 protocol shared by host & guest |
| `crates/nemesis-nbd` | Layer 1 | Async Unix-socket NBD server, CoW 512B store, `TornWrite4K`, dynamic live `EIO`/`ENOSPC` fault schedule, `PreFlushBarrier` recorder |
| `crates/nemesis-net` | Layer 2 | Rootless async Rust L2 Ethernet switch over Unix sockets (QEMU `-netdev stream` 4B-BE framing), asymmetric partitions, per-link impairments, duplication, jitter |
| `crates/nemesis-vm` | Layer 2 | QEMU `microvm` (`KVM` + `TCG -icount shift=2,align=off,sleep=on`) launcher, `id`-demuxed `MultiplexedVm`, tools & `data2` disks, `virtio-net-device`, `SIGKILL` power-cut |
| `crates/nemesis-guest-agent` | Guest | Static `x86_64-unknown-linux-musl` guest control daemon (`PersistentSqlCli`, `PersistentPackAdapter`, `ManagedService`, built-in `@http`, `ClientWorkerPool`, ext4 health) |
| `crates/nemesis-search` | Layer 3 | UCB1 Guided Fault Optimizer (`BarrierClass` structural priors + novelty/violation rewards) |
| `crates/nemesis-oracle` | Layer 4 | Versioned v1 schemas, Wing-Gong/Porcupine linearizability & Conservation/Idempotency oracles, `nemesis cluster`, zero-adapter `[service]` HTTP gate, parallel sweeps, `ddmin` shrinker |
| `crates/nemesis-cli` | CLI | `nemesis` binary (`run`, `campaign`, `sweep`, `search`, `cluster`, `pack`, `gate`, `doctor`, `init`, `net-smoke`, `replay`, `inspect`) |
| `nemesis-action/` & `examples/` | CI Gate | Composite GitHub Action (`auto` KVM/TCG detection + `$GITHUB_STEP_SUMMARY`) + zero-adapter HTTP Payment Ledger AI-PR merge gate |

## License

Apache-2.0 — see [LICENSE](LICENSE).
