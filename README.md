# Nemesis

**Open-Core, Local-First, 100% Rootless Deterministic Crash-Consistency, Chaos-Replay & AI-Agent PR Verification Engine for Unmodified Linux Binaries & OCI Containers.**

- **Zero `sudo`, zero Docker daemon inside Nemesis, zero host kernel patches, zero host `/dev/nbd0`.**
- Runs unmodified Linux databases, static binaries, and **standard OCI/Docker containers (`python:3.12`, `node:22`, `postgres:18`, etc.)** inside fast **~305–390 ms KVM `microvm`** guests (or `TcgFast` / deterministic `TcgIcount` fallback on non-KVM CI) backed by a custom async Rust **NBD server over a local Unix socket**.
- Captures **100% of `mmap(MAP_SHARED)` dirty flushes, `ext4` journal writes, and `fsync`/`fdatasync` (`NBD_CMD_FLUSH` / `NBD_CMD_FLAG_FUA`) barriers** as exact 512-byte sector operations, with strictly 4 KiB-page-atomic `TornWrite4K`, live `EIO`/`ENOSPC` block fault injection, and true guest-side ext4 `-ENOSPC` (`--fill-disk-after-op` / `FillDisk` + `ReleaseDisk`).
- **5-Minute Python/Node/Postgres AI-PR Merge Gate (`nemesis init`, `nemesis oci-import`, `[workload.webhook]`, `[[service.sidecars]]`, `nemesis replay --image`):** rootlessly converts any `docker save` / `oci-archive` into deterministic LZ4 EROFS, boots multi-container pods (e.g. Node 22 + official Postgres 18 with auto-bound `PGDATA`), posts sticky PR comments with structured AI-agent repair instructions, and lets coding agents verify fixes locally in one command (`nemesis replay bug.seed --image fixed.tar`).
- **Parallel KVM NBD-Barrier CoW Sweeps (`--jobs N`), UCB1 Guided Fault Search (`nemesis search`), Recursive Nested Recovery Crashes (`--nested-crash`), and Rootless Multi-Node Distributed Chaos (`nemesis cluster` + Wing-Gong/Porcupine Linearizability Oracle).**

## Real Upstream Crash-Consistency Reproducers Caught Automatically

Across **6,800+ clean 4 KiB-atomic, `io_uring`, live-`EIO`, true-`-ENOSPC`, nested-recovery, and 3-node Raft verification states (`0` false positives)** across `SQLite 3.54.1`, `DuckDB v2.0.1`, `PostgreSQL 18.7`, `Qdrant v1.20.4`, `Prometheus TSDB v3.17.0`, `Garage v2.6.0`, `Meilisearch v1.60.2`, `Weaviate v1.41.3`, `etcd v3.7.5`, `Fjall 3.1.13`, `Redb 5.0.1`, `Valkey 9.2.2`, `Litestream v0.5.21`, `NATS Server v2.15.4`, `Tantivy v0.27.0`, and `Turso v0.8.4`, Nemesis independently caught **10 real crash-consistency & fault-handling bugs** — including **5 previously unfiled zero-days (`0` open/closed upstream issues)** plus **3 currently unfixed on upstream `main`** (`Turso v0.8.4` `fsyncgate`, `Valkey 9.2.2` `#1148`, `Tantivy v0.27.0` `#3276`) and **2 broken in latest stable releases** (`DuckDB v2.0.1` `#27837`, `Turso v0.8.4` MVCC `#7480`):

| Target (Version) | Upstream Status (Verified Live 2026-12-18) | Fault Trigger | Replay (`--exact-disk` / live) | Reproducer (`<2.5 KB`) |
|---|---|---|---|---|
| **Qdrant `v1.20.4`** | **UNFILED ZERO-DAY** (`0` open/closed issues) — `Segment::flush_async` (`lib/wal/src/segment.rs:461,478`) advances `flush_offset` before `view.flush()`, skipping zeroed Page 0 on retries so `Wal::open` silently stops at `0x00` with 0 warnings (**4/4** acked points lost) | 1-shot `EIO` + abrupt crash (`0` dropped/torn) | `685 ms` (`--exact-disk`\*) | [qdrant-1.20.4-wal-flush-offset-eio.seed](docs/reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed) |
| **Prometheus TSDB `v3.17.0`** | **UNFILED ZERO-DAY** (`0` open/closed issues) — `WL.Close()` (`tsdb/wlog/wlog.go:863-872`) swallows `fsync` `EIO` & returns `nil`, promoting 100%-zeroed `checkpoint.00000006/00000000` (`131,072 B`) & deleting WAL `00000000..00000006` (**3/5** series silently lost, `integrity_ok=true`) | 1-shot `EIO` (clean `db.Close()`, `0` dropped/torn) | `446 ms` (`--exact-disk`\*) | [prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed](docs/reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed) |
| **Garage `v2.6.0`** | **UNFILED ZERO-DAY** (`0` open/closed issues for `Persister` `O_TRUNC`) — `Persister::save_async` (`src/util/persister.rs:79-86`) uses `O_TRUNC` without temp/rename/`fsync` + `layout/manager.rs:235` swallows `ENOSPC` -> `cluster_layout` truncated at `4096 B`, reset to v0 (**HTTP 500 `Layout not ready`** outage, **5/5** S3 objects inaccessible) | True `-ENOSPC` (`FillDisk`, `SIGTERM` while full, `KeepAllUnflushed`) | `1.49 s` / **`3.04 s`** | [garage-2.6.0-persister-otrunc-enospc.seed](docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed) |
| **Meilisearch `v1.60.2`** | **UNFILED ZERO-DAY** (`0` open/closed issues) — `process_batch.rs:746-747` (`POST /indexes/:uid/compact`; also `routes/tasks/compact.rs:174-179` by code reading) calls `file.persist(src_path)` before `file.sync_all()` -> `data.mdb` (`49,152 B`) left all-zeros on unwritten extent `(0-11[u])` (**HTTP 500 `invalid_store_file`**, **4/4** docs lost) | 1-shot `EIO` (`SIGTERM` + `KeepAllUnflushed`, `0` dropped/torn) | `490 ms` / **`1.34 s`** | [meilisearch-1.60.2-compact-persist-before-fsync-eio.seed](docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed) |
| **Weaviate `v1.41.3`** | **UNFILED ZERO-DAY** (`0` open/closed issues) — `fsmSnapshot.Persist` (`cluster/store_snapshot.go:40-48`) `defer sink.Close()` discards `EIO` (making Raft's second `Close()` return `nil`) & omits `sink.Cancel()` -> Raft compacts logs `1..6` with empty `snapshots/` -> permanent `raft.NewRaft()` panic (`log not found`, **5/5** collections inaccessible) | 1-shot `EIO` (`SIGTERM` + `KeepAllUnflushed`, `0` dropped/torn) | `712 ms` / **`5.74 s`** | [weaviate-1.41.3-raft-snapshot-defer-close-eio.seed](docs/reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed) |
| **Turso `v0.8.4`** (`turso_core`) | **UNFIXED on `main` & broken in `v0.8.4`** — Linux `fsyncgate` 1-shot `EIO` during `PRAGMA wal_checkpoint(TRUNCATE)` zeroes pages 2–5 & truncates WAL (`Invalid page type: 0`, 4/4 lost); independently confirms open unmerged PRs [`#12816`](https://github.com/tursodatabase/turso/pull/12816) & [`#11877`](https://github.com/tursodatabase/turso/pull/11877) and notes 4 sync sites lacking fail-stop abort on `EIO` (code reading) | 1-shot `EIO` (`0.79 s`) | `402 ms` / `819 ms` | [turso-0.8.4-checkpoint-fsyncgate-eio.seed](docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed) |
| **DuckDB `v2.0.1`** | **Broken in stable `v2.0.1`** ([`duckdb/duckdb#27837`](https://github.com/duckdb/duckdb/issues/27837), closed `2026-12-17`) — Block-0 in-place multi-page overwrite corruption (`TornWrite4K` `head_only`) | `TornWrite4K` (**1 boot** / `1.25 s`) | `494 ms` / `1.07 s` | [duckdb-v2.0.1-block0-inplace-corruption.seed](docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed) |
| **Valkey `9.2.2`** | **OPEN** ([`valkey-io/valkey#1148`](https://github.com/valkey-io/valkey/issues/1148)) — ext4 `dioread_nolock` unwritten extent `(0[u])` NUL-pads `incr.aof`, bricking boot (`Bad file format`) with 0 torn sectors | Power-cut (`6.88 s`) | `411 ms` (`--exact-disk`\*) | [valkey-9.2.2-aof-zero-pad-1148.seed](docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed) |
| **Tantivy `v0.27.0`** | **OPEN** ([`quickwit-oss/tantivy#3276`](https://github.com/quickwit-oss/tantivy/issues/3276)) — `save_metas()` omits trailing `sync_directory()`, silently losing acknowledged `IndexWriter::commit()` docs on `DropAllUnflushed` | Power-cut (`24.7 s`) | `404 ms` / `801 ms` | [tantivy-0.27.0-save-metas-lost-commit-3276.seed](docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed) |
| **Turso `v0.8.4`** | **Broken in stable `v0.8.4`** ([`tursodatabase/turso#7480`](https://github.com/tursodatabase/turso/issues/7480), fixed on `main`) — MVCC `wal_checkpoint(TRUNCATE)` truncates `.db-log` before `.db-wal`, bricking reopen on clean power-cut | Power-cut (`5.67 s`) | `427 ms` / `846 ms` | [turso-0.8.4-mvcc-truncate-ckpt-7480.seed](docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed) |

\*Valkey `#1148` (`BGREWRITEAOF` fork), Qdrant (async `create_collection` threads), and Prometheus TSDB (async `wlog.WL` flush actor goroutine) use `--exact-disk` (committed `.cow.json` crashed ext4 image) for 100% single-run determinism. Build the SHA-256-pinned target packs (`.nemesis-cache/packs/*.img`) once with `./scripts/build-packs.sh` (or `--all` for all 16 packs including Week-4/5 targets).

Full forensic reports, byte-level `debugfs` evidence & disclosure drafts: [docs/WEEK2_DUCKDB_HUNT.md](docs/WEEK2_DUCKDB_HUNT.md), [docs/WEEK3_HUNT.md](docs/WEEK3_HUNT.md), [docs/WEEK4_HUNT.md](docs/WEEK4_HUNT.md), [docs/WEEK5_HUNT.md](docs/WEEK5_HUNT.md), and [docs/WEEK5_DISCLOSURES.md](docs/WEEK5_DISCLOSURES.md).

## Quickstart (Linux x86_64 with `/dev/kvm` or TCG)

```bash
# 1. Build reproducible, SHA-256 pinned rootless Alpine microvm guest + ext4 base disk + DuckDB v2.0.1 tools disk
./scripts/build-guest.sh

# 2. Build the CLI
CARGO_BUILD_JOBS=2 cargo build --locked --release --bin nemesis

# 3. Optional: build reproducible SHA-256-pinned target packs (use `--all` for all 16 packs incl. clusters & Week-5 targets)
./scripts/build-packs.sh valkey tantivy turso etcd-cluster

# 4. UCB1 Guided Fault Search (catches DuckDB #27837 in 1 boot / ~1.3s under 4 KiB-page-atomic --torn-4k)
./target/release/nemesis search --target duckdb-wal-standard --ops 8 --checkpoint-every 2 --torn-4k --budget 20 --stop-on-fail

# 5. Reproduce any bug.seed in one command (<1.5s live, or <0.5s bit-exact disk replay; works with --accel tcg too!)
./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk
./target/release/nemesis replay docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed --exact-disk

# 6. Parallel KVM NBD-Barrier CoW Sweep + Nested Recovery Crashes (0 FP on SQLite 3.54.1 WAL FULL)
./target/release/nemesis sweep --target sqlite-wal-full --bootstrap-durable --ops 12 --checkpoint-every 4 --torn-4k --nested-crash --jobs 6

# 7. Boot a live 3-node rootless KVM cluster on nemesis-net (~360ms boot, asymmetric partition, duplication, dual power-cut reboot)
./target/release/nemesis net-smoke

# 8. Check host environment or auto-scaffold nemesis.toml + GitHub Actions PR gate (auto-detects Dockerfile, Python, Node, Rust, Go)
./target/release/nemesis doctor
./target/release/nemesis init

# 9. Rootless OCI container & multi-container Pod PR gates (Python 3.12 + SQLite WAL, Node 22 + official Postgres 18)
#    Run the complete self-contained rootless OCI example suite (zero Docker daemon required):
./scripts/verify-week6.sh
#    Or import any local Docker image directly and run a single gate + fix-verification replay:
docker save my-app:latest | ./target/release/nemesis oci-import --name my-app
./target/release/nemesis gate examples/python-fastapi-gate/nemesis-buggy-sync-off.toml --accel auto --out-dir /tmp/py-gate   # exits 2 + <5 KB seed (secrets redacted)
./target/release/nemesis replay /tmp/py-gate/bug.seed --image oci:python-webhook-fixed                                      # exits 0: [FIX VERIFIED]
./target/release/nemesis gate examples/node-postgres-gate/nemesis-fixed.toml --accel auto                                   # exits 0 (Node 22 + PG18 Pod in ~11s KVM)

# 10. Zero-Adapter HTTP Payment Ledger AI-PR Merge Gate (unmodified static binary, 28-line nemesis.toml)
./target/release/nemesis gate examples/ai-pr-ledger-gate/http-ledger/nemesis-pr-double-charge.toml --accel auto   # exits 2 + <5 KB bug.seed
./target/release/nemesis gate examples/ai-pr-ledger-gate/http-ledger/nemesis-fixed.toml --accel auto             # exits 0

# 11. Run a live 3-node rootless KVM distributed cluster chaos trial + offline Porcupine history check
./target/release/nemesis cluster --tools-img .nemesis-cache/packs/etcd-cluster.img --data-disk-img .nemesis-cache/base-ext4-256m.img --preset split-brain --cas-pct 20 --run-pack-verify
./target/release/nemesis replay --check-history docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed
./target/release/nemesis inspect docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed
```

## Workspace Architecture

| Crate / Dir | Layer | Responsibility |
|---|---|---|
| `crates/nemesis-protocol` | Wire | Pure-Rust framed NDJSON `nemesis.ctl` v8 protocol shared by host & guest (`ContainerStart`/`ContainerExec`, true guest `-ENOSPC` `FillDisk`/`ReleaseDisk`) |
| `crates/nemesis-oci` | OCI | Rootless `docker-archive`/`oci-archive` (file or stdin) -> deterministic LZ4 EROFS converter (`mkfs.erofs --tar=f`), zero host extraction, `$PGDATA`/volume inference |
| `crates/nemesis-nbd` | Layer 1 | Async Unix-socket NBD server, 32 KiB `Arc`-chunked CoW 512B store, `TornWrite4K`, dynamic live `EIO`/`ENOSPC` fault schedule, `PreFlushBarrier` recorder |
| `crates/nemesis-net` | Layer 2 | Rootless async Rust L2 Ethernet switch over Unix sockets (QEMU `-netdev stream` 4B-BE framing), asymmetric partitions, per-link impairments, duplication, jitter |
| `crates/nemesis-vm` | Layer 2 | QEMU `microvm` (`KVM`, `TcgFast`, `TcgIcount`) launcher, `virtio-rng`, `serial=nemesis-c0..c3` container disks, `id`-demuxed `MultiplexedVm`, `SIGKILL` power-cut |
| `crates/nemesis-guest-agent` | Guest | Static `x86_64-unknown-linux-musl` daemon (`CLONE_NEWNS|CLONE_NEWPID` EROFS+tmpfs+overlayfs container pods + `setns` exec, `ManagedService`, built-in `@http`, ext4 health) |
| `crates/nemesis-search` | Layer 3 | UCB1 Guided Fault Optimizer (`BarrierClass` structural priors + novelty/violation rewards) |
| `crates/nemesis-oracle` | Layer 4 | Versioned v1 schemas, Porcupine linearizability, Conservation/Idempotency ledger & 0-FP generic webhook oracles, `nemesis cluster`, OCI Pod HTTP gate, `ddmin` shrinker |
| `crates/nemesis-cli` | CLI | `nemesis` binary (`run`, `campaign`, `sweep`, `search`, `cluster`, `pack`, `oci-import`, `gate`, `doctor`, `init`, `net-smoke`, `replay [--binary|--image]`, `inspect`) |
| `nemesis-action/` & `examples/` | CI Gate | Composite GitHub Action (`/dev/kvm` unlock, prebuilt musl+guest download, sticky PR comment bot) + Python+SQLite, Node+Postgres 18, and Rust Ledger PR gates |

## License

Apache-2.0 — see [LICENSE](LICENSE).
