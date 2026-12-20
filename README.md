# Nemesis

[![CI](https://github.com/SaiStyles/Nemesis/actions/workflows/ci.yml/badge.svg)](https://github.com/SaiStyles/Nemesis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SaiStyles/Nemesis)](https://github.com/SaiStyles/Nemesis/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Rootless Linux microVM crash-consistency and fault-injection testing for unmodified binaries, databases, and OCI containers.**

Nemesis boots your real app inside ~350 ms Linux microVMs on real `ext4` and `XFS` disks without `sudo`, Docker, or code changes. It hits your service with OOMKills and sudden power cuts, 4 KiB torn writes, cloud disk `EIO` errors, full disks (`-ENOSPC`), asymmetric network splits, and mid-stream external API / LLM SSE drops. Whenever a service loses acknowledged data, corrupts storage, or double-charges an external API, Nemesis writes a `<5 KB` `bug.seed` (plus a `.cow.json` crashed-disk sidecar) that replays the crashed disk bit-identically in `<1 s` on any Linux machine or in GitHub Actions.

---

## Install

```bash
curl -fsSL https://github.com/SaiStyles/Nemesis/releases/latest/download/install.sh | bash
```

Installs the static `x86_64` musl `nemesis` CLI to `~/.local/bin/nemesis` and the pinned guest kernel, `ext4`/`XFS` base disks, and bundled Agent Skill (`SKILL.md`) to `~/.nemesis-cache/`.

Requires Linux `x86_64` with `qemu-system-x86_64` and `zstd` (`/dev/kvm` is optional; Nemesis falls back to TCG automatically on non-KVM runners). Verify your setup with:

```bash
nemesis doctor
```

---

## Quickstart

### Option 1: Let your coding agent onboard and test a repo

Nemesis ships a zero-API-key Agent Skill (built on Interpretable Context Methodology) bundled right inside `install.sh`. Inspect it anytime with:

```bash
nemesis skill
```

Point Claude Code, Cursor, Codex, or Gemini at `nemesis skill` (or `~/.nemesis-cache/skills/nemesis/SKILL.md`) inside any stateful repository. The agent uses `nemesis scan . --json` (`<=2 KB`), `--check-out check.md` (`<=6 KB`, Line-1 `pass` / `fail: ...`), and anti-cheat `nemesis verify-fix` to onboard the repo, hunt durability bugs across `ext4`/`XFS`/`EIO`/`ENOSPC`, fix root causes, and prove the fix — with zero LLM code inside Rust and zero skill clutter committed to your repo.

In blind end-to-end tests with zero hints across three different models and three non-database Rust repos (**`Nukesor/pueue`**, **`ajeetdsouza/zoxide`**, and **`sigoden/dufs`**), coding agents onboarded each repo cold, caught real cross-filesystem data loss and full-disk bugs, fixed the root causes, and passed hash-locked `nemesis verify-fix` plus fresh `ext4` and `XFS` gates.

### Option 2: Run manually or add a GitHub PR gate

```bash
# 1. Map your repo's persistence surface in <200 ms (<=2 KB JSON)
nemesis scan . --json

# 2. Scaffold nemesis.toml, .nemesis/scripts/{workload,verify}.sh, and GitHub workflow
nemesis init --container        # or: nemesis init --binary ./target/release/my-app
```

Before running the gate:
1. If using `--container`, export `.nemesis-app.tar` (`docker build --platform linux/amd64 -t my-app:nemesis . && docker save my-app:nemesis -o .nemesis-app.tar`).
2. Wire your real writes and assertions into `.nemesis/scripts/{workload,verify}.sh` (use the built-in guest `nemesis-http` client for HTTP targets, or run `nemesis skill` for playbooks).

Run locally across filesystems and fault modes (without editing `nemesis.toml`):

```bash
nemesis gate nemesis.toml --accel auto
nemesis gate nemesis.toml --fs xfs --accel auto
nemesis gate nemesis.toml --disk-eio --accel auto
nemesis gate nemesis.toml --enospc --accel auto
```

When a gate catches a violation (`exit 2`), reproduce the exact crashed disk in `<1 s` and prove your fix against the locked causal barrier window:

```bash
# 1. Reproduce the crashed disk bit-identically
nemesis replay bug.seed --exact-disk

# 2. Prove your fix (hash-locks nemesis.toml, scripts, and bug.seed; forbids --exact-disk)
nemesis verify-fix bug.seed \
  --config nemesis.toml \
  --expect-seed-sha256 <SHA256> \
  --binary ./my-app-fixed          # or --image .nemesis-app-fixed.tar / --pack-dir .nemesis-pack-fixed
```

<details>
<summary>GitHub Actions PR Gate workflow (.github/workflows/nemesis-gate.yml)</summary>

```yaml
name: Nemesis Crash-Consistency Gate
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write

jobs:
  nemesis-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build container image (linux/amd64)
        run: |
          docker build --platform linux/amd64 -t my-app:nemesis .
          docker save my-app:nemesis -o .nemesis-app.tar
      - name: Run Nemesis Crash-Consistency Gate
        uses: SaiStyles/Nemesis/nemesis-action@v0.4.3
        with:
          config: nemesis.toml
          accel: auto
          version: "v0.4.3"
          comment: "true"
```

</details>

---

## How it works

```text
Host (100% rootless)                            Guest microVM (~350 ms KVM / TCG)
+------------------------------------+          +-----------------------------------+
| nemesis-nbd (Unix socket NBD)      |  virtio  | Real Linux kernel (ext4 or XFS)   |
|  - 512B CoW snapshots & barriers   |<========>|  - unmodified binary or OCI pod   |
|  - 4 KiB torn writes, causal EIO   |   blk    |  - mmap(MAP_SHARED), fsync, WAL   |
|  - FIEMAP kernel-quirk attribution |          |  - loopback mock chaos (HTTP/SSE) |
+------------------------------------+          |  - optional multi-node clusters   |
| nemesis-net (userspace L2 switch)  |<========>+-----------------------------------+
|  - drops, reorders, partitions     |   eth0
+------------------------------------+
                  |
                  v
    bug.seed (<5 KB) -> `nemesis replay` & hash-locked `nemesis verify-fix`
```

Mocking syscalls in user space misses `mmap(MAP_SHARED)` writes, `ext4`/`XFS` journal ordering, and kernel page-cache writeback errors. Running a real Linux kernel over a userspace NBD block device catches every sector write, `fsync` barrier, and FUA flag from the outside, with zero modifications to the program under test. *(Live runs execute on a real Linux kernel with real thread scheduling rather than simulated determinism; `--exact-disk` replays the captured post-crash block image deterministically.)*

## What Nemesis catches

- **Any stateful Linux target (`[workload.byo]`):** HTTP APIs, gRPC or Unix-socket daemons, multi-container OCI pods (with Postgres/Redis sidecars), or `oneshot = true` CLIs and embedded DBs. A **4-part anti-tautology canary** (intact check, blank-disk canary, CSPRNG phantom-receipt canary, and kernel `inotify` receipt-read check) stops weak verify scripts from passing vacuously.
- **Real `ext4` and `XFS` + FIEMAP forensics:** Test the same `nemesis.toml` across `ext4` and `--fs xfs` without copying configs. Read-only `FS_IOC_FIEMAP` attribution separates `ext4` unwritten-extent kernel quirks from real application bugs.
- **External API & LLM stream chaos (`[[service.mocks]]`):** Declarative loopback chaos servers (including `stripe`, `openai-sse`, and `anthropic-sse` presets) inject TCP/SSE drops *after* external commit to catch duplicate charges, orphan external calls, and phantom DB records (`ExternalSideEffectDivergence`).
- **Anti-cheat fix verification (`nemesis verify-fix`):** Hash-locks `nemesis.toml`, BYO scripts, and the original `bug.seed`, evaluates 100% of the anchored causal barrier window on a live rebooted binary or container, and emits `verify-fix.trace.jsonl` on failure without overwriting `bug.seed`.
- **Guided search & multi-node clusters:** Multi-modal UCB1 fault search (`nemesis search`) and 3-node rootless cluster chaos (`nemesis cluster`) with Porcupine linearizability checking.

---

## Real bugs found

Across databases, workflow engines, and local AI infrastructure (0 false positives across more than 6,800 clean verification states), Nemesis has caught real crash-consistency and durability bugs in Ollama `v0.40.25`, 8 storage engines with committed `<2.5 KB` reproducers, 2 clean-restart durability bugs in Inngest `v1.57.0`, and missing-sync / full-disk bugs in `pueue`, `zoxide`, and `dufs`.

| Target | Upstream issue and root cause | Replay (`--exact-disk` / live) | Reproducer |
|---|---|---|---|
| **Ollama `v0.40.25`** | Reported ([`#20704`](https://github.com/ollama/ollama/issues/20704)): blob and manifest writers skip `Sync()` / dir `fsync` before `os.Rename`, leaving exact-size all-zero GGUF blobs and 0-byte manifests on Linux `ext4`/`XFS` power loss, breaking `ollama rm` (`500`), `/api/blobs`+`/api/create`, and shared-blob GC | `551 ms` / `1.97 s` (`ext4`), `5.26 s` (`XFS`) | [issue `#20704`](https://github.com/ollama/ollama/issues/20704) |
| **Qdrant `v1.20.4`** | Reported ([`#12243`](https://github.com/qdrant/qdrant/issues/12243)): WAL `view.flush()` `EIO` is not treated as fatal for the active segment, silently losing 4/4 acknowledged `?wait=true` points | `685 ms` (`--exact-disk`*) | [seed](docs/reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed) |
| **Prometheus TSDB `v3.17.0`** | Reported ([`#20932`](https://github.com/prometheus/prometheus/issues/20932)): `WL.Close()` swallows `fsync` `EIO`, promoting an all-zero checkpoint and deleting source WAL segments (3/5 series silently lost) | `446 ms` (`--exact-disk`*) | [seed](docs/reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed) |
| **Meilisearch `v1.60.2`** | Reported ([`#6813`](https://github.com/meilisearch/meilisearch/issues/6813)): index compaction calls `file.persist()` before `file.sync_all()`, leaving `data.mdb` all-zeros after a 1-shot `EIO` (4/4 docs lost) | `490 ms` / `1.34 s` | [seed](docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed) |
| **Weaviate `v1.41.3`** | Reported ([`#14378`](https://github.com/weaviate/weaviate/issues/14378)): `defer sink.Close()` discards `EIO` in `fsmSnapshot.Persist`, compacting Raft logs with an empty `snapshots/` dir (permanent boot panic) | `712 ms` / `5.74 s` | [seed](docs/reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed) |
| **DuckDB `v2.0.1`** | Broken in `v2.0.1` ([`#27837`](https://github.com/duckdb/duckdb/issues/27837), fixed on `main`): in-place Block-0 overwrite corruption under 4 KiB torn writes | `494 ms` / `1.07 s` | [seed](docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed) |
| **Valkey `9.2.2`** | Open [`#1148`](https://github.com/valkey-io/valkey/issues/1148#issuecomment-7849223894): `ext4` unwritten extent NUL-pads `incr.aof` after `BGREWRITEAOF` + power cut (`Bad file format`) | `411 ms` (`--exact-disk`*) | [seed](docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed) |
| **Tantivy `v0.27.0`** | Open [`#3276`](https://github.com/quickwit-oss/tantivy/issues/3276#issuecomment-7849263344): `save_metas()` omits `sync_directory()`, losing committed documents on power cut | `404 ms` / `801 ms` | [seed](docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed) |
| **Turso `v0.8.4` (MVCC)** | Broken in `v0.8.4` ([`#7480`](https://github.com/tursodatabase/turso/issues/7480), fixed on `main`): MVCC `wal_checkpoint(TRUNCATE)` truncates `.db-log` before `.db-wal` | `427 ms` / `846 ms` | [seed](docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed) |

*\*Qdrant, Prometheus TSDB, and Valkey use background flush threads or forked rewrites whose block ordering can shift by 1 to 2 writes across live runs; `--exact-disk` replays the committed `.cow.json` crashed ext4 image deterministically. Build the pinned target packs once with `./scripts/build-packs.sh --all` to replay any pack seed locally.*

Nemesis also reproduced two clean-restart durability bugs on the official **`inngest v1.57.0`** (`812aa64d1`, verified identical on `main`) release binary (full details in [docs/WEEK5_DISCLOSURES.md](docs/WEEK5_DISCLOSURES.md)):
- Graceful `SIGTERM` (`exit 0`) silently drops `HTTP 200 OK` events queued in `mempubsub` before SQLite persistence (related data point on open [`inngest/inngest#5335`](https://github.com/inngest/inngest/issues/5335#issuecomment-7849360810); `10/10` settled control passes).
- Reported ([`inngest/inngest#5492`](https://github.com/inngest/inngest/issues/5492)): self-hosted `inngest start` without `--redis-uri` never snapshots its in-memory Redis (`singleNodeServiceOpts` has been unassigned since PR `#2612` / `v1.8.2`), dropping 10 s `step.sleep` runs and idempotency keys across clean `SIGTERM` restarts.

---

## Build from source

```bash
# 1. Build the reproducible rootless Alpine guest kernel, ext4/XFS base disks, and DuckDB disk
./scripts/build-guest.sh

# 2. Build the CLI
cargo build --locked --release --bin nemesis

# 3. Replay a committed DuckDB v2.0.1 crash-corruption seed in ~0.5 s
./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk
```

<details>
<summary>More examples: container pods, guided fault search, HTTP ledger gate, and 3-node clusters</summary>

```bash
# Run the full rootless OCI container suite (Python 3.12 + SQLite WAL, Node 22 + official Postgres 18)
./scripts/verify-week6.sh

# Multi-modal UCB1 fault search (catches DuckDB #27837 in 1 boot / ~1.3 s under 4 KiB torn writes)
./target/release/nemesis search --target duckdb-wal-standard --ops 8 --checkpoint-every 2 --torn-4k --budget 20 --stop-on-fail

# Parallel KVM barrier sweep with nested crashes during recovery (0 false positives on SQLite 3.54.1)
./target/release/nemesis sweep --target sqlite-wal-full --bootstrap-durable --ops 12 --checkpoint-every 4 --torn-4k --nested-crash --jobs 6

# Zero-adapter Rust HTTP Payment Ledger PR gate (build the sample static binary first)
cargo build --locked --release --manifest-path examples/ai-pr-ledger-gate/http-ledger/ledger-api/Cargo.toml --target x86_64-unknown-linux-musl
./target/release/nemesis gate examples/ai-pr-ledger-gate/http-ledger/nemesis-pr-double-charge.toml --accel auto   # exits 2 + bug.seed
./target/release/nemesis gate examples/ai-pr-ledger-gate/http-ledger/nemesis-fixed.toml --accel auto             # exits 0

# Live 3-node rootless KVM cluster chaos on etcd v3.7.5 with Porcupine linearizability verification
./scripts/build-packs.sh etcd-cluster
./target/release/nemesis cluster \
  --tools-img .nemesis-cache/packs/etcd-cluster.img \
  --data-disk-img .nemesis-cache/guest/base-ext4-256m.img \
  --preset split-brain --cas-pct 20 --run-pack-verify

# Offline linearizability history check and seed inspection
./target/release/nemesis replay --check-history docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed
./target/release/nemesis inspect docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed
```

</details>

## Architecture

| Crate / directory | Role |
|---|---|
| `crates/nemesis-nbd` | Async Unix-socket NBD server, 512B CoW block store, 4 KiB torn writes, causal `EIO`/`ENOSPC` injection, `OpMarker` + flush-barrier recorder |
| `crates/nemesis-net` | Userspace L2 Ethernet switch over Unix sockets for multi-node partitions, packet drops, duplication, and delay |
| `crates/nemesis-vm` | Rootless QEMU `microvm` runner (`KVM`, `TcgFast`, `TcgIcount`), `ext4`/`XFS` boot, and `SIGKILL` power-cut harness |
| `crates/nemesis-oci` | Rootless `docker save` / `oci-archive` converter to deterministic LZ4 EROFS images |
| `crates/nemesis-guest-agent` | Static musl guest daemon: container pods (`CLONE_NEWNS \| CLONE_NEWPID`, `idle_init`), streaming `RunCommand` with `inotify` receipt watch, built-in `/usr/bin/nemesis-http` client, loopback HTTP/SSE chaos server, `FS_IOC_FIEMAP`, `-ENOSPC` disk fill, and `ext4`/`XFS` checks |
| `crates/nemesis-protocol` | Framed NDJSON control protocol (`PROTOCOL_VERSION = 10`) shared between host and guest |
| `crates/nemesis-search` | Multi-modal Cost-Aware UCB1 guided fault optimizer combining FIEMAP-guided CoW amnesia, live `EIO`, and `ENOSPC` |
| `crates/nemesis-oracle` | Sealed `TrialVerdict` + `--check-out check.md`, FIEMAP attribution, anti-cheat `verify-fix`, env-taint `Redactor`, BYO + mock divergence, Porcupine linearizability, ledger/webhook oracles, and `ddmin` shrinker |
| `crates/nemesis-cli` | `nemesis` CLI (`scan`, `skill`, `init`, `doctor`, `oci-import`, `gate`, `verify-fix`, `run`, `sweep`, `search`, `cluster`, `replay`, `inspect`) |
| `skills/nemesis/` | Optional zero-API-key ICM Agent Skill (`SKILL.md`, `onboard`/`hunt`/`repair` playbooks, 8 bug-class pattern cards, declarative mock templates) |
| `nemesis-action/` & `examples/` | GitHub Action PR gate plus runnable Python+SQLite, Node+Postgres 18, and Rust HTTP ledger examples |

## Documentation

- Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
- Agent Skill entry point: [skills/nemesis/SKILL.md](skills/nemesis/SKILL.md)
- Forensic write-ups and `debugfs` evidence: [DuckDB](docs/WEEK2_DUCKDB_HUNT.md), [Valkey / Tantivy / Turso MVCC](docs/WEEK3_HUNT.md), [Turso / Clusters / HTTP Ledger](docs/WEEK4_HUNT.md), [Qdrant / Prometheus / Meilisearch / Weaviate](docs/WEEK5_HUNT.md)
- Posted upstream disclosures (including Inngest `#5492` & `#5335`): [docs/WEEK5_DISCLOSURES.md](docs/WEEK5_DISCLOSURES.md)
- Workspace context map: [CONTEXT.md](CONTEXT.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
