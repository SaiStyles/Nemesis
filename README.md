<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
  <img alt="Nemesis: Rootless Linux microVM crash-consistency and fault injection" src="docs/assets/banner-dark.svg" width="100%">
</picture>

<br/><br/>

[![CI](https://img.shields.io/github/actions/workflow/status/SaiStyles/Nemesis/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/SaiStyles/Nemesis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SaiStyles/Nemesis?style=flat-square&color=f97316)](https://github.com/SaiStyles/Nemesis/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-3b82f6?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Linux_x86__64-KVM_%2F_TCG-6366f1?style=flat-square)](#install)
[![Filesystems](https://img.shields.io/badge/filesystems-ext4_%2B_XFS-10b981?style=flat-square)](#what-nemesis-catches)

<p>
  <a href="#install"><b>Install</b></a> &middot;
  <a href="#quickstart"><b>Quickstart</b></a> &middot;
  <a href="#how-it-works"><b>How it works</b></a> &middot;
  <a href="#real-bugs-found-and-reproduced"><b>Real bugs</b></a> &middot;
  <a href="#architecture"><b>Architecture</b></a>
</p>

</div>

Nemesis runs your unmodified app inside ~350 ms Linux microVMs on real `ext4` and `XFS` disks with no `sudo`, no Docker daemon, and no code changes. It tests your service against sudden power cuts, 4 KiB torn writes, disk `EIO` and full-disk `-ENOSPC`, slow-disk pre-commit stalls, wall-clock jumps, zero-signal cgroup v2 process freezes, hypervisor vCPU pauses, CPU throttling, memory pressure and OOMKills, gray-failure links (jitter, Gilbert-Elliott burst loss, MSS clamping, RFC-5961 mid-flight `TCP RST`), and mid-stream external API or LLM SSE drops. It also snapshots warm VMs into ~10 ms Depth-1 CoW forks (~50 ms restore) for coverage-guided multiverse hunting, evaluates Antithesis-style property assertions (`always`/`sometimes`/`reachable`/`unreachable`), and renders offline interactive HTML reports. When a service loses acknowledged data, corrupts storage, violates linearizability, or double-charges an external API, Nemesis saves a `<5 KB` `bug.seed` (and a `.cow.json` crashed-disk sidecar) that replays the exact crashed disk in under a second on any Linux machine or in GitHub Actions.

<p align="center">
  <img src="docs/assets/demo.gif" alt="Nemesis 17-second terminal demo: Qdrant #12243 accepted bug replay (770ms), Restic #22294 pure power-cut revoked-key resurrection, and live KVM HTTP payment ledger PR gate" width="100%">
</p>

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

### Option 1: Drive it from your coding agent

Once `install.sh` finishes, open any stateful repo in Claude Code, Cursor, Codex, or Gemini and just ask:

- Everyday prompt:
  > "Test this repo with `nemesis` for any real crash or data-loss bugs. If you find one, fix it and prove the fix works."
- Targeted prompt (specific filesystems and fault modes):
  > "Use `nemesis` to run power-cut, `EIO`, and `ENOSPC` gates on both `ext4` and `XFS`, inspect `check.md` and `trace.jsonl`, fix any root cause, and prove it with hash-locked `nemesis verify-fix`."

> [!TIP]
> You do not need to mention any skill path or flags in your prompt. `nemesis --help` and `nemesis doctor` point coding agents straight to the bundled skill (`~/.nemesis-cache/skills/nemesis/SKILL.md`), with no API keys inside Nemesis and no skill files committed to your repo.

In blind runs with no repo hints across `Nukesor/pueue`, `ajeetdsouza/zoxide`, and `sigoden/dufs`, coding agents onboarded each codebase cold from a plain prompt like the first one above, caught real cross-filesystem data-loss and full-disk bugs, fixed them, and passed hash-locked `nemesis verify-fix` plus fresh `ext4` and `XFS` gates.

### Option 2: Run it yourself (CLI or GitHub CI)

If you want to run Nemesis by hand without a coding agent, scaffold a config in your repo first:

```bash
# Inspect what files, DBs, and containers the repo uses
nemesis scan . --json

# Generate nemesis.toml, starter workload/verify scripts, and a GitHub workflow
nemesis init --container        # or: nemesis init --binary ./target/release/my-app
```

Then finish two quick steps:
1. For `--container`, build and save your image to `.nemesis-app.tar`:
   `docker build --platform linux/amd64 -t my-app:nemesis . && docker save my-app:nemesis -o .nemesis-app.tar`
2. Put your real write commands in `.nemesis/scripts/workload.sh` and your post-crash checks in `.nemesis/scripts/verify.sh` (the guest VM includes `nemesis-http` for HTTP endpoints; run `nemesis skill` if you want examples).

Run the gate locally across filesystems and fault modes:

```bash
nemesis gate nemesis.toml --accel auto                                       # ext4 power cuts + torn writes
nemesis gate nemesis.toml --fs xfs --accel auto                              # same test on XFS
nemesis gate nemesis.toml --disk-eio --accel auto                            # disk I/O errors
nemesis gate nemesis.toml --enospc --accel auto                              # full-disk (-ENOSPC)
nemesis gate nemesis.toml --clock-step 60000 --cpu-freeze-ms 250 \
  --cpu-throttle-pct 25 --slow-disk-ms 60 --report-out report.html           # live non-fsync chaos + HTML report
nemesis hunt --config nemesis.toml --branches 9 --jobs 4 --out hunt-out      # adaptive Depth-1 CoW multiverse hunt (binaries & OCI pods)
nemesis report hunt-out --out report.html                                    # offline interactive HTML DAG report
```

If a gate catches a bug (`exit 2`), replay the exact crashed disk in under a second, then verify your fix against the original seed:

```bash
# Replay the exact crashed disk
nemesis replay bug.seed --exact-disk

# Verify your fix (hash-locks config, scripts, and bug.seed so the test cannot be weakened)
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
        uses: SaiStyles/Nemesis/nemesis-action@v0.5.0
        with:
          config: nemesis.toml
          accel: auto
          version: "v0.5.0"
          comment: "true"
```

</details>

---

## How it works

```mermaid
flowchart LR
    subgraph HOST["Host (100% rootless)"]
        direction TB
        NBD["nemesis-nbd (Unix NBD)<br/>512B CoW snapshots, barriers<br/>4 KiB torn writes, EIO, ENOSPC, slow-disk"]
        NET["nemesis-net (L2 switch)<br/>partitions, jitter, burst loss, MSS clamp, TCP RST"]
    end

    subgraph GUEST["Guest microVM (~350 ms boot, ~50 ms CoW forks)"]
        direction TB
        KERN["Real Linux kernel (ext4 / XFS)<br/>mmap(MAP_SHARED), fsync, cgroup v2 freeze/OOM, clock jumps"]
        APP["Unmodified binary or OCI pod<br/>loopback HTTP/SSE mocks &amp; property assertions"]
    end

    SEED["bug.seed (&lt;5 KB) + .cow.json<br/>nemesis replay &amp; hash-locked verify-fix"]

    NBD <-->|"virtio-blk"| KERN
    NET <-->|"eth0"| APP
    KERN --- APP
    NBD --> SEED

    style HOST fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#e0e7ff
    style NBD fill:#312e81,stroke:#818cf8,color:#f8fafc
    style NET fill:#312e81,stroke:#818cf8,color:#f8fafc
    style GUEST fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#d1fae5
    style KERN fill:#065f46,stroke:#34d399,color:#f8fafc
    style APP fill:#065f46,stroke:#34d399,color:#f8fafc
    style SEED fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#ffedd5
```

Mocking syscalls in user space misses `mmap(MAP_SHARED)` writes, `ext4`/`XFS` journal ordering, and kernel page-cache writeback errors. Running a real Linux kernel over a userspace NBD block device lets Nemesis observe every sector write, `fsync` barrier, and FUA flag from the outside without changing the target program.

> [!NOTE]
> Live runs execute on a real Linux kernel with real thread scheduling rather than simulated determinism. `--exact-disk` replays the captured post-crash disk image bit-identically.

## What Nemesis catches

- Any stateful Linux target via `[workload.byo]`, `[workload.webhook]`, `[workload.http]`, or `[workload.fuzz]`: HTTP APIs, S3/MinIO quoted-MD5 ETag CAS endpoints (`@http-stateful` true multi-client concurrent `If-Match` linearizability fuzzer with `--exact-disk` replay), gRPC or Unix-socket daemons, multi-container OCI pods with Postgres or Redis sidecars, or `oneshot = true` CLIs and embedded DBs. A 4-part anti-tautology canary (intact check, blank-disk canary, CSPRNG phantom-receipt canary, and kernel `inotify` receipt-read check) stops broken verify scripts from passing on empty or fake data.
- Cross-filesystem bugs on real `ext4` and `XFS`: run the exact same `nemesis.toml` on `ext4` and `--fs xfs` without copying configs. Read-only `FS_IOC_FIEMAP` checks separate `ext4` unwritten-extent kernel quirks from real application bugs.
- Non-`fsync` and gray-failure chaos: wall-clock jumps (`--clock-step`), zero-signal cgroup v2 process freezes (`--cpu-freeze-ms`), QMP hypervisor vCPU pauses, CPU throttling (`--cpu-throttle-pct`), memory pressure and OOMKills (`--mem-pressure-pct`, `--oom-kill` with automatic service restart on persistent `/mnt/data` preserving pre-OOM mock logs), pre-commit slow-disk NBD stalls (`--slow-disk-ms`), and L2/L4 gray-link chaos (jitter, Gilbert-Elliott burst loss, token-bucket bandwidth caps, RFC-1624 MSS clamping, and RFC-5961 mid-flight `TCP RST`).
- Depth-1 CoW multiverse hunting and Antithesis-style properties: snapshot a warm VM (including real `[service]` binaries and OCI container pods via `nemesis hunt --config nemesis.toml`) in ~10 ms (`x-ignore-shared`/`mapped-ram`), fan out parallel `MAP_PRIVATE` CoW forks in ~50 ms, steer waves adaptively via UCB1 driven by 2-run anti-noise 64 KiB coverage calibration (zero-instrumentation Tier-C + optional atomic live SanCov via `sdk/cov/`) and `sometimes`-guidance minimization, check 5-modality property assertions (`always`, `always_or_unreachable`, `sometimes`, `reachable`, `unreachable`) across both Boot-1 and Boot-2 crash-recovery VMs with zero-dep single-file SDKs in `sdk/{rust,go,python,ts,c}/`, and inspect causal swimlanes and multiverse DAGs in zero-CDN interactive HTML reports (`nemesis report`).
- External API and LLM stream divergence via `[[service.mocks]]`: loopback chaos servers (including `stripe`, `openai-sse`, and `anthropic-sse` presets, plus `drip_bytes` and `half_close_after_bytes`) drop TCP or SSE streams after external commit to catch duplicate charges, orphan external calls, and phantom DB records (`ExternalSideEffectDivergence`).
- Regression-proof fixes via `nemesis verify-fix`: hash-locks `nemesis.toml`, BYO scripts, and the original `bug.seed`, evaluates every barrier in the bug's window on a live rebooted binary or container (plus `>= 3` independent live attempts on non-storage live-chaos seeds), and writes `verify-fix.trace.jsonl` on failure without overwriting `bug.seed`.
- Guided fault search and multi-node clusters: UCB1 fault search (`nemesis search`) and 3-node rootless cluster chaos (`nemesis cluster`, including `clock-skew`, `gc-pause-leader`, `vm-pause-leader`, `slow-disk-leader`, `gray-link-quorum`, `oom-node`, and `tcp-rst-storm` presets) with Porcupine linearizability checks.

---

## Real bugs found and reproduced

Across databases, backup tools, workflow engines, and local AI infrastructure (0 false positives across more than 6,800 clean verification states), Nemesis has found **7 new upstream bugs** (filed by us) and independently reproduced or extended **6 known upstream bugs**, plus local blind coding-agent runs on `pueue`, `zoxide`, and `dufs`.

### New bugs found and filed upstream

| Target | Upstream issue and root cause | Replay (`--exact-disk` / live) | Reproducer |
|---|---|---|---|
| **Restic `v0.20.0`** | Filed ([`#22294`](https://github.com/restic/restic/issues/22294), fix PR [`#22296`](https://github.com/restic/restic/pull/22296) open): local backend `removeFile()` omits `fsyncDir()`, so power cuts after `exit 0` resurrect revoked password keys (`key passwd`), removed locks (`unlock`/`backup`/`forget`/`prune`, blocking later runs with `exit 11`), forgotten snapshots, and pruned old indexes/packs on Linux `ext4` and `XFS` | `0.9 s`–`3.4 s` / `8.4 s`–`23.4 s` | [issue `#22294`](https://github.com/restic/restic/issues/22294) |
| **Ollama `v0.40.25`** | Filed ([`#20704`](https://github.com/ollama/ollama/issues/20704), fix PRs [`#20706`](https://github.com/ollama/ollama/pull/20706)/[`#20708`](https://github.com/ollama/ollama/pull/20708) open): blob and manifest writers skip `Sync()` / dir `fsync` before `os.Rename`, leaving exact-size all-zero GGUF blobs and 0-byte manifests on Linux `ext4`/`XFS` power loss, breaking `ollama rm` (`500`), `/api/blobs`+`/api/create`, and shared-blob GC | `551 ms` / `1.97 s` (`ext4`), `5.26 s` (`XFS`) | [issue `#20704`](https://github.com/ollama/ollama/issues/20704) |
| **Qdrant `v1.20.4`** | Filed & accepted ([`#12243`](https://github.com/qdrant/qdrant/issues/12243), labeled `bug` + `accepted`, fix PRs [`#12398`](https://github.com/qdrant/qdrant/pull/12398)/[`#12409`](https://github.com/qdrant/qdrant/pull/12409) open): WAL `view.flush()` `EIO` is not treated as fatal for the active segment, silently losing 4/4 acknowledged `?wait=true` points | `685 ms` (`--exact-disk`*) | [seed](docs/reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed) |
| **Prometheus TSDB `v3.17.0`** | Filed & acknowledged ([`#20932`](https://github.com/prometheus/prometheus/issues/20932), fix PRs [`#20934`](https://github.com/prometheus/prometheus/pull/20934)/[`#20935`](https://github.com/prometheus/prometheus/pull/20935) open): `WL.Close()` swallows `fsync` `EIO`, promoting an all-zero checkpoint and deleting source WAL segments (3/5 series silently lost) | `446 ms` (`--exact-disk`*) | [seed](docs/reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed) |
| **Meilisearch `v1.60.2`** | Filed ([`#6813`](https://github.com/meilisearch/meilisearch/issues/6813)): index compaction calls `file.persist()` before `file.sync_all()`, leaving `data.mdb` all-zeros after a 1-shot `EIO` (4/4 docs lost) | `490 ms` / `1.34 s` | [seed](docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed) |
| **Weaviate `v1.41.3`** | Filed ([`#14378`](https://github.com/weaviate/weaviate/issues/14378), fix PR [`#14387`](https://github.com/weaviate/weaviate/pull/14387) open): `defer sink.Close()` discards `EIO` in `fsmSnapshot.Persist`, compacting Raft logs with an empty `snapshots/` dir (permanent boot panic) | `712 ms` / `5.74 s` | [seed](docs/reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed) |
| **Inngest `v1.57.0`** | Filed & triaged ([`#5492`](https://github.com/inngest/inngest/issues/5492), tracked as `EXE-2566`, independently reproduced on `v1.59.0`, fix PR [`#5517`](https://github.com/inngest/inngest/pull/5517) open): self-hosted `inngest start` without `--redis-uri` never snapshots its in-memory Redis (`singleNodeServiceOpts` has been unassigned since PR `#2612` / `v1.8.2`), dropping 10 s `step.sleep` runs and idempotency keys across clean `SIGTERM` restarts | clean `SIGTERM` | [disclosures](docs/WEEK5_DISCLOSURES.md) |

### Known upstream bugs independently reproduced

These existing upstream issues were originally reported by others. We used Nemesis to independently confirm or extend them on current releases or capture `<2.5 KB` regression seeds:

| Target | Upstream issue (reported by others) and Nemesis reproduction | Replay (`--exact-disk` / live) | Reproducer |
|---|---|---|---|
| **Restic `v0.20.0`** | Open [`#21940`](https://github.com/restic/restic/issues/21940) / PR [`#21951`](https://github.com/restic/restic/pull/21951#issuecomment-7922756432) (extended with single-process power-loss repro on `ext4` and `XFS`; author independently reproduced and updated PR `#21951` to add `f.Sync()`): un-fsynced `cache.New()` leaves 0-byte `version` (bricking cached commands) and 0-byte `CACHEDIR.TAG` (breaking `--exclude-caches`) | `473 ms` (`--exact-disk`) | [PR `#21951` note](https://github.com/restic/restic/pull/21951#issuecomment-7922756432) |
| **Valkey `9.2.2`** | Open [`#1148`](https://github.com/valkey-io/valkey/issues/1148#issuecomment-7849223894) (confirmed still reproduces on `9.2.2`): `ext4` unwritten extent NUL-pads `incr.aof` after `BGREWRITEAOF` + power cut (`Bad file format`) | `411 ms` (`--exact-disk`*) | [seed](docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed) |
| **Tantivy `v0.27.0`** | Open [`#3276`](https://github.com/quickwit-oss/tantivy/issues/3276#issuecomment-7849263344) (confirmed still reproduces on `v0.27.0`): `save_metas()` omits `sync_directory()`, losing committed documents on power cut | `404 ms` / `801 ms` | [seed](docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed) |
| **Inngest `v1.57.0`** | Open [`#5335`](https://github.com/inngest/inngest/issues/5335#issuecomment-7849360810) (added graceful `SIGTERM` data point on `v1.57.0`): `exit 0` drops `HTTP 200 OK` events queued in `mempubsub` before SQLite persistence (`10/10` settled control passes) | clean `SIGTERM` | [disclosures](docs/WEEK5_DISCLOSURES.md) |
| **DuckDB `v2.0.1`** | Closed [`#27837`](https://github.com/duckdb/duckdb/issues/27837) (fixed on `main`; reproduced locally on `v2.0.1`): in-place Block-0 overwrite corruption under 4 KiB torn writes | `494 ms` / `1.07 s` | [seed](docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed) |
| **Turso `v0.8.4` (MVCC)** | Closed [`#7480`](https://github.com/tursodatabase/turso/issues/7480) (fixed on `main`; reproduced locally on `v0.8.4`): MVCC `wal_checkpoint(TRUNCATE)` truncates `.db-log` before `.db-wal` | `427 ms` / `846 ms` | [seed](docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed) |

*\*Qdrant, Prometheus TSDB, and Valkey use background flush threads or forked rewrites whose block ordering can shift by 1 to 2 writes across live runs; `--exact-disk` replays the committed `.cow.json` crashed ext4 image deterministically. Build the pinned target packs once with `./scripts/build-packs.sh --all` to replay any pack seed locally.*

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

# Adaptive Depth-1 CoW multiverse hunt on a real OCI container pod (~9 ms snapshot, ~50 ms parallel forks)
./target/release/nemesis hunt --config examples/python-fastapi-gate/nemesis-fixed.toml --branches 9 --jobs 4 --out /tmp/hunt-fastapi
./target/release/nemesis hunt --config examples/python-fastapi-gate/nemesis-buggy-sync-off.toml --branches 9 --jobs 4 --out /tmp/hunt-buggy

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
| `crates/nemesis-nbd` | Async Unix-socket NBD server, 512B CoW block store, `LiveBlockState` cloning, 4 KiB torn writes, causal `EIO`/`ENOSPC` + pre-commit delay/hang/throttle stalls, `OpMarker` + flush-barrier recorder |
| `crates/nemesis-net` | Userspace L2 Ethernet switch over Unix sockets: partitions, FIFO jitter/reorder, Gilbert-Elliott burst loss, token-bucket rate caps, variable-IHL port filter, RFC-1624 MSS clamp, and RFC-5961 mid-flight `TCP RST` |
| `crates/nemesis-vm` | Rootless QEMU `microvm` runner (`KVM`, `TcgFast`, `TcgIcount`), async QMP client, Depth-1 Golden RAM snapshots & ~50 ms `MAP_PRIVATE` CoW forks, live `nemesis.props` stream, `ext4`/`XFS` boot, and `SIGKILL` power-cut harness |
| `crates/nemesis-oci` | Rootless `docker save` / `oci-archive` converter to deterministic LZ4 EROFS images |
| `crates/nemesis-guest-agent` | Static musl guest daemon: cgroup v2 target isolation (`freeze`/`cpu.max`/`memory.high`/`memory.max`/PSI), live `inotify` property forwarder & SanCov SHM reader, container pods (`CLONE_NEWNS \| CLONE_NEWPID`, `idle_init`), streaming `RunCommand` with `inotify` receipt watch, built-in `/usr/bin/nemesis-http` client, loopback HTTP/SSE chaos server, `FS_IOC_FIEMAP`, `-ENOSPC` disk fill, and `ext4`/`XFS` checks |
| `crates/nemesis-protocol` | Framed NDJSON control protocol (`PROTOCOL_VERSION = 11`) shared between host and guest |
| `crates/nemesis-search` | Multi-modal Cost-Aware UCB1 guided fault optimizer + 64 KiB AFL-style `CoverageCorpus` with 2-run anti-noise calibration, Entropic rarity, and `sometimes` guidance minimization |
| `crates/nemesis-oracle` | Sealed `TrialVerdict` (`SCHEMA_VERSION = 3`) + `--check-out check.md`, 5-modality `PropertyLedger`, Depth-1 multiverse `hunt`, `@http-stateful` / S3 CAS fuzzer, zero-CDN interactive HTML report (`report_html`), FIEMAP attribution, anti-cheat `verify-fix`, env-taint `Redactor`, BYO + mock divergence, Porcupine linearizability, ledger/webhook oracles, and `ddmin` shrinker |
| `crates/nemesis-cli` | `nemesis` CLI (`scan`, `skill`, `init`, `doctor`, `oci-import`, `gate`, `hunt`, `report`, `verify-fix`, `run`, `sweep`, `search`, `cluster`, `replay`, `inspect`) |
| `sdk/` | Zero-dep single-file property assertion SDKs (`rust`, `go`, `python`, `ts`, `c`) and atomic live SanCov runtimes (`sdk/cov/`) |
| `skills/nemesis/` | Optional zero-API-key ICM Agent Skill (`SKILL.md`, `onboard`/`hunt`/`repair` playbooks, 8 bug-class pattern cards, declarative mock templates) |
| `nemesis-action/` & `examples/` | GitHub Action PR gate plus runnable Python+SQLite, Node+Postgres 18, and Rust HTTP ledger examples |

## Documentation

- Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
- Agent Skill entry point: [skills/nemesis/SKILL.md](skills/nemesis/SKILL.md)
- Forensic write-ups and `debugfs` evidence: [DuckDB](docs/WEEK2_DUCKDB_HUNT.md), [Valkey / Tantivy / Turso MVCC](docs/WEEK3_HUNT.md), [Turso / Clusters / HTTP Ledger](docs/WEEK4_HUNT.md), [Qdrant / Prometheus / Meilisearch / Weaviate](docs/WEEK5_HUNT.md)
- Posted upstream disclosures (including Inngest `#5492` & `#5335`): [docs/WEEK5_DISCLOSURES.md](docs/WEEK5_DISCLOSURES.md)
- Workspace context map: [CONTEXT.md](CONTEXT.md)

## Support and audits

Nemesis CLI and `nemesis-action` are Apache-2.0 open source. If your team wants hosted high-parallelism KVM CI sweeps or a fixed-scope crash-consistency audit on a database, ledger, or stateful backend, open an issue or reach out via [@SaiStyles](https://github.com/SaiStyles).

## License

Apache-2.0. See [LICENSE](LICENSE).
