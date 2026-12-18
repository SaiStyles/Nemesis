# Nemesis Week-4 Report: Distributed Chaos, Zero-Adapter HTTP Gate & Live Zero-Day Hunt

All experiments below were executed **100% rootless** on this host (`Linux x86_64`, AMD Ryzen 5 5600H, `/dev/kvm`, QEMU `10.2.1`, zero `sudo`, zero Docker, zero host `/dev/nbd0`). Every target binary is SHA-256 pinned in [scripts/build-packs.sh](../scripts/build-packs.sh).

---

## 1. Turso `v0.8.4` (`turso_core`) Checkpoint `EIO` Corruption — Independently Confirming `#12816` & `#11877`

- **Target:** `turso_core 0.8.4` (official crates.io release; also tested directly against open PR `#12816` head commit `5cc25a381907` / `turso_core 0.9.0-pre.7`).
- **Upstream Tracking & Live Verification on PR `#12816` (`5cc25a381907`):**
  - Open unmerged PRs **`tursodatabase/turso#12816`** (moving `restart_log_after_checkpoint` into `CheckpointPhase::RestartLog` after `SyncDbFile`), **`#11877`** (`PRAGMA wal_checkpoint` converting `EIO` into a SQL `busy=1` row at `vdbe/execute.rs:679-686`), and **`#12821`** already track checkpoint `fsync` error handling upstream.
  - **PR `#12816` confirmed fixed for single-attempt explicit `TRUNCATE`:** Sweeping 1-shot block `EIO` across writes `10..=45` on `5cc25a381907` (`retry_checkpoint_on_err=false`) produced **`0/36` corruptions** (see [WEEK5_DISCLOSURES.md](WEEK5_DISCLOSURES.md)).
  - **Separate `[code-reading]` observations on `5cc25a381907`:** `CommitState::AutoCheckpoint` (`core/storage/pager.rs:3578-3597`) logs and discards `SyncDbFile` errors, and four checkpoint/WAL sync completions (`pager.rs:5482-5511`, `wal.rs:5140-5144`, `wal.rs:5444-5455`, `mvcc/database/checkpoint.rs:3394-3431`) do not check `PRAGMA data_sync_retry = OFF` (`core/database.rs:3092`). *(Note: during retry testing on Linux `7.3.9-0-virt` ext4 we also observed a separate kernel-level behavior where ext4 left unwritten extents flagged `Uninit` after a prior writeback `EIO` even when rewritten and flushed; see [WEEK5_DISCLOSURES.md](WEEK5_DISCLOSURES.md).)*
- **Configuration (`v0.8.4` seed):** 100% durable defaults — `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA wal_checkpoint(TRUNCATE);` (with `retry_checkpoint_on_err=true`).
- **Failure Sequence on `v0.8.4`:**
  1. Nemesis injects a **single 1-shot NBD `EIO`** on write `#21` (`offset 6529024, len 16384` = pages 2–5 of `turso.db`) during `PRAGMA wal_checkpoint(TRUNCATE)`.
  2. Linux ext4 records the writeback error in `errseq_t`, marks the failed page-cache folios clean while leaving the underlying disk extents unwritten/zeroed, and returns `EIO` from `fsync(turso.db)`.
  3. On `v0.8.4`, `wal.checkpoint` restarts the log before `SyncDbFile` succeeds and leaves the connection alive. When the caller retries `PRAGMA wal_checkpoint(TRUNCATE)`, `fsync(turso.db)` returns `0`, `turso.db-wal` is truncated to `0` bytes, and all `4/4` writes were acknowledged.
  4. Rebooting into a fresh VM yields **`Corrupt database: Invalid page type: 0`** and **`4/4` acknowledged writes permanently lost** — with **`volatile_ops_total = 0`**.
- **Byte-Level `debugfs` Verification:** `turso.db` = `28,672 B` (7 × 4 KiB pages): Page 1 has valid SQLite header magic `0x53`; **Pages 2, 3, 4, 5 are `0/4096` non-zero bytes (100% zeroed)**; Pages 6–7 contain data; `turso.db-wal` = `0 B`.
- **Head-to-Head Control (`PostgreSQL 18.7`, `data_sync_retry=off`):** Under the exact same 1-shot NBD `EIO` during `CHECKPOINT` (`write #100`), PostgreSQL 18.7 immediately **PANICs** (`WARNING: terminating connection because of crash of another server process`), refusing to let a retry truncate WAL — textbook `fsyncgate` defense vs Turso's silent corruption.
- **Reproducer (`1,931 B`):** [turso-0.8.4-checkpoint-fsyncgate-eio.seed](reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed)
  - Negative control (no `EIO`, `retry_checkpoint_on_err=true`): **PASS** (`4/4`, `841ms`, `0` FP)
  - Live KVM replay: **`819ms`** (`kinds_match=true`, `exact_digest_match=true`)
  - `--exact-disk` KVM replay: **`402ms`** (`exact_digest_match=true`)
  - `--exact-disk --accel tcg` replay: **`7.55s`** (`exact_digest_match=true`)

```bash
nemesis replay docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed
nemesis replay --exact-disk docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed
```

---

## 2. Zero-Adapter HTTP Service AI-PR Merge Gate (`examples/ai-pr-ledger-gate/http-ledger/`)

Unmodified static musl Rust + `redb 5.0.1` HTTP/1.1 Payment Ledger API (`ledger-api`, **zero Nemesis imports, zero custom API fields, zero adapters**, 28-line `nemesis.toml` with **identical** `[workload]` and `[faults]` across all 5 PR configs — `ops=8`, `power_cut=true`, `network_chaos=true`, `torn_4k=true`, `branches_per_barrier=2`). Verified across all 5 bug modes on a 2-VM `nemesis-net` KVM topology (Server `10.77.0.1` + Client `10.77.0.10`) using real TCP-payload asymmetric blackholes (`block_after_tcp_payload`) and concurrent duplicate storms (`concurrent: 2`):

| Mode | Sunny-Day + Sequential Retry + Restart Unit Tests (`test-unit.sh`) | `nemesis gate` Verdict | Caught Violation | Gate Wall Time | Replay |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `fixed` (atomic `redb` tx + durable idemp table + `Durability::Immediate`) | **PASS (4/4)** | **PASS (`0` FP, 21/21 crash states)** | None | `8.70s` | — |
| `double-charge` (check-then-act TOCTOU race outside `tx_lock`) | **PASS (4/4)** | **EXIT 2 (BLOCKED)** | `IdempotencyViolation` (black-box balance reconciliation) | `2.91s` | live `2.96s` (`<5 KB` seed) |
| `mem-idemp` (RAM `HashSet` idempotency cache lost on crash) | **PASS (4/4)** | **EXIT 2 (BLOCKED)** | `IdempotencyViolation` (post-crash reboot retry) | `8.59s` | exact `497ms` (`<5 KB` seed) |
| `split-tx` (debit & credit in two transactions) | **PASS (4/4)** | **EXIT 2 (BLOCKED)** | `ConservationViolation` (`barrier_flush_17`, `delta=-100`) | `8.97s` | exact `416ms` (`<5 KB` seed) |
| `sync-off` (`Durability::None` skips fsync) | **PASS (4/4)** | **EXIT 2 (BLOCKED)** | `LostCommittedTransfer` | `4.14s` | exact `405ms` (`<5 KB` seed) |

---

## 3. Wave-1 Single-Node Crash-Consistency & Live-`EIO` Matrix

| Target (Pinned Version) | Modes / Faults Tested | States / Probes | Result | Notes |
| :--- | :--- | ---: | :--- | :--- |
| **Turso (`turso_core 0.8.4`)** | WAL `FULL` + 1-shot `EIO` (`write #21`) + retry | Live + Exact KVM/TCG | **BUG in `v0.8.4` (confirms open PR `#12816`, verified `0/36` on `5cc25a38`)** | Silent page 2–5 zeroing + WAL truncation (`Invalid page type: 0`); 0-FP control PASS |
| **PostgreSQL `18.7-r1`** (`--data-checksums`) | `io_method=io_uring` barrier sweep + `--mix-deletes` + live `EIO` (`w#40..160`) + SeqScan/IndexScan cross-check | 33 barrier states + 5 EIO | **PASS (`0` FP)** | `33/33` `io_uring` crash states clean (`27.7s`); PANICs cleanly on `EIO w#100` (`data_sync_retry=off`) |
| **Qdrant `v1.20.4`** (static musl) | `on_disk_payload` + `on_disk_vectors` + `io_uring` + live vector search + paginated scroll + `torn-4k` + `--nested-crash` + live `EIO` | 37 states + 8 EIO | **PASS (`0` FP)** | Sweep A `13/13` (`5.4s`), Sweep B `24/24` (`11.1s`, 12 nested recovery crashes), 8/8 EIO clean |
| **Fjall `3.1.13`** | KV-separation barrier sweep | 151 states | **PASS (`0` FP)** | Zero corruption or lost writes |
| **NATS `v2.15.4`** (`sync_interval=always`) | Live 1-shot `EIO` (`w#10..50`) | 5 EIO | **PASS (`0` FP)** | Safely refused ACK on `w#30`/`w#40` `EIO`; zero silent data loss |
| **Valkey `9.2.2`** (`appendfsync=always`) | Live 1-shot `EIO` (`w#5..30`) | 5 EIO | **PASS (`0` FP)** | Clean recovery across all EIO points |

---

## 4. Wave-2 3-Node Distributed Raft / Replication Chaos Matrix (`nemesis cluster`)

All cluster runs boot **4 live KVM microVMs** (`10.77.0.1..3` servers with independent CoW NBD disks + `10.77.0.10` Client VM) over `nemesis-net` in **`410–460ms`**, verified by our pure-Rust Wing-Gong/Porcupine linearizability oracle (Reads + Writes + atomic CAS):

| Cluster Target | Negative Control (`none`) | Chaos Presets (`split-brain`, `asym-partition`, `power-cut-leader`, `partition-and-cut`, `fsyncgate-eio`) | Deep Adversarial Hunts | Classification |
| :--- | :--- | :--- | :--- | :--- |
| **`etcd v3.7.5`** (3-node Raft, `--snapshot-count=8`, 256 MiB NBD ext4, bbolt meta FNV-1a64 verify) | **PASS** (`38/38 ok`, `3.39s`) | **5/5 PASS** (`0` FP; `split-brain` + bbolt verify `26/26 ok`, `4.07s`) | Dual-node `TornWrite4K` + partition: **PASS** (`57/62 ok`, `6.18s`); Full 3-node simultaneous datacenter `TornWrite4K` power-cut: **PASS** (`46/50 ok`, `6.67s`); Positive control (`unsafe_no_fsync=true`): **CAUGHT** live `bbolt` freelist corruption panic (`db.go:1300`) | Clean durable Raft + verified positive control |
| **`NATS v2.15.4`** (3-node JetStream `R=3` Raft, recursive JetStream file/meta verify) | **PASS** (`18/26 ok`, `5.57s`) | **5/5 PASS** (`0` FP) under `sync_interval=always` | Dual-node `TornWrite4K` + partition: **PASS** (`44/62 ok`, `9.90s`); Full 3-node datacenter power-cut (`sync_interval=always`): **PASS** (`35/50 ok`, `10.59s`); Shipped default `sync_interval=2m` datacenter power-cut: **CAUGHT** `LinearizabilityViolation` (`v2_2026` lost -> `Read==None`) | Clean under `sync_interval=always`; documented default-config footgun caught live |
| **`Valkey 9.2.2`** (Primary + 2 Replicas + Sentinel + `WAITAOF 1 1` + native `WATCH`/`MULTI`/`EXEC` CAS + `valkey-check-aof`) | **PASS** (`26/26 ok` at `--cas-pct 20`, `3.19s`) | **5/5 PASS** on short bursts (`0` FP) | Sustained 3.5s split-brain (`down_after_ms=400`, 110 ops, `--cas-pct 20`, `23` clean CAS ops, `0` Lua errors): **CAUGHT** live `LinearizabilityViolation` (`6.20s`, `<10ms` offline `--check-history`) — partitioned old primary served stale `"v26_555"` vs `op#96(Read=="v79_555")` | **Known Sentinel architecture behavior** (Jepsen-style textbook split-brain proof, NOT an unfiled CVE); saved in [valkey-9.2.2-sentinel-split-brain-stale-read.seed](reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed) |

---

## 5. Engine Bugs Caught & Root-Fixed (Self-Dogfooding + Blind-First 3-Worker Adversarial Audit)

1. **Porcupine Multi-Exit & Same-Client Ordering (`crates/nemesis-oracle/src/linearizability.rs`):** Propagates all reachable exit states across concurrency components, iterates all keys before reporting `BudgetExceeded`, enforces strict same-client process order on equal timestamps, and rejects inverted `return_ns < invoke_ns` intervals.
2. **Packer Symlink Confinement & `debugfs` Verification (`crates/nemesis-cli/src/pack.rs`):** Writes `debugfs` command scripts to a private `0o600` `O_EXCL` file in a sibling `0o700` directory outside staging (preventing symlink redirection), enforces relative symlink confinement + depth caps, uses valid `debugfs 1.47.4` `uid_hi`/`gid_hi` specifiers, and fails closed on unexpected `debugfs` stderr.
3. **NBD, Switch & Guest/VM Lifecycle Hardening (`nemesis-nbd`, `nemesis-net`, `nemesis-vm`, `nemesis-guest-agent`):** Fixed `QemuFrameReader` cancel-safety, real `block_after_tcp_payload` asymmetric response blackholes, separate atomic write/flush NBD fault latches, `PR_SET_PDEATHSIG(SIGKILL)` QEMU child reaping, nonblocking `POLLOUT` stdin multiplexing against pipe deadlocks, `MultiplexedVm` writer poison + disconnect-vs-timeout error typing, and zero-copy deferred barrier recording (`10×–50×` lower peak RAM).
4. **Ledger Oracle, Cluster & Adapter Soundness (`ledger.rs`, `cluster.rs`, `http_gate.rs`, `targets/rust-adapters`):** Added connected-component black-box subset-sum decomposition, payload-invariance & phantom-key enforcement, `BudgetExceeded` exit code `3`, native `WATCH`/`MULTI`/`EXEC` Valkey CAS + `valkey-check-aof` verify, bbolt meta-page FNV-1a64 checksum verify, Qdrant live search + paginated scroll verify, and PostgreSQL 18 SeqScan vs B-tree IndexScan + log checksum verify.
