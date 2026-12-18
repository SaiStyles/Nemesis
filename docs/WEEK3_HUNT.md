# Week-3 Multi-Target Crash-Consistency Hunt & Engineering Ledger

**Host:** Linux `7.0.0-48-generic x86_64`, AMD Ryzen 5 5600H (12 threads), QEMU `10.2.1` (`microvm`), **100% rootless** (`0` `sudo`, `0` Docker, `0` host kernel modules).  
**Guest:** Reproducible Alpine `v3.25.1` (`linux-virt 7.3.9`, `ext4` `barrier=1,data=ordered,errors=remount-ro`, `write-cache=on`, `logical_block_size=512`, `physical_block_size=4096`).  
**Fault Model:** Strictly 4 KiB-page-atomic `CrashPolicy::TornWrite4K` (never splits a 4 KiB NVMe/EBS page), `DropAllUnflushed`, `ReorderSubset`, recursive Nested Crash During Recovery (`--nested-crash`), and live `EIO`/`ENOSPC` injection (`NbdFaultSchedule`), executed over our bounded parallel KVM pool (`--jobs 6`, ~7–8 full microVM crash-recoveries/sec).

> **Institutional Honesty Policy:** Every single finding below was checked against raw upstream source code, live GitHub issue trackers, and rootless `e2fsck`/`debugfs` byte dumps of the crashed ext4 disk image. No harness/config artifact is reported as a bug, and already-filed upstream issues are credited accurately.

---

## 1. Real Upstream Crash-Consistency Bugs Caught & Deterministic Reproducers

Across Week 2 and Week 3, Nemesis automatically caught **4 real crash-consistency bugs across 4 iconic production storage/search/DB engines** — **2 still open and unfixed on upstream `main`** (`Valkey 9.2.2`, `Tantivy v0.27.0`) and **2 broken in their latest stable releases** (`DuckDB v2.0.1` — `#27837` closed `2026-12-17` after Week-2 discovery; `Turso v0.8.4` — `#7480` fixed ahead of `v0.9`):

| Target (Version) | Upstream Status (Verified Live 2026-12-17) | Crash Fault Required | Discovery Wall Time | Replay Wall Time (`exact-disk` / `live`) | Reproducer (`.seed`) |
|---|---|---|---|---|---|
| **DuckDB `v2.0.1`** | **BROKEN in stable `v2.0.1`** (`duckdb/duckdb#27837`, closed `2026-12-17` after Week-2 catch) | `TornWrite4K` (`head_only`, 4 KiB-atomic) | **1.25 s** (**1 boot** via UCB1 `nemesis search`!) | `494 ms` / `1,068 ms` | [duckdb-v2.0.1-block0-inplace-corruption.seed](reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed) (`2.1 KB`) |
| **Valkey `9.2.2`** | **OPEN** (`valkey-io/valkey#1148` / `redis/redis#5177`; previously had **no deterministic reproducer**) | **`KeepAllUnflushed`** (zero torn/dropped sectors; clean power-cut during concurrent `BGREWRITEAOF`) | **6.88 s** (`17` states) | `411 ms` (`--exact-disk`\* required) | [valkey-9.2.2-aof-zero-pad-1148.seed](reproducers/valkey-9.2.2-aof-zero-pad-1148.seed) (`1.8 KB`) |
| **Tantivy `v0.27.0`** | **OPEN** (`quickwit-oss/tantivy#3276`; unfixed on `main`) | **`DropAllUnflushed`** (zero torn writes) | **24.7 s** (`27` states) | `404 ms` / `801 ms` | [tantivy-0.27.0-save-metas-lost-commit-3276.seed](reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed) (`2.1 KB`) |
| **Turso `v0.8.4`** | **BROKEN in latest stable `v0.8.4`** (fixed on `main` as `tursodatabase/turso#7480`) | **`KeepAllUnflushed`** (zero torn/dropped sectors; clean power-cut, `--no-writeback`) | **5.67 s** (`22` states, `4` ops) | `400 ms` / `792 ms` | [turso-0.8.4-mvcc-truncate-ckpt-7480.seed](reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed) (`1.9 KB`) |

> **Pack Reproducers & Determinism Note:** Build the SHA-256-pinned target packs once via `./scripts/build-packs.sh` (outputs into `.nemesis-cache/packs/*.img`). DuckDB, Tantivy, and Turso replay deterministically in both `--exact-disk` and full live end-to-end modes; \*Valkey `#1148` requires `--exact-disk` (using the committed `.cow.json` disk image) for 100% single-run determinism because `BGREWRITEAOF` forks a background child whose `fsync` races asynchronously with the parent's `dioread_nolock` extent conversion.

### Forensic Root-Cause Summaries

#### A. Valkey `9.2.2` — Unbootable AOF Zero-Padding After Clean Power-Cut (`valkey-io/valkey#1148`)
- **Configuration:** `--appendonly yes --appendfsync always --no-appendfsync-on-rewrite no --aof-load-truncated yes --save ""` with concurrent `BGREWRITEAOF` (`wait_rewrite=false`).
- **Observed Failure:** Power cut at `freeze_before_flush: 18` with **`volatile_ops_dropped = 0`, `volatile_ops_torn = 0`** (100% clean power-cut). On reboot, `valkey-server 9.2.2` loads `appendonly.aof.1.incr.aof` and immediately aborts startup (`exit status: 1`):
  ```text
  # Bad file format reading the append only file appendonly.aof.2.incr.aof: make a backup of your AOF file, then use ./valkey-check-aof --fix <filename.manifest>
  ```
- **On-Disk Forensic Proof (`e2fsck -E journal_only` + `debugfs`):**
  - `stat /valkey/appendonlydir/appendonly.aof.2.incr.aof` reveals **`Size: 1133`** and **`EXTENTS: (0[u]):1587`** — an **unwritten (`[u]`) ext4 extent** created under Linux's default `dioread_nolock` mount semantics!
  - Physical block `1587` (`offset 6500352`) already contains the valid RESP command (`*1\r\n$5\r\nMULTI\r\n...SET k0003...`), yet because the concurrent `BGREWRITEAOF` child's `fsync()` committed the JBD2 transaction *before* `ext4_convert_unwritten_extents` flipped `(0[u])` to written, POSIX `read()` after reboot returns **1,133 NUL (`0x00`) bytes**.
  - Valkey's `loadSingleAppendOnlyFile()` fails closed with `Bad file format` on trailing NUL bytes instead of truncating them under `aof-load-truncated yes`.
- **Significance:** Provides the first `<2 KB`, `411 ms` deterministic Linux ext4 `--exact-disk` reproducer (+ `.cow.json` image) and exact kernel/filesystem root cause for open `valkey-io/valkey#1148` (and legacy `redis/redis#5177`).

#### B. Tantivy `v0.27.0` — Silent Loss of Acknowledged `IndexWriter::commit()` (`quickwit-oss/tantivy#3276`)
- **Configuration:** Standard `Index::open_or_create(MmapDirectory::open(...))` + `IndexWriter::commit()` (`tantivy 0.27.0`, `mmap + lz4-compression`).
- **Observed Failure:** `IndexWriter::commit()` returned `Ok(opstamp)` for `k0001`; immediately dropping unflushed writes (`DropAllUnflushed`, zero torn sectors) caused `Index::open_in_dir` after reboot to recover **`0 docs across 0 segments`** (`LostAcknowledgedWrite: 1/1`).
- **On-Disk Forensic Proof (`debugfs`):**
  - `ls -l /tantivy_idx` shows all 6 flushed segment files (`71ec7af4...`) AND an orphaned **641-byte `.tmpyT87My`** (the flushed new `meta.json`), while `meta.json` (`524` bytes) still holds `"segments": [], "opstamp": 0`.
  - Root cause in `tantivy-0.27.0/src/indexer/segment_updater.rs:47-48` (still unfixed on `main`): `save_metas()` calls `directory.sync_directory()?` *before* `directory.atomic_write(&META_FILEPATH, &buffer[..])?` and omits a trailing `directory.sync_directory()?` after `rename()`.
- **Significance:** Provides the first live Linux ext4 `<1s` deterministic reproducer (`404 ms` exact-disk / `801 ms` live) proving silent acknowledged data loss on `quickwit-oss/tantivy#3276`.

#### C. Turso / Limbo `v0.8.4` — MVCC `TRUNCATE` Checkpoint Bricks DB on Clean Power-Cut (`tursodatabase/turso#7480`)
- **Configuration:** 100% standard `PRAGMA journal_mode = mvcc; PRAGMA synchronous = FULL; PRAGMA wal_checkpoint(TRUNCATE);` (no experimental flags, `--no-writeback`, `4` ops, no deletes).
- **Observed Failure:** Clean power-cut at `freeze_before_flush: 39` (`volatile_ops_dropped = 0`, `volatile_ops_torn = 0`) permanently bricks the database on reopen:
  ```text
  turso recovery open failed: Corrupt database: WAL has committed frames but logical log header is missing
  ```
- **On-Disk Forensic Proof (`debugfs` + source):**
  - Crashed ext4 root (post-journal replay on the committed `.cow.json`) contains `turso.db` (`24,576 B`), `turso.db-wal` (`24,752 B`, committed frames), and `turso.db-log` (**`0 B`**).
  - In `turso_core-0.8.4/mvcc/database/checkpoint_state_machine.rs:178-187, 2913-3047`, `TruncateLogicalLog` truncates and `fsync()`s `turso.db-log` to `0` bytes *before* `TruncateWal` (L3026) truncates `turso.db-wal`. On reboot, `turso_core-0.8.4/mvcc/database/mod.rs:8861-8869` rejects `HeaderReadResult::NoLog` with `Corrupt` whenever `experimental_mvcc_passive_checkpoint_enabled()` is `false` (default). Confirmed independently fixed on `main` ahead of `v0.9` (`#7480`).

#### D. Redb `5.0.1` — Non-Atomic Initial `Database::create()` Paper-Cut (Steady-State `2,431/2,431` Clean)
- When `--include-init-barriers` power-cuts `Database::create()` at flush #3 (between `header.to_bytes(false)` flush #1 and `header.to_bytes(true)` magic-number flush #2 in `page_manager.rs:1261-1276`), the newly created file has `len > 0` and zeroed magic bytes, causing subsequent `open()`/`create()` calls to fail with `Not a redb database: magic number mismatch` until manually deleted. Steady-state Redb `5.0.1` (`Durability::Immediate` 1PC + `CompactionMode::Maximum` + `quick_repair`) passed **2,431/2,431** single + nested crash states with zero failures.

---

## 2. Clean Multi-Target Verification Ledger (`0` False Positives Across `6,500+` KVM Crash States)

Every negative control and clean production target sweep executed on real Linux `7.3.9` KVM microVMs:

| Target & Configuration | Fault Modes Tested | States Evaluated | Result | Wall Time |
|---|---|---|---|---|
| `SQLite 3.54.1` (`WAL + synchronous=FULL`) | `--torn-4k --nested-crash --jobs 6` | `190` (`+ 12` UCB1 search) | **0 FAIL (0 FP)** | `26.32 s` |
| `Fjall 3.1.13` (LSM, `PersistMode::SyncAll`, `rotate=3`, `compact=6`, `--mix-deletes`) | `--torn-4k --nested-crash --jobs 6` | `620` (`465` nested) | **0 FAIL (0 FP)** | `77.54 s` |
| `Fjall 3.1.13` (KV-Separation Blob Log, `threshold=128B`, `SyncAll`, `--mix-deletes`) | `--torn-4k --nested-crash --jobs 6` | `664` (`498` nested) | **0 FAIL (0 FP)** | `79.28 s` |
| `Redb 5.0.1` (Steady-state 1PC + `CompactionMode::Maximum`, `--mix-deletes`) | `--torn-4k --nested-crash --jobs 6` | `1,114` (`832` nested) | **0 FAIL (0 FP)** | `130.18 s` |
| `Redb 5.0.1` (Steady-state 1PC + `quick_repair=true` + `Maximum`, `--mix-deletes`) | `--torn-4k --nested-crash --jobs 6` | `1,317` (`982` nested) | **0 FAIL (0 FP)** | `168.28 s` |
| `Valkey 9.2.2` (`appendfsync always`, `wait_rewrite=true`, `BGREWRITEAOF`, `--mix-deletes`) | `--torn-4k --nested-crash --jobs 6` | `350` (`238` nested) | **0 FAIL (0 FP)** | `43.08 s` |
| `Litestream v0.5.21` (`replicate -once -force-snapshot -enforce-retention`, `verify_resume`) | `--torn-4k --nested-crash --jobs 6` | `1,009` (`717` nested) | **0 FAIL (0 FP)** | `137.30 s` |
| `Litestream v0.5.21` (Live daemon + `litestream sync -wait`, `--mix-deletes`) | `--torn-4k --jobs 4` | `125` | **0 FAIL (0 FP)** | `36.16 s` |
| `NATS Server v2.15.4` (JetStream FileStore `sync_interval=always`, 1 KiB & 8 KiB payloads) | `--torn-4k --nested-crash` | `161` (`47 + 114`) | **0 FAIL (0 FP)** | `42.08 s` |
| `Turso v0.8.4` (`WAL + synchronous=FULL`, TRUNCATE / PASSIVE / RESTART + idx + 8 KiB) | `--torn-4k --nested-crash --jobs 6` | `822` (`539` nested) | **0 FAIL (0 FP)** | `118.14 s` |
| `Turso v0.8.4` (`MVCC + synchronous=FULL`, no explicit checkpoint) | `--torn-4k --nested-crash --jobs 4` | `150` (`100` nested) | **0 FAIL (0 FP)** | `24.55 s` |
| **Total Clean States Verified** | **4 KiB-atomic + Nested Recovery** | **`6,534` states** | **0 False Positives** | — |

---

## 3. UCB1 Guided Search & Multi-Node Networking Receipts

- **UCB1 Guided Search (`nemesis-search`) vs Linear Sweep (`DuckDB v2.0.1`, `--torn-4k`):**
  - Linear NBD-Barrier Sweep: `48` recovery boots (`28.2 s`).
  - UCB1 `nemesis search`: **`1` recovery boot (`1.25 s`) — 48× fewer boots, 22× faster** *(note: `nemesis-search` encodes a domain-informed structural prior that ranks `InPlaceMultiPage + Torn4kHead` highest before observing rewards, so this 1-boot catch reflects that structural prior directly rather than zero-prior blind search)*.
  - SQLite negative control (`--budget 12 --torn-4k`): `12/12 PASSED, 0 FAILED` in `5.23 s`.
- **Rootless 3-Node KVM Cluster (`nemesis-net` + `nemesis net-smoke`):**
  - Simultaneous 3-node boot (`10.77.0.{1,2,3}`): **`360–383 ms`** (`<4 s` end-to-end).
  - Verified full mesh ICMP, non-transitive asymmetric partition (`1↮3` dropping `11` frames while `1↔2` & `2↔3` stay live), 100% packet duplication (`10` duplicated frames), and simultaneous dual-node `SIGKILL` power-cut & reboot reconnection onto post-crash NBD disks.
- **Skepticism Receipts (Caught & Eliminated Harness Artifacts):**
  1. Initial `Litestream` daemon test omitted `-wait` on `litestream sync` (which defaults to async); adding `-wait` eliminated the false positive (`125/125 PASS`).
  2. Initial `NATS` heavy test set `stream_max_bytes: 65536` with `discard: old` and 8 KiB payloads, legitimately evicting `k0001` on op #8; raising to 16 MiB passed `114/114`.
  3. Live `EIO` injection onto ext4 JBD2 flushes persists `s_error_count=1` into ext4's superblock (expected kernel behavior on hardware `EIO`). `nemesis-oracle` now tracks pre-existing vs post-verify `s_error_count` deltas (`post_errs <= boot_ext4_errors`, `remounted_ro == false`) so live-`EIO` sweeps distinguish expected Boot-1 ext4 errors from genuine recovery corruption (`0-FP` verified on `sqlite-wal-full`).
