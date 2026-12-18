# Nemesis Week-5 Hunt Report — True `-ENOSPC` (`FillDisk`), Cluster Barrier Actions, & 5 Previously Unfiled Production Zero-Days

**Date:** `2026-12-18`  
**Environment:** Linux x86_64 (`/dev/kvm` + deterministic `TCG -icount`), 100% rootless (zero `sudo`, zero Docker, zero host kernel modules).  
**Protocol:** Framed `nemesis.ctl` **v7** (`FillDisk` / `ReleaseDisk` true guest ext4 `-ENOSPC` + `ClusterFaultAction::{FillDisk, ReleaseDisk, PowerCutOnFlush, BlockAfterTcpPayload}`).

---

## Executive Summary

In Week 5, Nemesis extended its fault engine with **true guest-side Linux `-ENOSPC` (`FillDisk` / `ReleaseDisk`)** via `fstatvfs` + block-size-aware `fallocate` with `fstat`/`ftruncate` overshoot reconciliation (covering UID-0 reserved blocks without remounting ext4 read-only and decoupling recovery space cleanup from pre-crash `NBD_CMD_FLUSH` barriers) plus atomic relative `PowerCutOnFlush` / `BlockAfterTcpPayload` cluster chaos actions.

Running unmodified upstream Linux binaries (plus Prometheus's official Go `tsdb` module) inside Nemesis's rootless microVM caught **5 previously unfiled production durability and crash-consistency bugs**:

| # | Target (Version) | Upstream Issue Check (`2026-12-18`) | Fault Trigger (Zero Torn/Dropped Sectors!) | Impact | Negative Control (1:1, 0 FP) | Replay (Live KVM / `--exact-disk` KVM / TCG) | Reproducer (`<2.1 KB`) |
|---|---|---|---|---|---|---|---|
| 1 | **Qdrant `v1.20.4`** | `0` open/closed | 1-shot `EIO` (`write #179`) + abrupt crash (`SIGKILL` before segment flush, `KeepAllUnflushed`, `0` dropped/torn) | Silent permanent loss of **4/4** HTTP `200 OK` points (`0` warnings on boot) | **PASS** (`4/4`, `32 KiB`, `KeepAllUnflushed`, `1.41s`) | `--exact-disk` (`685ms` / `11.89s`)\* | [qdrant-1.20.4-wal-flush-offset-eio.seed](reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed) |
| 2 | **Prometheus TSDB `v3.17.0`** | `0` open/closed | 1-shot `EIO` (`write #16`) + clean `db.Close()` + `KeepAllUnflushed` (`0` dropped/torn) | Silent permanent loss of **3/5** committed series (`integrity_ok=true`, 0 warnings) | **PASS** (`5/5`, `0.84s`) | `--exact-disk` (`446ms` / `8.05s`)\* | [prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed](reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed) |
| 3 | **Garage `v2.6.0`** (S3 OSS) | `0` open/closed for `Persister` `O_TRUNC` (related `#1150`/`#1158` swallowed save errors) | **True `-ENOSPC`** (`FillDisk` + `ReleaseDisk`, zero `EIO`, clean `SIGTERM`, `KeepAllUnflushed`) | `cluster_layout` truncated to `4096 B` -> layout wiped to v0 -> **HTTP 500 `Layout not ready`** outage (**5/5** S3 objects inaccessible) | **PASS** (`5/5`, `2.95s`) | **`3.04s`** / `1.49s` / `12.03s` | [garage-2.6.0-persister-otrunc-enospc.seed](reproducers/garage-2.6.0-persister-otrunc-enospc.seed) |
| 4 | **Meilisearch `v1.60.2`** | `0` open/closed | 1-shot `EIO` (`write #126`) + clean `SIGTERM` + `KeepAllUnflushed` (`0` dropped/torn) | `data.mdb` (`49,152 B`) left all-zeros on unwritten extent `(0-11[u])` -> **HTTP 500 `invalid_store_file`**, **4/4** docs lost | **PASS** (`4/4`, `1.32s`) | **`1.34s`** / `490ms` / `8.96s` | [meilisearch-1.60.2-compact-persist-before-fsync-eio.seed](reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed) |
| 5 | **Weaviate `v1.41.3`** | `0` open/closed | 1-shot `EIO` (`write #125`) + clean `SIGTERM` + `KeepAllUnflushed` (`0` dropped/torn) | `raft/snapshots/` empty + logs `1..6` compacted away -> permanent `raft.NewRaft()` panic (`log not found`), **5/5** collections inaccessible | **PASS** (`5/5`, `6.68s`) | **`5.74s`** / `712ms` / `14.49s` | [weaviate-1.41.3-raft-snapshot-defer-close-eio.seed](reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed) |

\*Qdrant (`create_collection` background threads) and Prometheus TSDB (background `wlog.WL` flush actor goroutine) exhibit ±1–2 block-write ordering variance during live KVM execution, so `--exact-disk` (replaying the committed `.cow.json` crashed ext4 image bit-for-bit) guarantees 100% single-run determinism. Garage, Meilisearch, and Weaviate reproduce 100% deterministically **both** live end-to-end (`nemesis replay <seed>`) and via `--exact-disk` (KVM & TCG).

Notice the cross-system pattern: **none of these 5 zero-days require torn writes or dropped sectors** (`KeepAllUnflushed`, `volatile_ops_dropped = 0`, `volatile_ops_torn = 0`). Four of the five (Prometheus TSDB, Garage, Meilisearch, Weaviate) reproduce even after a **clean graceful shutdown (`db.Close()` / `SIGTERM`)**, while Qdrant reproduces on an abrupt process crash / reboot (`SIGKILL` before background segment flush).

---

## Engine Additions & Hardening (Week 5)

1. **True Guest-Side `-ENOSPC` (`PROTOCOL_VERSION = 7`):**
   - Added `GuestRequest::{FillDisk { leave_bytes }, ReleaseDisk}` and `GuestResponse::DiskFillResult` in `crates/nemesis-protocol`.
   - `crates/nemesis-guest-agent` allocates `/mnt/data/.nemesis-enospc-filler` using filesystem `f_frsize`-aligned `libc::fallocate` with `fstat(st_blocks)` + `ftruncate` overshoot reconciliation (handling ext4 `s_resv_clusters` and non-atomic partial `fallocate`), cleans up on unexpected errors, unlinks without issuing a pre-crash `d.sync_all()` (`NBD_CMD_FLUSH`), and automatically removes any surviving filler inside Recovery VM #2 right before `verify`.
   - Wired `--fill-disk-after-op`, `--fill-disk-leave-bytes`, and `--release-disk-before-crash` into `nemesis run`, `nemesis inspect`, `CrashSpec`, and `TraceRecord::{FillDisk, ReleaseDisk}`, with strict `#[serde(deny_unknown_fields)]` + `BugSeed::validate()` and separated `is_enospc_error` vs `is_eio_or_ro_error` (explicitly rejecting DB corruption markers).
   - **0-FP Control:** `sqlite-wal-full` (`SQLite 3.54.1`) with `--fill-disk-after-op 2 --fill-disk-leave-bytes 4096 --release-disk-before-crash` cleanly rejected writes with `database or disk is full` without remounting ext4 RO and passed 100%.
2. **Distributed Cluster Barrier & Disk-Full Actions:**
   - Added atomic `NbdServerHandle::arm_relative_freeze_before_flush(rel_flushes)` (rejecting already-frozen NBD and parking frozen Unix streams until `shutdown()` so live guests never see synthetic pre-`SIGKILL` EOF/`-EIO`).
   - Added `ClusterFaultAction::{FillDisk, ReleaseDisk, PowerCutOnFlush, BlockAfterTcpPayload}` with upfront `validate_cluster_fault_schedule`, TCG timeout scaling, event-driven `wait_for_flush`, and automatic post-workload/restart disk release.
3. **Hermetic SHA-256-Pinned Packs (`scripts/build-packs.sh` + `rust-toolchain.toml`):**
   - Pinned `prometheus-tsdb` (atomic `.sha256`-stamped Go `1.27.5`), `garage` (`v2.6.0` static musl), `meilisearch` (`v1.60.2` paired with immutable SHA-256-pinned Debian 13 `libc6` + `libgcc-s1` `.deb`s extracted rootlessly via Python stdlib — zero host `.so` leakage!), and `weaviate` (`v1.41.3` static Go ELF64), plus portable multi-stream `.apk` extraction and repo-root `rust-toolchain.toml`.

---

## Forensic Evidence by Target

### 1. Qdrant `v1.20.4` — `Segment::flush_async` Mutates `flush_offset` Before `view.flush()` (`4/4` Silent Loss)

- **Upstream Location:** `lib/wal/src/segment.rs:451-489` (`Segment::flush_async`, specifically lines `461` and `478`).
- **Root Cause:** `self.flush_offset = end` is updated **before** spawning the flush thread executing `view.restrict(start, end - start).and_then(|_| view.flush())` (`msync(MS_SYNC)`). When a single transient `EIO` (`write #179`) fails the writeback of Page 0 of WAL segment `open-1` during `k0001` Attempt #1, Linux marks the page-cache folio clean while leaving the underlying disk bytes `[248..4095]` stale/zeroed (`0` record-length header at byte `248`, last non-zero byte `247`). When the client retries `k0001` and inserts `k0002..k0004` (`?wait=true`), Qdrant appends them at offsets `33249`, `66177`, `99105`, `132033`, calls `view.restrict(start, end - start)` / `view.flush()` **only** on `[self.flush_offset, new_end)` (permanently skipping Page 0), and returns HTTP `200 OK` for all `4/4` points.
- **Seed Config & Recovery Failure:** Seed uses `wal_capacity_mb: 1`, `indexing_threshold: 100000`, `flush_interval_sec: 5`, `on_disk_payload: true`, `payload_index: true`, `retry_on_err: true`, `32 KiB` payloads (keeping points in the WAL rather than an already-flushed on-disk segment). On abrupt crash / reboot (`SIGKILL` before segment flush, `KeepAllUnflushed`, `volatile_ops_kept = 14`, `0` dropped/torn sectors), `Wal::open()` encounters `len == 0` at byte `248` of `open-1`, treats it as clean end-of-WAL with **zero warnings or errors**, and permanently loses **`4/4` acknowledged points (`0/4` recovered)**.
- **Negative Control (1:1):** Exact same `config_json`, `32 KiB` payload size, and `KeepAllUnflushed` policy, zero `EIO` -> **PASS** (`4/4` recovered, `flushes=160, volatile=14`, `1.41s`).
- **Reproduce:**
  ```bash
  ./scripts/build-packs.sh qdrant
  ./target/release/nemesis replay --exact-disk docs/reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed
  ```

### 2. Prometheus TSDB `v3.17.0` — `WL.Close()` Swallows `fsync` `EIO`, Promoting All-Zero Checkpoint & Deleting Source WAL (`3/5` Silent Loss)

- **Upstream Locations:**
  - `tsdb/wlog/wlog.go:837-873` (`WL.Close`): calls `if err = w.fsync(w.segment); err != nil { w.logger.Error("sync previous segment", "err", err) }` and then unconditionally executes **`return nil`**.
  - `tsdb/wlog/checkpoint.go:514-525` (`wlog.Checkpoint`) & `tsdb/agent/checkpoint.go:141`: checks `if err := cp.Close(); err != nil`, receives `nil`, syncs `cpdirtmp`, and promotes `checkpoint.00000006.tmp -> checkpoint.00000006`.
  - `tsdb/head.go:1858-1865` (`Head.truncateWAL`, invoked in production via `DB.Compact`'s deferred `db.head.truncateWAL` at `tsdb/db.go:1587`, alongside `compactHead` -> `Head.truncateMemory` at `tsdb/db.go:1793, 1812`): sees `wlog.Checkpoint` succeed and immediately calls `h.wal.Truncate(last + 1)`, permanently deleting source WAL segments `00000000..00000006`.
- **Byte-Level `debugfs` Proof (`prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed.cow.json`):**
  - `/prom_tsdb/wal/` contains ONLY `checkpoint.00000006` and `00000007..00000011` (`00000000..00000006` permanently deleted).
  - `/prom_tsdb/wal/checkpoint.00000006/00000000` (`131,072` bytes = 32 × 4 KiB pages) has **`0 / 4096` non-zero bytes on every single page `0..31`** (100% all zeros).
- **Recovery Failure:** Driven via the official `github.com/prometheus/prometheus v0.317.0` `tsdb` module (`WALSegmentSize: 32768`, `40 KiB` values, calling `db.Head().Truncate(100)` + clean `db.Close()`, `volatile_ops_total = 0`, `0` dropped/torn). On clean restart (`tsdb.Open`), Prometheus raises **zero errors and zero corruption logs** (`integrity_ok = true`), silently losing **`3/5` committed series (`k0001`, `k0002`, `k0003`)**.
- **Negative Control (1:1):** Identical `Head.Truncate(100)` + `db.Close()`, zero `EIO` -> **PASS** (`5/5` recovered, `0` volatile ops).
- **Reproduce:**
  ```bash
  ./scripts/build-packs.sh prometheus-tsdb
  ./target/release/nemesis replay --exact-disk docs/reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed
  ```

### 3. Garage `v2.6.0` — `Persister::save_async` `O_TRUNC` + Swallowed `-ENOSPC` Wipes `cluster_layout` to Version 0 (`HTTP 500` Outage)

- **Upstream Locations:**
  - `src/util/persister.rs:55-86` (`Persister::save` & `Persister::save_async` at lines `79-86`): overwrites `cluster_layout` (plus `data_layout`, `peer_list`, `scrub_info`, `lifecycle_worker_state`) directly via `OpenOptions::truncate(true)` / `tokio::fs::File::create()` (`O_TRUNC`), without temp file, `fsync`, or atomic `rename` — ignoring `metadata_fsync = true` and `data_fsync = true`.
  - `src/rpc/layout/manager.rs:233-238` (`LayoutManager::save_cluster_layout`, introduced by PR `#1158` fixing `#1150`): logs `Failed to save cluster_layout` and **discards the `ENOSPC` error**, so `garage layout assign` and `garage layout apply --version 2` both return **exit code 0**.
  - `src/rpc/layout/manager.rs:57-61` (`LayoutManager::new`): on next clean restart (even after freeing disk space and graceful `SIGTERM`), fails to decode the truncated file, logs at **`INFO`** level (`No valid previous cluster layout stored (...), starting fresh.`), and silently resets cluster layout to version `0`.
- **Byte-Level `debugfs` Proof (`garage-2.6.0-persister-otrunc-enospc.seed.cow.json`):**
  ```
  Inode: 25 (/garage_meta/cluster_layout)  Size: 4096  Blockcount: 8  EXTENTS: (0):1937
  ```
  Ops `1..4` PUT `k0001..k0004`; `FillDisk` fills `/mnt/data` to `0` free bytes; op `5` applies a `>4096 B` layout v2 update (modeling multi-node `LayoutHistory` growth past 1 ext4 block — `O_TRUNC` truncates v1's `797 B` file, `write_all` hits `-ENOSPC` allocating block #2, CLI exits `0`), then PUTs `k0005` (`256 B`, succeeding inside pre-allocated LMDB space); `ReleaseDisk` frees space and Garage shuts down cleanly via `SIGTERM`. On restart, `garage_data` blobs remain on disk, but `cluster_layout` is wiped to version `0` and every S3 request returns HTTP `500 Internal Server Error` (`<Code>InternalError</Code><Message>Internal error: Layout not ready</Message>`), making all `5/5` acknowledged S3 objects inaccessible.
- **Bonus Findings Observed Live:** On a fresh node with `metadata_fsync = true, data_fsync = true`, a sudden power-cut (`DropAllUnflushed`) also bricks Garage permanently via unfsynced `node_key` (`src/rpc/system.rs:235-247` `gen_node_key`, caller `:263`: `SIGABRT` `Corrupt node_key file`) and unfsynced `garage-marker` (`Mismatched content for marker file 'garage-marker' in data dir`).
- **Negative Control (1:1):** Identical layout v2 tags + `metadata_fsync = true, data_fsync = true`, zero `-ENOSPC` -> **PASS** (`5/5` S3 objects recovered, `2.95s`).
- **Reproduce (100% Live & Exact-Disk Deterministic):**
  ```bash
  ./scripts/build-packs.sh garage
  ./target/release/nemesis replay docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed
  ```

### 4. Meilisearch `v1.60.2` — Compaction Calls `file.persist(src_path)` Before `file.sync_all()`, Replacing Live `data.mdb` With All-Zeros (`4/4` Docs Lost)

- **Upstream Locations:**
  - `crates/index-scheduler/src/scheduler/process_batch.rs:746-747` (`POST /indexes/:uid/compact`, stable GA endpoint): calls `file.persist(src_path)` (`rename("data.mdb.cpy", "data.mdb")`) **before** `file.sync_all()?` (and omits parent directory `fsync`).
  - `crates/meilisearch/src/routes/tasks/compact.rs:174-179` (`POST /tasks/compact`, PR `#6193`, gated by `taskQueueCompactionRoute` experimental feature at line `60`): identical ordering **plus** explicitly discards `sync_all()` errors via `_ = file.sync_all();` and returns HTTP `200 OK`.
- **Exact Kill Chain:**
  1. Documents `k0001..k0003` are durably indexed (`sync_before_compact = true`).
  2. `POST /indexes/movies/compact` copies the index to `data.mdb.cpy`, renames `data.mdb.cpy -> data.mdb` (`file.persist`), and calls `file.sync_all()?` (`write #126`, `49,152 B`).
  3. 1-shot `EIO` fails `write #126`; Linux marks `data.mdb`'s page-cache folios clean while leaving the allocated extent unwritten/zeroed on disk, and the old healthy `data.mdb` inode is already unlinked. The compaction task returns `status: "failed"` (`IoError`), which the adapter continues past (`continue_after_compact_err: true`) to observe post-failure behavior: because `process_batch.rs:747` exited early before `close_index()` / reopen (`lines 759-765`), Meilisearch keeps serving `k0004` (`status: "succeeded"`) into the **unlinked** old inode! (Even if the operator stopped Meilisearch immediately upon seeing the failed compaction task, `k0001..k0003` are already destroyed.)
  4. On clean graceful shutdown / `jbd2` commit (`KeepAllUnflushed`, `volatile = 0`, `dropped = 0`, `torn = 0`), the unlinked old inode is freed and the zeroed `data.mdb` remains.
- **Byte-Level `debugfs` Proof (`meilisearch-1.60.2-compact-persist-before-fsync-eio.seed.cow.json`):**
  ```
  Inode: 23 (/meili_data/indexes/<uuid>/data.mdb)  Size: 49152  Blockcount: 96
  EXTENTS: (0-11[u]):1621-1632
  data.mdb size=49152 bytes (12 pages), total_non_zero_bytes=0
  ```
  On reboot, every request against `movies` permanently returns HTTP `500` `invalid_store_file` (`The database file is in an invalid state.`), losing `4/4` acknowledged documents.
- **Bonus Finding Observed Live:** `crates/meilisearch-types/src/versioning.rs:24-30` (`create_version_file`, which closed `#4584` *"Sometimes VERSION files can be created empty"*) calls `file.flush()?` (a Rust userspace no-op on `File`) instead of `file.as_file().sync_all()?` + parent dir `fsync`. Under pure `DropAllUnflushed` (zero `EIO`, `950ms`), fresh Meilisearch `v1.60.2` permanently refuses to boot with `Meilisearch (v1.60.2) failed to infer the version of the database.`.
- **Negative Control (1:1):** Identical compaction + op #4 + clean shutdown, zero `EIO` -> **PASS** (`4/4` docs recovered, `1.32s`).
- **Reproduce (100% Live & Exact-Disk Deterministic):**
  ```bash
  ./scripts/build-packs.sh meilisearch
  ./target/release/nemesis replay docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed
  ```

### 5. Weaviate `v1.41.3` — `fsmSnapshot.Persist` `defer sink.Close()` Discards `EIO`, Causing Raft Log Compaction With Zero Snapshots (`5/5` Collections Inaccessible)

- **Upstream Location:** `cluster/store_snapshot.go:40-48` (`fsmSnapshot.Persist`):
  ```go
  func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) (err error) {
      defer sink.Close()
      s.snap.SnapshotID = sink.ID()
      if err := json.NewEncoder(sink).Encode(&s.snap); err != nil {
          return fmt.Errorf("encode: %w", err)
      }
      return nil
  }
  ```
- **Exact Kill Chain:**
  1. Collections `Nemesis_k0001..Nemesis_k0004` are committed via `POST /v1/schema` (`RAFT_SNAPSHOT_THRESHOLD=4`, `RAFT_SNAPSHOT_INTERVAL=2`, `RAFT_TRAILING_LOGS=1`). *(Default-knob reachability: under default `RAFT_TRAILING_LOGS=10240`, `RAFT_SNAPSHOT_THRESHOLD=8192`, `RAFT_SNAPSHOT_INTERVAL=30s`, the same unrecoverable log-gap panic triggers on a single `EIO` whenever >10,240 entries commit before the first snapshot tick, on 2 consecutive failed snapshots after a prior snapshot, or when operators lower `RAFT_TRAILING_LOGS < RAFT_SNAPSHOT_THRESHOLD`.)*
  2. `hashicorp/raft` triggers `fsmSnapshot.Persist(sink)`. `json.NewEncoder(sink).Encode(&s.snap)` writes `state.bin` (`110,592 B`) into page cache and returns `nil`.
  3. `defer sink.Close()` executes `state.bin.Sync()` (`write #125`, `110,592 B`) -> 1-shot `EIO`. `FileSnapshotSink.Close()` aborts before writing `meta.json` or renaming `.tmp` (no snapshot is committed), **but `defer sink.Close()` silently discards the error and `Persist()` returns `nil`.**
  4. `hashicorp/raft` assumes the snapshot succeeded and immediately calls `compactLogs()`, permanently deleting Raft logs `1..6` from `raft.db`.
  5. Op #5 (`Nemesis_k0005`) succeeds HTTP `200 OK`, followed by clean graceful shutdown (`KeepAllUnflushed`, `volatile = 0`, `dropped = 0`, `torn = 0`).
- **Byte-Level `debugfs` & Boot-Trace Proof (`weaviate-1.41.3-raft-snapshot-defer-close-eio.seed.cow.json`):**
  - `/weaviate_data/raft/snapshots/` contains **only `.` and `..` (0 snapshots)** while `/weaviate_data/raft/raft.db` (`262,144 B`) has logs `1..6` permanently deleted.
  - On clean restart:
    ```
    {"msg":"schema manager loaded","n":0}
    {"action":"raft","error":"log not found","index":1,"level":"error","msg":"failed to get log"}
    {"level":"error","msg":"Recovered from panic: log not found"}
    ```
    (`github.com/hashicorp/raft.NewRaft` panics at `cluster/store.go:586`, leaving `st.raft.Load() == nil` so `/v1/.well-known/ready` never recovers and all `5/5` collections are inaccessible; any subsequent `SIGTERM` also triggers a `SIGSEGV` nil-pointer dereference in `(*Store).Close` at `cluster/store.go:772` on `st.raft.Load().Shutdown().Error()`.)
  - *(Note: `Persist` also omits `sink.Cancel()` on mid-`Encode` errors, so an `Encode` failure still runs `defer sink.Close()`, which can promote a truncated JSON snapshot with a valid CRC64 while reaping the previous healthy snapshot.)*
- **Negative Control (1:1):** Identical Raft snapshot + op #5 + clean shutdown, zero `EIO` -> **PASS** (`5/5` collections recovered, `6.68s`).
- **Reproduce (100% Live & Exact-Disk Deterministic):**
  ```bash
  ./scripts/build-packs.sh weaviate
  ./target/release/nemesis replay docs/reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed
  ```
