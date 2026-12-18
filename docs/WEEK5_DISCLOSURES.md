# Upstream Disclosure Drafts (Week 5)

Sections 0–6 below have been diff-verified against exact upstream tags, raw source line numbers, byte-level `debugfs` dumps, and committed `<=2.2 KB` Nemesis reproducer seeds (`1,805 B`–`2,115 B`). Section 7 documents live-reproduced findings on the official `inngest v1.57.0` release binary (QEMU/NBD `5/5` event loss for §7a and host-side A/B reproduction for §7b), cross-checked against upstream `main`. Every claim is explicitly separated into **`[reproduced]`** (observed live) vs **`[code-reading]`** / **`[analysis]`** (not executed directly). Suggested patches are uncompiled conceptual sketches for upstream review.

## Shared Test Environment, Fault Model & Reproducibility

Include this context in each upstream report (or link back to it):
- **Guest kernel & OS:** Alpine `linux-virt 7.3.9-r0` (`7.3.9-0-virt`) with Alpine `3.25.1` musl rootfs (except Meilisearch, which runs the official glibc binary with transplanted Debian 13 `glibc` inside the same guest).
- **Data filesystem:** `32 MiB` ext4 (`mke2fs 1.47.4 -b 4096 -J size=4`), mounted `barrier=1,data=ordered,errors=remount-ro` at `/mnt/data`.
- **Storage bus & fault injection:** QEMU `microvm` `virtio-blk` backed by userspace NBD (`no-flush:false`). Faults are either a single transient 1-shot `EIO` on a target `NBD_CMD_WRITE` or true guest-side ext4 `-ENOSPC` (`fallocate` fill file).
- **Crash & recovery model:** Every trial ends with a VM hard-stop (`SIGKILL`) applying the stated disk policy (`KeepAllUnflushed` retains all completed NBD writes with `0` dropped/torn sectors; `DropAllUnflushed` drops volatile writes after the last `NBD_CMD_FLUSH`), followed by recovery in a **fresh VM boot** (simulating machine reboot / full page-cache eviction — not an in-place process restart on a warm host page cache).
- **Linux failed-writeback semantics:** After a failed writeback `EIO`, Linux marks the page-cache folio clean while leaving the underlying allocated disk extent stale or zeroed (`unwritten` / unpersisted), and advances the per-fd `errseq_t` cursor on the next `fsync()`. Because the folio remains clean in cache until eviction or machine reboot, the stale/zeroed disk contents become visible upon reboot or page-cache eviction.
- **Replaying seeds locally:** Replaying any committed `.seed` requires first building the guest image (`./scripts/build-guest.sh`) and target pack (`./scripts/build-packs.sh <target>`). Note that pinned Alpine/Debian package mirror URLs can rotate over time. Live replay for async/multi-threaded targets (`Qdrant`, `Prometheus`, `Valkey`) can shift by ±1–2 blocks across runs; `--exact-disk` replays recovery deterministically against the committed `.cow.json` crashed ext4 image.

---

## 0. Ready to Post (Before `2026-12-23` Stale Auto-Close) — Comment on `tursodatabase/turso#12816`

> **Verified live directly against PR `#12816` head commit `5cc25a381907` (`turso_core 0.9.0-pre.7`, default `PRAGMA data_sync_retry = OFF` at `core/database.rs:3092`)**, in addition to stock `v0.8.4`.

**Target:** `https://github.com/tursodatabase/turso/pull/12816`

````markdown
Sharing empirical results from testing PR #12816 directly (built from head commit `5cc25a381907` / `turso_core 0.9.0-pre.7`, with default `PRAGMA data_sync_retry = OFF`) under live Linux ext4 block `EIO` fault injection (QEMU `virtio-blk` over userspace NBD, Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 `-b 4096 -J size=4`, `barrier=1,data=ordered,errors=remount-ro`, `DropAllUnflushed` VM hard-stop + fresh-VM reboot).

### 1. Confirmed Fix: PR #12816 Fixes Single-Attempt Explicit `TRUNCATE` Checkpoints (`[reproduced]`)
- With `wal_autocheckpoint=0`, `journal_mode=WAL`, `synchronous=FULL`, `checkpoint_every=2` (`PRAGMA wal_checkpoint(TRUNCATE)`), and no retry (`retry_checkpoint_on_err=false`), sweeping single-shot block `EIO` across writes `10..=45` produces **`0/36` corruptions** on `5cc25a381907` (and `4/4` rows pass in the zero-`EIO` control). Moving `restart_log_after_checkpoint` into `CheckpointPhase::RestartLog` after `SyncDbFile` prevents single-shot WAL loss cleanly, so keeping #12816 open and merging it is definitely worthwhile.

### 2. Separate Follow-Up Observations (`[code-reading]` only)
While auditing checkpoint `fsync` error handling on `5cc25a381907`, we noticed two code-level gaps worth tracking separately from #12816:
1. **`AutoCheckpoint` swallows `SyncDbFile` errors:** `CommitState::AutoCheckpoint` (`core/storage/pager.rs:3578-3597`) logs and discards checkpoint errors (`tracing::debug!("auto-checkpoint failed: {err}")` at `:3593-3597`), returning `Ok` from `COMMIT` even if `CheckpointPhase::SyncDbFile` failed with `EIO`.
2. **Checkpoint sync sites do not check `PRAGMA data_sync_retry = OFF`:** `core/database.rs:3092` defaults `data_sync_retry` to `false` (`OFF`), and async WAL sync completion checks it at `core/storage/pager.rs:4925` / `connection.rs:2165` (note: synchronous `UnixIO` may return `Err` earlier at `pager.rs:4908`). However, four checkpoint/WAL sync completions do not check `data_sync_retry=off`:
   - `core/storage/pager.rs:5482-5511` (`CheckpointPhase::SyncDbFile`)
   - `core/storage/wal.rs:5140-5144` (`CheckpointState::SyncWal`)
   - `core/storage/wal.rs:5444-5455` (post-`file.truncate(0)` WAL sync inside `truncate_log`)
   - `core/mvcc/database/checkpoint.rs:3394-3431` (`CheckpointState::SyncDbFile` in MVCC checkpoint)

*(Note: during retry testing on Linux `7.3.9-0-virt` ext4 we also observed a separate kernel-level behavior where ext4 left unwritten extents flagged `Uninit` even after Turso rewrote and flushed the correct physical block bytes — so we are not attributing that retry test failure to Turso.)*
````

---

## 1. New Issue — `qdrant/qdrant` (`v1.20.4`)

**Title:** `WAL view.flush() EIO is not treated as fatal (and flush_offset advances early), causing silent data loss on subsequent writes`

````markdown
### Summary
In `lib/wal/src/segment.rs:451-489` (`Segment::flush_async`, `v1.20.4`), Qdrant spawns a flush thread executing `view.restrict(start, end - start).and_then(|_| view.flush())` (`msync(MS_SYNC)`) and advances `self.flush_offset = end` at lines `461` and `478` **before** `view.flush()` succeeds:

```rust
let mut view = unsafe { self.mmap.clone() };
self.flush_offset = end;
...
thread::spawn(move || {
    trace!("{log_msg}");
    view.restrict(start, end - start).and_then(|_| view.flush())
})
```
*(By contrast, synchronous `Segment::flush()` at lines `421-448` updates `self.flush_offset = end` only after `view.flush()?` succeeds — though neither path poisons the active WAL segment after a failed writeback.)*

When a transient block `EIO` causes `view.flush()` to fail on an early page (Page 0 of `open-1`), **two things happen**:
1. Linux marks the failed page-cache folio clean while leaving the underlying allocated disk bytes `[248..4095]` stale/zeroed (`0` record-length header at byte `248` on disk), so even a later `msync()` over the same page cannot repair the zeroed disk bytes.
2. Qdrant does not poison/fail the active WAL segment (and `self.flush_offset` has already moved past Page 0), so subsequent client retries and new upserts (`?wait=true`) keep appending past `flush_offset`, call `view.flush()` only on `[self.flush_offset, new_end)`, and return **HTTP `200 OK`** for all subsequent points.

If the machine then reboots (or Page 0 is evicted from the page cache) before background segment flushing persists those points — even with a VM hard-stop retaining all completed writes (`KeepAllUnflushed`, `0` dropped or torn sectors) — `Wal::open()` reads `len == 0` at byte `248` of `open-1`, treats it as normal end-of-WAL with **zero warnings or errors**, and silently loses every point written after the failed flush.

### Environment & Reproduction (`[reproduced]` on Official `qdrant-v1.20.4-x86_64-unknown-linux-musl`)
- **Environment:** Guest kernel Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 (`-b 4096 -J size=4`, `barrier=1,data=ordered,errors=remount-ro`), QEMU `virtio-blk` over NBD (`no-flush:false`), VM hard-stop + fresh-VM recovery.
- **Generated `config.yaml`:**
  ```yaml
  log_level: WARN
  storage:
    storage_path: /mnt/data/qdrant_storage
    snapshots_path: /mnt/data/qdrant_snapshots
    on_disk_payload: true
    wal:
      wal_capacity_mb: 1
      wal_segments_ahead: 0
    performance:
      max_search_threads: 1
      max_optimization_threads: 1
      async_scorer: false
    optimizers:
      default_segment_number: 2
      indexing_threshold_kb: 100000
      flush_interval_sec: 5
  service:
    host: 127.0.0.1
    http_port: 6333
    grpc_port: null
    enable_tls: false
  telemetry_disabled: true
  ```
  *(High `indexing_threshold_kb` / `flush_interval_sec` keeps writes in the WAL rather than an already-flushed segment; `payload_index: true`, `?wait=true` upserts with `32 KiB` payloads.)*
- **Fault sequence:** Single 1-shot `EIO` on Page 0 writeback of `open-1` during upsert #1 (`k0001`, which returned an error), followed by a harness-driven client retry of `k0001` after `50 ms` (`retry_on_err: true`) and upserts `k0002..k0004` (all returning HTTP `200 OK`), then VM hard-stop retaining all completed writes (`KeepAllUnflushed`, `0` dropped/torn sectors) and fresh-VM reboot.
- **Forensics (`debugfs` on `open-1`):**
  - Last non-zero byte of Page 0 is at offset `247`; bytes `[248..4095]` of Page 0 are all `0x00` (`len == 0` at record header offset `248`).
  - Points `k0001..k0004` sit intact on disk at offsets `33249`, `66177`, `99105`, `132033`.
  - On fresh-VM reboot, Qdrant logs no WAL corruption warning and returns **`0/4` points**.
- **Control check (1:1 matched `config.yaml`, `32 KiB` payloads, `KeepAllUnflushed`, zero `EIO`):** `4/4` points recovered (`flushes=160, volatile=14, 0 dropped/torn, 1,405 ms`).
- **Replay note:** Because Qdrant spawns background collection/WAL threads, live NBD write-count replay can vary by ±1–2 blocks across runs; `--exact-disk` deterministically replays recovery from the recorded `.cow.json` crashed ext4 image in `685 ms` (`qdrant-1.20.4-wal-flush-offset-eio.seed`, `1,912 B`).

### Suggested Fix (Sketch)
1. **Treat a WAL `view.flush()` error as fatal for the active segment (primary fix):** Because Linux marks a page-cache folio clean after a failed `msync()` writeback while disk bytes remain stale/zeroed, simply re-calling `msync()` on the same range later is a no-op and cannot repair the zeroed page on disk. A failed WAL flush must poison/fail the active WAL segment (or re-dirty / rotate to a new segment after flushing in-memory state) rather than continuing to append and acknowledge HTTP `200 OK` writes past a zeroed page.
2. **Do not advance `self.flush_offset` before `view.flush()` succeeds:** Return `(end, Result<()>)` from the `JoinHandle` (or update an `Arc<AtomicUsize>` inside the spawned thread only after `view.flush()` returns `Ok(())`) so `self.flush_offset` never claims unflushed bytes were synced.
````

---

## 2. New Issue — `prometheus/prometheus` (`v3.17.0`)

**Title:** `tsdb/wlog: WL.Close() swallows fsync EIO and returns nil, promoting an all-zero checkpoint and deleting source WAL segments`

````markdown
### Summary
In `tsdb/wlog/wlog.go:837-873` (`v3.17.0`), `WL.Close()` logs an `fsync` error and unconditionally returns `nil`:

```go
if err = w.fsync(w.segment); err != nil {
    w.logger.Error("sync previous segment", "err", err)
}
if err := w.segment.Close(); err != nil {
    w.logger.Error("close previous segment", "err", err)
}

w.metrics.Unregister()
w.closed = true
return nil
```

Both `tsdb/wlog/checkpoint.go:514-516` (`wlog.Checkpoint`) and `tsdb/agent/checkpoint.go:141-143` rely on `if err := cp.Close(); err != nil` to guard checkpoint promotion. In production, `DB.Compact` (`tsdb/db.go:1586-1590`, calling `compactHead` -> `Head.truncateMemory` at `tsdb/db.go:1793, 1812` and deferring `db.head.truncateWAL` at `tsdb/db.go:1587`, as well as `Head.Truncate` -> `Head.truncateWAL` at `tsdb/head.go:1858-1865`) preserves active series definitions and post-`mint` samples solely via `wlog.Checkpoint` before truncating old WAL segments. Because `cp.Close()` always returns `nil` even when `w.fsync(w.segment)` fails with `EIO`:
1. On Linux ext4, the failed writeback leaves the checkpoint segment's allocated blocks zeroed/stale on disk while the page-cache folios are marked clean.
2. `wlog.Checkpoint()` promotes `checkpoint.XXXXXXXX.tmp` to `checkpoint.XXXXXXXX`.
3. `Head.truncateWAL()` (`tsdb/head.go:1865`) immediately calls `h.wal.Truncate(last + 1)`, permanently deleting the original healthy WAL segments `00000000..last`.
4. After page-cache eviction or machine reboot, `tsdb.Open` raises **no error and no corruption warning**, silently losing every active series and sample that lived in the deleted WAL segments.

### Environment & Empirical Reproduction (`[reproduced]` on `github.com/prometheus/prometheus v0.317.0`)
- **Environment:** Guest kernel Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 (`-b 4096 -J size=4`, `barrier=1,data=ordered,errors=remount-ro`), QEMU `virtio-blk` over NBD (`no-flush:false`), VM hard-stop + fresh-VM recovery.
- **Workload:** Using the official `tsdb` module (`WALSegmentSize: 32768`, `40 KiB` label values creating WAL segments `00000000..00000011`), appended 5 series (`k0001..k0005` with sample timestamps `seq * 1000`), invoked `db.Head().Truncate(100)` (which calls `Head.truncateWAL` -> `wlog.Checkpoint` + `h.wal.Truncate`, the same WAL-checkpoint path invoked via `DB.Compact`'s deferred `db.head.truncateWAL`), and called `db.Close()`.
- **Fault:** Single 1-shot block `EIO` (`fail_write_at: 16`) during `wlog.Checkpoint()`'s `fsync` of `checkpoint.00000006/00000000`, followed by VM hard-stop retaining all completed writes (`KeepAllUnflushed`, `0` dropped/torn sectors) and fresh-VM reboot.
- Both `db.Head().Truncate(100)` and `db.Close()` returned `nil`.
- **Disk forensics (`debugfs`):**
  - `prom_tsdb/wal/` contains only `checkpoint.00000006` and `00000007..00000011` (`00000000..00000006` deleted).
  - `prom_tsdb/wal/checkpoint.00000006/00000000` (`131,072` bytes = 32 × 4 KiB pages) has **`0 / 4096` non-zero bytes on every page `0..31`**.
- **Fresh-VM restart result:** `tsdb.Open` succeeds with zero warnings and recovers only `k0004..k0005` (**3/5 committed series silently lost**).
- **Control check (zero `EIO`):** `5/5` series recovered cleanly.
- **Replay note:** Because `wlog.WL` uses an async flush goroutine, live write-count replay can vary slightly across runs; `--exact-disk` deterministically replays recovery from the recorded `.cow.json` crashed ext4 image in `446 ms` (`prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed`, `1,896 B`).

### Suggested Fix (Sketch)
Propagate both `w.fsync(w.segment)` and `w.segment.Close()` errors from `WL.Close()` (e.g., via `errors.Join(syncErr, closeErr)` after unregistering metrics and marking `w.closed = true`) so `wlog.Checkpoint()` aborts and removes `cpdirtmp` without truncating source WAL segments.
````

---

## 3. New Issue — `Deuxfleurs/garage` (`v2.6.0`, Gitea)

**Title:** `Persister::save / save_async uses O_TRUNC without temp-file/fsync/rename, wiping cluster_layout to version 0 on ENOSPC`

````markdown
### Summary
In Garage `v2.6.0`, `src/util/persister.rs:55-86` (`Persister::save` at lines `55-67` and `Persister::save_async` at lines `79-86`) overwrites critical metadata files (`cluster_layout`, `data_layout`, `peer_list`, `scrub_info`, `lifecycle_worker_state`) **in place** using `OpenOptions::truncate(true)` / `tokio::fs::File::create()` (`O_TRUNC`), without writing to a temporary file, calling `sync_all()`, or atomically renaming — even when `metadata_fsync = true` and `data_fsync = true` are set.

Combined with:
1. `src/rpc/layout/manager.rs:233-238` (`LayoutManager::save_cluster_layout`, introduced in `#1158` fixing `#1150`), which logs and discards the write error (so `garage layout assign` and `garage layout apply` both exit `0`!), and
2. `src/rpc/layout/manager.rs:57-61` (`LayoutManager::new`), which treats a decode error on `cluster_layout` as `INFO: No valid previous cluster layout stored (...), starting fresh.` and resets the layout to version `0`,

a temporary `-ENOSPC` during a layout update that grows past an allocated block permanently destroys `cluster_layout` even under a graceful `SIGTERM` shutdown with **no lost or torn sectors** (`KeepAllUnflushed`), once the node is restarted after freeing disk space.

### Environment & Reproduction (`[reproduced]` on Official `garage v2.6.0` Static Musl Binary)
- **Environment:** Guest kernel Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 (`-b 4096 -J size=4`, `barrier=1,data=ordered,errors=remount-ro`), QEMU `virtio-blk` over NBD (`no-flush:false`), VM hard-stop + fresh-VM recovery.
- **Exact sequence (`garage-2.6.0-persister-otrunc-enospc.seed`, `1,951 B`, reproduces in `3.04 s` live / `1.49 s` `--exact-disk`):**
  1. Configure `metadata_fsync = true`, `data_fsync = true`, `db_engine = "lmdb"`, `replication_factor = 1`.
  2. Apply layout v1 (`cluster_layout` = `797 B`), create bucket `nemesis`, and PUT 4 objects (`k0001..k0004`, HTTP `200 OK`).
  3. Fill `/mnt/data` to `0` free bytes (`fallocate`, true Linux `-ENOSPC`, `fill_disk_after_op: 4`).
  4. Run a layout v2 update (`garage layout assign` + `garage layout apply --version 2`) whose encoded `LayoutHistory` exceeds 1 ext4 4 KiB block (`>4096 B`), constructed in this 1-node test using synthetic node tags (`layout_v2_tag_bytes: 5000`). *(`[analysis]` Multi-node production clusters cross `4 KiB` naturally as `LayoutHistory` grows across nodes/versions, and `<4 KiB` layouts are also exposed to truncation if a crash occurs between `O_TRUNC` and `write_all` or if another writer claims the freed block.)*
     - `File::create` (`O_TRUNC`) truncates the healthy `797 B` `cluster_layout`.
     - `write_all` writes `4096 B` and fails with `ENOSPC` allocating block #2.
     - `save_cluster_layout` swallows the error; both CLI commands exit `0`.
  5. PUT a 5th small object (`k0005`, `256 B`), which succeeds HTTP `200 OK` inside pre-allocated LMDB space (`5/5` acknowledged), then gracefully stop Garage (`SIGTERM`) **while `/mnt/data` is still full**.
  6. Free the fill file (`release_disk_before_crash: true`), perform VM hard-stop retaining all completed writes (`KeepAllUnflushed`, `0` dropped/torn sectors), and restart Garage in a fresh VM:
     - `debugfs` confirms `/garage_meta/cluster_layout` is truncated at exactly `4096 B` (1 extent).
     - Garage logs:
       - `ERROR garage_util::persister: Unable to decode persisted data file /mnt/data/garage_meta/cluster_layout`
       - `INFO garage_rpc::layout::manager: No valid previous cluster layout stored (...), starting fresh.`
     - `garage layout show` reports `No nodes currently have a role in the cluster.`
     - While underlying `garage_data` blobs remain on disk, every S3 request returns **HTTP 500 `Internal error: Layout not ready`**, rendering all `5/5` acknowledged S3 objects inaccessible.
- **Control check (identical `layout_v2_tag_bytes: 5000`, zero `-ENOSPC`):** `5/5` S3 objects recovered cleanly.

*(Related `[reproduced]` observation under sudden power-cut `DropAllUnflushed` on a freshly initialized node with `metadata_fsync = true, data_fsync = true`: `node_key` (`src/rpc/system.rs:235-247`, caller `:263`) and `garage-marker` are also written without `fsync`, causing boot failure with `Corrupt node_key file` / `Mismatched content for marker file 'garage-marker' in data dir`.)*

### Suggested Fix (Sketch)
1. In `Persister::save` and `Persister::save_async`, write to a sibling temporary file (`<file>.tmp`), call `file.sync_all()` when `metadata_fsync` is enabled, atomically `rename()` over `self.path`, and `sync_all()` the parent directory.
2. Propagate `save_cluster_layout()` errors instead of silently returning success on layout mutations, and refuse to silently reset to an empty version-0 layout when a non-empty `cluster_layout` file exists on disk but fails decoding.
````

---

## 4. New Issue — `meilisearch/meilisearch` (`v1.60.2`)

**Title:** `Index compaction (POST /indexes/:uid/compact) calls file.persist(src_path) before file.sync_all(), leaving data.mdb all-zeros on transient EIO`

````markdown
### Summary
In Meilisearch `v1.60.2`, index compaction (`POST /indexes/:uid/compact`, `crates/index-scheduler/src/scheduler/process_batch.rs:746-751`) atomically replaces the live LMDB `data.mdb` **before** calling `file.sync_all()` on the compacted temporary copy:

```rust
match file.persist(src_path) {
    Ok(file) => file.sync_all()?,
    Err(PersistError { error, file: _ }) => return Err(Error::IoError(error)),
};
```

*(By `[code-reading]` only — not executed live in the reproducer below (`compact_tasks_after_op: 0`) — the experimental task-queue compaction route `POST /tasks/compact` (`crates/meilisearch/src/routes/tasks/compact.rs:174-180`, behind `taskQueueCompactionRoute` at `:60`) follows the same `persist`-before-`sync_all` ordering and additionally discards `sync_all()` errors with `_ = file.sync_all();`. Note that the comment there assumes "If one fails, the server will need to be restarted anyway" — however, because `persist()` has already unlinked the healthy prior `data.mdb` inode, restarting the server after a failed `sync_all()` does not recover; it boots onto the zeroed replacement file.)*

### Environment & Exact Failure Sequence (`[reproduced]` on Official `meilisearch v1.60.2`)
- **Environment:** Guest kernel Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 (`-b 4096 -J size=4`, `barrier=1,data=ordered,errors=remount-ro`), QEMU `virtio-blk` over NBD (`no-flush:false`), running the official glibc `meilisearch v1.60.2` binary with transplanted Debian 13 `glibc` inside the Alpine musl microVM guest. Reproducer seed: `meilisearch-1.60.2-compact-persist-before-fsync-eio.seed` (`1,976 B`, reproduces in `1.34 s` live / `490 ms` `--exact-disk`).
- **Sequence:**
  1. Index documents `k0001..k0003` (`movies` index, durably flushed).
  2. Invoke `POST /indexes/movies/compact`.
  3. `file.persist(src_path)` renames `data.mdb.cpy -> data.mdb` (unlinking the healthy old `data.mdb` inode).
  4. A single 1-shot `EIO` (`fail_write_at: 126`) strikes `file.sync_all()?` (`49,152 B` write). On Linux ext4, the failed writeback leaves the allocated extent of the renamed `data.mdb` unwritten/all-zeros on disk while the page-cache folios are marked clean. The compaction task reports `status: "failed"` (`IoError`), **but the healthy old `data.mdb` directory entry is already replaced**.
  5. Because `process_batch.rs:747` returns early before `close_index` / reopen (lines `759-765`), if the server keeps running it continues accepting subsequent writes (`k0004` returns `status: "succeeded"`) into the **unlinked** old inode.
  6. After clean graceful shutdown (`SIGTERM`), VM hard-stop retaining all completed writes (`KeepAllUnflushed`, `0` dropped/torn sectors), and fresh-VM reboot (simulating machine reboot / page-cache eviction), the unlinked old inode is freed.
  7. **Disk forensics (`debugfs`):** `/meili_data/indexes/<uuid>/data.mdb` (`49,152 B`, 12 pages) sits on unwritten extent `(0-11[u]):1621-1632` with **`0` non-zero bytes**.
  8. On restart, querying `movies` permanently fails with HTTP `500` `invalid_store_file` (`The database file is in an invalid state.`), losing **`4/4` acknowledged documents**.
- **Control check (identical compaction + `k0004` + clean reboot, zero `EIO`):** `4/4` docs recovered cleanly.

*(Bonus `[reproduced]` observation regarding closed issue `#4584` "Sometimes VERSION files can be created empty": `crates/meilisearch-types/src/versioning.rs:24-30` calls `file.flush()?` — a no-op on `std::fs::File` — rather than `file.as_file().sync_all()?` + parent directory `fsync()`. Under sudden power-cut `DropAllUnflushed` with zero `EIO`, fresh Meilisearch `v1.60.2` still fails to start with `Meilisearch (v1.60.2) failed to infer the version of the database.`.)*

### Suggested Fix (Sketch)
1. Call `file.as_file().sync_all()?` **before** `file.persist(src_path)?` in `process_batch.rs:746` (and likewise in `routes/tasks/compact.rs:174`), followed by `File::open(parent_dir)?.sync_all()?`.
2. In `routes/tasks/compact.rs`, propagate `sync_all()` errors before `persist()` instead of discarding them with `_ = file.sync_all();`.
3. In `crates/meilisearch-types/src/versioning.rs:28`, replace `file.flush()?` with `file.as_file().sync_all()?` before `file.persist(version_path)?`, plus parent directory `sync_all()`.
````

---

## 5. New Issue — `weaviate/weaviate` (`v1.41.3`)

**Title:** `cluster: fsmSnapshot.Persist ignores sink.Close() errors and omits sink.Cancel(), causing Raft log compaction with empty snapshots/ and permanent boot panic (log not found)`

````markdown
### Summary
In `cluster/store_snapshot.go:40-48` (`v1.41.3`), `fsmSnapshot.Persist` uses `defer sink.Close()`, discarding its return value and never calling `sink.Cancel()` on encode failure:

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

In `hashicorp/raft`, `FileSnapshotSink.Close()` is what flushes buffered bytes, calls `fsync(state.bin)`, writes `meta.json`, and atomically renames `snapshots/<id>.tmp -> snapshots/<id>`.
1. **Unchecked `sink.Close()` error (`[reproduced]`):** When `Encode()` succeeds into page cache and `sink.Close()` fails with `EIO` (or `ENOSPC`), `FileSnapshotSink.Close()` sets `f.closed = true` and returns the error without promoting a snapshot — but `defer sink.Close()` discards that error and `Persist()` returns `nil`. Although `hashicorp/raft`'s `takeSnapshot` calls `sink.Close()` a second time and checks its return value, `FileSnapshotSink.Close()` is idempotent (`if f.closed { return nil }`), so the second `Close()` silently returns `nil`! `hashicorp/raft` then calls `compactLogs()`, permanently deleting Raft logs from `raft.db` with **zero snapshot on disk**.
2. **Missing `sink.Cancel()` on `Encode` error (`[code-reading]`):** If `Encode()` fails midway, `defer sink.Close()` still executes instead of `sink.Cancel()`, which can compute a valid CRC64 over truncated JSON, promote the corrupt snapshot, and reap the previous healthy snapshot.

### Environment & Reproduction (`[reproduced]` on Official `weaviate-v1.41.3-linux-amd64` Static Binary)
- **Environment:** Guest kernel Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 (`-b 4096 -J size=4`, `barrier=1,data=ordered,errors=remount-ro`), QEMU `virtio-blk` over NBD (`no-flush:false`), VM hard-stop + fresh-VM recovery. Reproducer seed: `weaviate-1.41.3-raft-snapshot-defer-close-eio.seed` (`2,023 B`, reproduces in `5.74 s` live / `712 ms` `--exact-disk`).
- **Config:** Single-node Raft with fast snapshot settings (`RAFT_BOOTSTRAP_EXPECT=1`, `RAFT_SNAPSHOT_INTERVAL=2`, `RAFT_SNAPSHOT_THRESHOLD=4`, `RAFT_TRAILING_LOGS=1`). *(`[analysis]` Under production defaults, the same unrecoverable log-gap panic can occur whenever more than `RAFT_TRAILING_LOGS` entries commit before the first successful snapshot, across consecutive failed snapshots once old logs age past `RAFT_TRAILING_LOGS`, or whenever operators configure `RAFT_TRAILING_LOGS < RAFT_SNAPSHOT_THRESHOLD`.)*
- **Sequence:**
  1. Created 4 schema collections (`POST /v1/schema` -> `200 OK`), triggering `fsmSnapshot.Persist(sink)`.
  2. Injected a single 1-shot `EIO` (`fail_write_at: 125`) on `state.bin.Sync()` (`110,592 B`) inside `defer sink.Close()`.
  3. Created a 5th collection (`200 OK`), performed a clean graceful shutdown (`SIGTERM`), VM hard-stop retaining all completed writes (`KeepAllUnflushed`, `0` dropped/torn sectors), and fresh-VM reboot.
- **Disk forensics (`debugfs`):**
  - `/weaviate_data/raft/snapshots/` is **completely empty** (only `.` and `..`).
  - `/weaviate_data/raft/raft.db` had logs `1..6` compacted away.
- **Restart result:** Weaviate permanently fails Raft startup on every boot:
  ```json
  {"level":"info","msg":"schema manager loaded","n":0}
  {"action":"raft","error":"log not found","index":1,"level":"error","msg":"failed to get log"}
  {"level":"error","msg":"Recovered from panic: log not found"}
  ```
  (`github.com/hashicorp/raft.NewRaft` panics at `cluster/store.go:586`; `/v1/.well-known/ready` never becomes ready, and `5/5` acknowledged collections are permanently inaccessible. Furthermore, sending `SIGTERM` to this broken process triggers a secondary `SIGSEGV` nil-pointer dereference in `(*Store).Close` at `cluster/store.go:772` on `st.raft.Load().Shutdown().Error()` because `st.raft.Load()` is `nil`.)
- **Control check (identical Raft snapshot + 5 collections + clean reboot, zero `EIO`):** `5/5` collections recovered cleanly.

### Suggested Fix (Sketch)
```go
func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	s.snap.SnapshotID = sink.ID()
	if err := json.NewEncoder(sink).Encode(&s.snap); err != nil {
		_ = sink.Cancel()
		return fmt.Errorf("encode: %w", err)
	}
	if err := sink.Close(); err != nil {
		return fmt.Errorf("close snapshot sink: %w", err)
	}
	return nil
}
```
And in `cluster/store.go:772` (`st.raft` is `atomic.Pointer[raft.Raft]`):
```go
if rn := st.raft.Load(); rn != nil {
	if err := rn.Shutdown().Error(); err != nil {
		st.log.WithError(err).Warn("raft shutdown failed")
	}
}
```
````

---

## 6. Follow-Up Reproducer Comments on Existing Open Issues

### `valkey-io/valkey#1148`

````markdown
Confirmed still reproducible on Alpine `valkey-9.2.2-r0.apk` (`valkey-server 9.2.2`, Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 `-b 4096 -J size=4`, `barrier=1,data=ordered`) with `--appendonly yes --appendfsync always --aof-load-truncated yes --aof-use-rdb-preamble no`: `ext4` `dioread_nolock` unwritten extent `(0[u])` NUL-pads `incr.aof` after concurrent `BGREWRITEAOF` + abrupt power-cut (`0` torn sectors) -> `Bad file format reading the append only file`. Committed a `1.8 KB` (`1,805 B`) rootless reproducer (`docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed`) whose `--exact-disk` recovery replay reproduces deterministically in `411 ms` (live replay is timing-sensitive due to `BGREWRITEAOF` fork scheduling).
````

### `quickwit-oss/tantivy#3276`

````markdown
Confirmed still reproducible on `tantivy v0.27.0` (Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 `-b 4096 -J size=4`, `barrier=1,data=ordered`): `save_metas()` omits a trailing `sync_directory()`, silently losing acknowledged `IndexWriter::commit()` documents under `DropAllUnflushed` power-cut. Committed a `~2.1 KB` (`2,115 B`) rootless reproducer (`docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed`) reproducing in `801 ms` live / `404 ms` `--exact-disk`.
````

---

## 7. AI/Workflow Infra Disclosures — `inngest/inngest` (`v1.57.0`, commit `812aa64d1`)

All findings below were verified against the official `inngest_1.57.0_linux_amd64.tar.gz` release binary (`v1.57.0`, commit `812aa64d1`) and cross-checked against upstream `main`. Section 7a was reproduced both inside our rootless QEMU/NBD ext4 guest (`5/5` lost + `5/5` settled control) and directly on the Linux host (`10/10` lost); Section 7b was reproduced via direct host-side A/B runs against the official `v1.57.0` binary.

### 7a. Follow-Up Comment on Open Issue `inngest/inngest#5335`

**Target:** `https://github.com/inngest/inngest/issues/5335`

````markdown
Confirmed on `inngest v1.57.0` (`812aa64d1`, source verified identical on `main`) under clean `SIGTERM` graceful shutdown (no crashes, no disk faults):

### Root Cause (`[reproduced]` + source verified)
1. **HTTP `200 OK` is returned before SQLite/DB persistence:** `/e/:eventKey` acknowledges `HTTP 200 OK` as soon as the event is published to the in-memory `mempubsub` broker, before the async subscriber executes `InsertEvent()`.
2. **Shutdown cancels in-flight handlers and does not drain `mempubsub`:** In `pkg/pubsub/broker.go:151-192` (`broker.Subscribe`):
   - Each received message spawns a goroutine (`wg.Add(1)` at `:151`) and passes the **same parent `ctx`** into `run(ctx, *m)` at `:169`.
   - When `SIGTERM` cancels `ctx`, in-flight `InsertEvent(ctx, ...)` calls are immediately cancelled, queued `mempubsub` messages are never drained, and `Subscribe` returns `nil` at `:188` without calling `wg.Wait()` (note the comment at `:147` says `"Break out of the loop and wait for all existing functions to complete."`).
   - *(Secondary observation, `[reproduced]` under `-ENOSPC` / `[code-reading]` at `pkg/pubsub/broker.go:169-179`: when `run(ctx, *m)` returns an error — e.g. SQLite `ENOSPC` / DB failure — the error is never logged, only silently NACKed in memory, and lost on shutdown.)*

### Reproduction (`[reproduced]` on Official `inngest v1.57.0`)
- **Command:** `inngest start --no-ui --host 127.0.0.1 --port 8288 --sqlite-dir <dir> --event-key <key> --signing-key <key>`
- **QEMU/NBD guest run (`wait_persisted_ms: 0`, `KeepAllUnflushed`):** Send 5 events (`POST /e/<key>` -> all `5/5` return `HTTP 200 OK`), immediately send clean `SIGTERM` (exits `0`), reboot into a fresh VM, query `GET /v1/events`: **`0/5` acknowledged events exist** (`main.db` `events` table has `0` rows).
- **Standalone Linux host check:** Same binary/flags on local `/tmp` SQLite dir sending 10 events -> immediate `SIGTERM` -> restart -> **`0/10` events recovered**.
- **Settled control (QEMU/NBD guest, waiting for `GET /v1/events` persistence before `SIGTERM`):** **`5/5` events recovered cleanly** (0 false positives).

### Suggested Fix (Sketch)
1. Pass a bounded shutdown-drain context (detached from the incoming-receive cancellation `ctx`, e.g. `context.WithoutCancel(ctx)` with a graceful shutdown timeout) to `run(...)` in `pkg/pubsub/broker.go:169`, drain buffered `mempubsub` items before stopping, and call `wg.Wait()` before returning from `Subscribe`.
2. Log `err` when `run(...)` fails in `pkg/pubsub/broker.go:169-179` so `-ENOSPC` / DB write failures are observable.
3. For strong durability on `/e/:eventKey`, persist events synchronously before returning `HTTP 200 OK` (or expose a synchronous-ingest option).
````

### 7b. New Issue — `inngest/inngest` (`v1.57.0` / `main`)

**Title:** `Self-hosted 'inngest start' never runs advertised in-memory Redis snapshot backups (singleNodeServiceOpts is always nil since PR #2612), permanently losing step.sleep runs and breaking idempotency on clean SIGTERM`

````markdown
### Summary
`inngest start --help` explicitly documents self-contained in-memory Redis durability via periodic snapshot backups:

```text
--redis-uri string  Redis server URI for external queue and run state. Defaults to self-contained, in-memory Redis server with periodic snapshot backups.
```

However, **`singleNodeServiceOpts` (`pkg/devserver/service.go:129`) is never assigned anywhere in the codebase** (regressed in PR `#2612` / `v1.9.0`, verified still `nil` on both `v1.57.0` commit `812aa64d1` and `main`). As a result:
- `HasRedisSnapshotsEnabled()` (`pkg/devserver/service.go:267-269`) unconditionally returns `false`.
- Neither periodic snapshots (`service.go:279-285`) nor shutdown snapshots in `Stop()` (`service.go:257-262`) ever run.
- Every clean `SIGTERM` restart of a default self-hosted `inngest start` instance wipes all in-memory `miniredis` state (scheduled `step.sleep` queue entries, in-flight run state, and idempotency keys).

Additionally, even if `singleNodeServiceOpts` is re-wired (`[code-reading]`):
- `inMemoryRedisClients()` (`pkg/devserver/redis.go:87-120`) creates **separate** `miniredis` servers for `sharded`, `unsharded`, `connect`, and `realtime`.
- `devserver.redisClient` is wired solely to `p.Clients.unsharded` (`pkg/devserver/service.go:85`), so `exportRedisSnapshot()` (`pkg/devserver/service.go:472-520`) only snapshots `unsharded` and would miss `p.Clients.sharded` (`FunctionRunStateClient`, which stores memoized step results and run state).

### Live Reproduction (`[reproduced]` via Host-Side A/B on Official `inngest v1.57.0`)
Running `inngest start --no-ui --host 127.0.0.1 --port 18293 --sqlite-dir <dir> --event-key <32-hex> --signing-key <32-hex>` on Linux with a minimal local HTTP SDK callback registered via `POST /fn/register` defining two functions:
- `idemp-charge`: `idempotency: "event.data.order_id"` on `billing/charge`
- `sleep-wf`: on `agent/run`, returns HTTP `206` `[{"id":"wait-step","op":"Sleep","name":"2s","opts":{"duration":"2s"}}]` on first call and records completion when invoked with `wait-step` in `steps`

Sequence:
1. Send `billing/charge` twice with `order_id="ORD-999"` before restart -> pre-restart deduplication works (`idemp-charge` executes **1** time).
2. Send `agent/run` (`WF-1`) -> first step executes and schedules the `2s` sleep (`sleep(0.8s)`).
3. Send clean `SIGTERM` to `inngest start`, wait for exit, and restart `inngest start` pointing to the same `--sqlite-dir`.
4. Send `billing/charge` again with the **same** `order_id="ORD-999"` and wait `3s`:
   - **Broken `idempotency`:** `idemp-charge` executes a **second time** for `ORD-999`.
   - **Orphaned `Sleep`:** `sleep-wf` never resumes after the `2s` sleep (`completed_sleep_wf` never fires).

### Suggested Fix (Sketch)
1. Either restore `SingleNodeServiceOpts` initialization (with a non-nil `PersistenceInterval` and `snapshotLock`) when `inngest start` runs without `--redis-uri` — AND extend `exportRedisSnapshot` / restore to cover **both** `p.Clients.unsharded` and `p.Clients.sharded` (or unify them onto one `miniredis` instance in single-node mode) —
2. Or, if embedded Redis persistence is intentionally deprecated in favor of external `--redis-uri`, update `inngest start --help` and log a prominent startup warning that queue/sleep/idempotency state is ephemeral without `--redis-uri` (and remove the dead `singleNodeServiceOpts` / `exportRedisSnapshot` code).
````
