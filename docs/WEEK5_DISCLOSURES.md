# Upstream Disclosures (Filed 2026-12-18)

All GitHub issues and PR comments below have been posted upstream and verified against exact release tags, raw source line numbers, byte-level `debugfs` dumps, and matched zero-fault controls.

| Target | Posted Upstream Link |
|---|---|
| Turso PR `#12816` (`5cc25a38`) | https://github.com/tursodatabase/turso/pull/12816#issuecomment-7847357473 |
| Qdrant `v1.20.4` | https://github.com/qdrant/qdrant/issues/12243 |
| Prometheus TSDB `v3.17.0` | https://github.com/prometheus/prometheus/issues/20932 |
| Meilisearch `v1.60.2` | https://github.com/meilisearch/meilisearch/issues/6813 |
| Weaviate `v1.41.3` | https://github.com/weaviate/weaviate/issues/14378 |
| Valkey `9.2.2` | https://github.com/valkey-io/valkey/issues/1148#issuecomment-7849223894 |
| Tantivy `v0.27.0` | https://github.com/quickwit-oss/tantivy/issues/3276#issuecomment-7849263344 |
| Inngest `v1.57.0` (`#5335` comment) | https://github.com/inngest/inngest/issues/5335#issuecomment-7849360810 |
| Inngest `v1.57.0` (Redis snapshots) | https://github.com/inngest/inngest/issues/5492 |

## Shared Test Environment, Fault Model & Reproducibility

Include this context in each upstream report (or link back to it):
- **Guest kernel & OS:** Alpine `linux-virt 7.3.9-r0` (`7.3.9-0-virt`) with Alpine `3.25.1` musl rootfs (except Meilisearch, which runs the official glibc binary with transplanted Debian 13 `glibc` inside the same guest).
- **Data filesystem:** `32 MiB` ext4 (`mke2fs 1.47.4 -b 4096 -J size=4`), mounted `barrier=1,data=ordered,errors=remount-ro` at `/mnt/data`.
- **Storage bus & fault injection:** QEMU `microvm` `virtio-blk` backed by userspace NBD (`no-flush:false`). Faults are either a single transient 1-shot `EIO` on a target `NBD_CMD_WRITE` or true guest-side ext4 `-ENOSPC` (`fallocate` fill file).
- **Crash & recovery model:** Every trial ends with a VM hard-stop (`SIGKILL`) applying the stated disk policy (`KeepAllUnflushed` retains all completed NBD writes with `0` dropped/torn sectors; `DropAllUnflushed` drops volatile writes after the last `NBD_CMD_FLUSH`), followed by recovery in a **fresh VM boot** (simulating machine reboot / full page-cache eviction — not an in-place process restart on a warm host page cache).
- **Linux failed-writeback semantics:** After a failed writeback `EIO`, Linux marks the page-cache folio clean while leaving the underlying allocated disk extent stale or zeroed (`unwritten` / unpersisted), and advances the per-fd `errseq_t` cursor on the next `fsync()`. Because the folio remains clean in cache until eviction or machine reboot, the stale/zeroed disk contents become visible upon reboot or page-cache eviction.
- **Replaying seeds locally:** Replaying any committed `.seed` requires first building the guest image (`./scripts/build-guest.sh`) and target pack (`./scripts/build-packs.sh <target>`). Note that pinned Alpine/Debian package mirror URLs can rotate over time. Live replay for async/multi-threaded targets (`Qdrant`, `Prometheus`, `Valkey`) can shift by ±1–2 blocks across runs; `--exact-disk` replays recovery deterministically against the committed `.cow.json` crashed ext4 image.

---

## 0. Posted Comment — `tursodatabase/turso#12816`

> **Verified live directly against PR `#12816` head commit `5cc25a381907` (`turso_core 0.9.0-pre.7`, default `PRAGMA data_sync_retry = OFF` at `core/database.rs:3092`)**, in addition to stock `v0.8.4`.

**URL:** https://github.com/tursodatabase/turso/pull/12816#issuecomment-7847357473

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

## 1. Posted Issue — `qdrant/qdrant#12243` (`v1.20.4`)

**URL:** https://github.com/qdrant/qdrant/issues/12243  
**Title:** `WAL view.flush() EIO is not treated as fatal for the active segment, causing silent data loss on subsequent ?wait=true writes`

````markdown
### Summary
On `?wait=true` writes, `lib/collection/src/update_workers/update_worker.rs:358-365` calls `wal.blocking_lock().flush()` -> `SerdeWal::flush` (`lib/shard/src/wal.rs:254`) -> `Wal::flush_open_segment` (`lib/wal/src/lib.rs:310`) -> `Segment::flush` (`lib/wal/src/segment.rs:421-448`), which executes `view.flush()?` (`msync(MS_SYNC)` at line `436`).

If a transient block `EIO` fails `view.flush()?` on Page 0 of `open-1`:
1. `update_worker.rs:175-184` returns an error for that request (`"Can't flush WAL before operation ..."`), keeps the worker running, and leaves the active WAL segment open and writable.
2. Linux marks Page 0's folio clean while leaving disk bytes `[248..4095]` zeroed (written extent `(0):2117`, last non-zero byte `247`, `len == 0` and `stored_crc == 0` at offset `248`) and consumes `errseq_t`.
3. On subsequent retries and `?wait=true` upserts, `Segment::append()` writes new entries at offsets `33176, 66104, 99032, 131960` (`len = 32916`, stride `32928`, after attempt #1 in `[248, 33176)`). `Segment::flush()` runs `msync(MS_SYNC)` over `[flush_offset=248, new_end)` (rounded down by `memmap2` to `[0, new_end)`), skips already-clean Page 0, returns `Ok(())`, and Qdrant acknowledges **HTTP `200 OK`** for all `4/4` points.
4. On fresh-VM reboot before the next `flush_interval_sec` (5 s) segment flush — even with `KeepAllUnflushed` (0 dropped or torn sectors) — `Segment::open()` (`lib/wal/src/segment.rs:272-295`) reads `len == 0` at byte `248`, hits CRC mismatch against `stored_crc == 0`, suppresses the warning (`if stored_crc != 0` at `:286-287`), and silently loses `4/4` points.

*(Separate code-reading note: `Segment::flush_async()` at `lib/wal/src/segment.rs:451-489` also advances `self.flush_offset = end` at `:461,:478` before the spawned thread finishes `view.flush()`. Related open PRs: #12233, #11333.)*

- **Control check:** 1:1 matched config, `32 KiB` payloads, `KeepAllUnflushed`, no `EIO` -> `4/4` points recovered cleanly.
- **Reproducer seed:** `docs/reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed` (`--exact-disk` replays in `685 ms`).
````

---

## 2. Posted Issue — `prometheus/prometheus#20932` (`v3.17.0`)

**URL:** https://github.com/prometheus/prometheus/issues/20932  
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

## 3. Posted Issue — `meilisearch/meilisearch#6813` (`v1.60.2`)

**URL:** https://github.com/meilisearch/meilisearch/issues/6813  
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

## 4. Posted Issue — `weaviate/weaviate#14378` (`v1.41.3`)

**URL:** https://github.com/weaviate/weaviate/issues/14378  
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

## 5. Posted Reproducer Comments on Existing Open Issues

### `valkey-io/valkey#1148` (https://github.com/valkey-io/valkey/issues/1148#issuecomment-7849223894)

````markdown
Confirmed still reproducible on Alpine `valkey-9.2.2-r0.apk` (`valkey-server 9.2.2`, Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 `-b 4096 -J size=4`, `barrier=1,data=ordered`) with `--appendonly yes --appendfsync always --aof-load-truncated yes --aof-use-rdb-preamble no`: `ext4` `dioread_nolock` unwritten extent `(0[u])` NUL-pads `incr.aof` after concurrent `BGREWRITEAOF` + abrupt power-cut (`0` torn sectors) -> `Bad file format reading the append only file`. Committed a `1.8 KB` (`1,805 B`) rootless reproducer (`docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed`) whose `--exact-disk` recovery replay reproduces deterministically in `411 ms` (live replay is timing-sensitive due to `BGREWRITEAOF` fork scheduling).
````

### `quickwit-oss/tantivy#3276` (https://github.com/quickwit-oss/tantivy/issues/3276#issuecomment-7849263344)

````markdown
Confirmed still reproducible on `tantivy v0.27.0` (Alpine `linux-virt 7.3.9-r0`, 32 MiB ext4 `-b 4096 -J size=4`, `barrier=1,data=ordered`): `save_metas()` omits a trailing `sync_directory()`, silently losing acknowledged `IndexWriter::commit()` documents under `DropAllUnflushed` power-cut. Committed a `~2.1 KB` (`2,115 B`) rootless reproducer (`docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed`) reproducing in `801 ms` live / `404 ms` `--exact-disk`.
````

---

## 6. AI/Workflow Infra Disclosures — `inngest/inngest` (`v1.57.0`, commit `812aa64d1`)

### 6a. Posted Comment on Open Issue `inngest/inngest#5335`

**URL:** https://github.com/inngest/inngest/issues/5335#issuecomment-7849360810

````markdown
Related data point on `inngest v1.57.0` (`812aa64d1`, verified identical on `main`): graceful `SIGTERM` (`exit 0`) silently drops `HTTP 200 OK` events queued in `mempubsub` before SQLite persistence (`pkg/cuedefs/config/config.cue:57-59` defaults eventstream to in-memory; `runner.go:199` calls `broker.SubscribeN(..., 1000)` at `pkg/pubsub/broker.go:96-192`).

- **Immediate `SIGTERM`:** `10/10` events acknowledged `HTTP 200 OK`, clean `SIGTERM` (`exit 0`, logs: `10` `publishing event`, `0` `received event`) -> `0/10` recovered on restart.
- **Settled control:** Waiting until `GET /v1/events` sees all 10 events (`257 ms`) before `SIGTERM` -> `10/10` recovered cleanly (~200-300 ms shutdown loss window).
- **Code-reading notes (`pkg/pubsub/broker.go:169-188`):** passes cancelled parent `ctx` to `run(ctx, *m)`, omits `wg.Wait()` before returning `nil`, and NACKs `run(...)` errors without logging.
````

### 6b. Posted Issue — `inngest/inngest#5492` (`v1.57.0` / `main`)

**URL:** https://github.com/inngest/inngest/issues/5492  
**Title:** ``inngest start` without `--redis-uri` never snapshots its in-memory Redis, so a restart drops sleeping runs and idempotency keys`

````markdown
Both `inngest start --help` and https://www.inngest.com/docs/self-hosting advertise periodic + shutdown Redis snapshots to SQLite when running without `--redis-uri`, yet `singleNodeServiceOpts` (`pkg/devserver/service.go:129`) is never assigned anywhere in the codebase (regressed in #2612 / `bcf64bbf`, shipped in `v1.8.2`, still `nil` on `v1.57.0` and `main`).

- `HasRedisSnapshotsEnabled()` (`service.go:267-269`) always returns `false`, skipping startup `importRedisSnapshot()` (`:185-186`), periodic snapshots (`:279-285`), and shutdown `Stop()` snapshots (`:257-262`).
- Even if re-wired, `exportRedisSnapshot()` (`service.go:472-607`) reads only `p.Clients.unsharded` (`service.go:85`) and misses `p.Clients.sharded` (`FunctionRunStateClient` at `pkg/devserver/redis.go:239`).
- **Live A/B reproduction (`inngest v1.57.0`, hand-written Python HTTP SDK emulator, `idempotency: "event.data.order_id"`, `10s` `Sleep` step, `13.5s` wait):**
  - No-restart control: `idemp` executes `1` time for 3 duplicate `ORD-999` events; `sleep-wf` resumes cleanly at `t = 10.46s`.
  - Clean `SIGTERM` restart at `0.8s` (`exit 0`): `idemp` executes `2` times for `ORD-999` (`t = 0.45s`, `t = 2.37s`), and `sleep-wf` never resumes (`0` completions over `13.5s`).
````
