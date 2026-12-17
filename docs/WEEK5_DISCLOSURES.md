# Ready-to-Post Upstream Disclosure Drafts (Week 5)

All drafts below have been diff-verified against exact upstream tags, raw source line numbers, compiled/checked suggested patches, `0-FP` 1:1 negative controls, byte-level `debugfs` dumps, and `<2.1 KB` 1-command Nemesis reproducers.

---

## 0. URGENT (Before `2026-12-23` Stale Auto-Close) — Comment on `tursodatabase/turso#12816`

**Target:** `https://github.com/tursodatabase/turso/pull/12816`

```markdown
Sharing an empirical finding from testing `v0.8.4` (`turso_core`) under live block `EIO` fault injection so this PR does not auto-close stale — plus a distinct follow-up Linux `fsyncgate` issue on checkpoint retry that remains even with this PR's fix.

### 1. Why PR #12816 Should Stay Open
Fixing `wal.checkpoint` so `restart_log` cannot run before `SyncDbFile` prevents single-shot WAL loss when `SyncDbFile` fails with `EIO`.

### 2. Distinct Follow-Up Bug Verified on `v0.8.4` (Retry-After-`EIO` / Linux `fsyncgate`)
Using a rootless QEMU + userspace NBD fault injector (`Nemesis`), injecting a single 1-shot `EIO` during `PRAGMA wal_checkpoint(TRUNCATE)` (`journal_mode=WAL, synchronous=FULL`) also reproduces classic Linux `fsyncgate` on retry even when `restart_log` is ordered after `SyncDbFile`:
1. The first checkpoint returns `EIO`; Linux ext4 discards dirty pages 2–5 of `db.sqlite` (leaving them all zeros on disk) and clears the kernel page-cache error bit (`AS_EIO` / `errseq_t`).
2. Retrying `PRAGMA wal_checkpoint(TRUNCATE)` on the same open fd sees `fsync()` return `0` (clean), advances `nbackfills`, and truncates `db.sqlite-wal` to `0` bytes.
3. Reopening `db.sqlite` fails with `Corrupt database: Invalid page type: 0` (`4/4` acknowledged rows permanently lost; `debugfs` confirms `db.sqlite-wal` = `0 B` and pages 2–5 of `db.sqlite` contain `0/4096` non-zero bytes).

### Sites Still Lacking `data_sync_retry=off` Enforcement on `main`
For follow-up hardening (or a companion PR), these 4 sync sites still do not abort/poison the database on `fsync` `EIO` before advancing/truncating the WAL:
1. `core/storage/pager.rs:5395-5424` (`SyncDbFile` during checkpoint)
2. `core/storage/wal.rs:5673` (`SyncWal`)
3. `core/storage/wal.rs:5995-6005` (post-`file.truncate(0)` WAL sync inside `truncate_log`)
4. `core/mvcc/database/checkpoint.rs:3448-3480` (`CheckpointState::SyncDbFile` in MVCC checkpoint)

Happy to share the 1.9 KB 1-command reproducer seed (`turso-0.8.4-checkpoint-fsyncgate-eio.seed`) or verify an updated branch directly.
```

---

## 1. New Issue — `qdrant/qdrant` (`v1.20.4`)

**Title:** `WAL Segment::flush_async advances flush_offset before view.flush(), causing silent data loss after transient EIO`

```markdown
### Summary
In `lib/wal/src/segment.rs:451-489` (`Segment::flush_async`, `v1.20.4`), `self.flush_offset = end` is updated at lines `461` and `478` **before** spawning the flush thread that executes `view.restrict(start, end - start).and_then(|_| view.flush())` (`msync(MS_SYNC)`):

```rust
let mut view = unsafe { self.mmap.clone() };
self.flush_offset = end;
...
thread::spawn(move || {
    trace!("{log_msg}");
    view.restrict(start, end - start).and_then(|_| view.flush())
})
```
*(By contrast, synchronous `Segment::flush()` at lines `421-448` already updates `self.flush_offset = end` only after `view.flush()?` succeeds.)*

If a transient block `EIO` causes `view.flush()` to fail on an early page (e.g., Page 0 of `open-1`), Linux discards the dirty page (zeroing bytes `[250..4095]` on disk, leaving a `0` record-length header at byte 250). On subsequent client retries and new upserts (`?wait=true`), Qdrant appends records after `flush_offset`, calls `view.restrict` / `view.flush()` **only** on `[self.flush_offset, new_end)` (permanently skipping zeroed Page 0), and returns **HTTP `200 OK`** for all subsequent points.

If the Qdrant process then crashes or reboots before background segment flushing persists those points (`SIGKILL` / power loss, even with `0` dropped or torn sectors), `Wal::open()` encounters `len == 0` at byte 250 of `open-1`, treats it as normal end-of-WAL with **zero warnings or errors**, and silently loses every point written after the failed flush.

### Reproduction (Verified on Official `qdrant-v1.20.4-x86_64-unknown-linux-musl`)
- **Config:** `wal_capacity_mb: 1`, `indexing_threshold_kb: 100000`, `flush_interval_sec: 5`, `on_disk_payload: true`, `payload_index: true`, `?wait=true` upserts (`32 KiB` payloads; high `indexing_threshold_kb` / `flush_interval_sec` keeps writes in the WAL rather than an already-flushed segment).
- **Fault:** Single 1-shot `EIO` on Page 0 writeback of `open-1` during upsert #1 (`k0001`), followed by client retry of `k0001` and upserts `k0002..k0004` (all returning HTTP `200 OK`), then abrupt crash (`SIGKILL`) & reboot with `KeepAllUnflushed` (`0` dropped sectors, `0` torn sectors).
- **Forensics (`debugfs` on `open-1`):**
  - Bytes `[250..4095]` of Page 0 are all `0x00` (`len == 0` at record header offset 250).
  - Points `k0001..k0004` sit intact on disk at offsets `33249`, `66177`, `99105`, `132033`.
  - On reboot, Qdrant logs no WAL corruption warning and returns **`0/4` points**.
- **Negative control (exact same config & `32 KiB` payloads, zero `EIO`, `DropAllUnflushed`):** `4/4` points recovered (0 false positives).

### Suggested Fix
1. Do not advance `self.flush_offset` before `view.flush()` succeeds: either return `(end, Result<()>)` from the `JoinHandle` and advance `flush_offset` on `Ok(())` when joined, or store `flush_offset` in an `Arc<AtomicUsize>` updated inside the spawned thread only after `view.flush()` returns `Ok(())`.
2. Because Linux clears dirty page state (`AS_EIO`) after a failed `msync()` writeback, treat a WAL `view.flush()` error as fatal for the active segment (poisoning/re-syncing rather than continuing to append past a zeroed page).
```

---

## 2. New Issue — `prometheus/prometheus` (`v3.17.0`)

**Title:** `tsdb/wlog: WL.Close() swallows fsync EIO and returns nil, promoting an all-zero checkpoint and deleting source WAL segments`

```markdown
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

Both `tsdb/wlog/checkpoint.go:514-516` (`wlog.Checkpoint`) and `tsdb/agent/checkpoint.go:141-143` rely on `if err := cp.Close(); err != nil` to guard checkpoint promotion. In production, `DB.compactHead` -> `Head.Truncate` -> `Head.truncateWAL` (`tsdb/head.go:1858-1865`) preserves active series definitions and post-`mint` samples solely via `wlog.Checkpoint` before truncating old WAL segments. Because `cp.Close()` always returns `nil` even when `w.fsync(w.segment)` fails with `EIO`:
1. `wlog.Checkpoint()` promotes the zeroed `checkpoint.XXXXXXXX.tmp` directory to `checkpoint.XXXXXXXX`.
2. `Head.truncateWAL()` (`tsdb/head.go:1865`) immediately calls `h.wal.Truncate(last + 1)`, permanently deleting the original healthy WAL segments `00000000..last`.
3. On clean restart (`tsdb.Open`), Prometheus raises **no error and no corruption warning**, silently losing every active series and sample that lived in the deleted WAL segments.

### Empirical Reproduction (`github.com/prometheus/prometheus v0.317.0`)
- Using the official `tsdb` module (`WALSegmentSize: 32768`, `40 KiB` label values creating WAL segments `00000000..00000011`), appended 5 series (`k0001..k0005`), invoked `db.Head().Truncate(100)` (the exact `wlog.Checkpoint` + `h.wal.Truncate` path executed by `compactHead`), and called `db.Close()`.
- Injected a single 1-shot block `EIO` during `wlog.Checkpoint()`'s `fsync` of `checkpoint.00000006/00000000`, with zero power-cut (`KeepAllUnflushed`, `0` dropped/torn sectors).
- Both `db.Head().Truncate(100)` and `db.Close()` returned `nil`.
- **Disk forensics (`debugfs`):**
  - `prom_tsdb/wal/` contains only `checkpoint.00000006` and `00000007..00000011` (`00000000..00000006` deleted).
  - `prom_tsdb/wal/checkpoint.00000006/00000000` (`131,072` bytes = 32 × 4 KiB pages) has **`0 / 4096` non-zero bytes on every page `0..31`**.
- **Restart result:** `tsdb.Open` succeeds with zero warnings and recovers only `k0004..k0005` (**3/5 committed series silently lost**).
- **Negative control (zero `EIO`):** `5/5` series recovered cleanly.

### Suggested Fix
Propagate both `w.fsync(w.segment)` and `w.segment.Close()` errors from `WL.Close()` (e.g., via `errors.Join(syncErr, closeErr)` after unregistering metrics and marking `w.closed = true`) so `wlog.Checkpoint()` aborts and removes `cpdirtmp` without truncating source WAL segments.
```

---

## 3. New Issue — `Deuxfleurs/garage` (`v2.6.0`, Gitea)

**Title:** `Persister::save / save_async uses O_TRUNC without temp-file/fsync/rename, wiping cluster_layout to version 0 on ENOSPC`

```markdown
### Summary
In Garage `v2.6.0`, `src/util/persister.rs:55-86` (`Persister::save` at lines `55-67` and `Persister::save_async` at lines `79-86`) overwrites critical metadata files (`cluster_layout`, `data_layout`, `peer_list`, `scrub_info`, `lifecycle_worker_state`) **in place** using `OpenOptions::truncate(true)` / `tokio::fs::File::create()` (`O_TRUNC`), without writing to a temporary file, calling `sync_all()`, or atomically renaming — even when `metadata_fsync = true` and `data_fsync = true` are set.

Combined with:
1. `src/rpc/layout/manager.rs:233-238` (`LayoutManager::save_cluster_layout`, introduced in `#1158` fixing `#1150`), which logs and discards the write error (so `garage layout assign` and `garage layout apply` both exit `0`!), and
2. `src/rpc/layout/manager.rs:57-61` (`LayoutManager::new`), which treats a decode error on `cluster_layout` as `INFO: No valid previous cluster layout stored (...), starting fresh.` and resets the layout to version `0`,

a temporary `-ENOSPC` during any routine layout update permanently destroys `cluster_layout` — **even if disk space is freed before a clean graceful shutdown (`SIGTERM`), with no power-cut at all**.

### Reproduction (Verified on Official `garage v2.6.0` Static Musl Binary)
1. Configure `metadata_fsync = true`, `data_fsync = true`, `db_engine = "lmdb"`, `replication_factor = 1`.
2. Apply layout v1 (`cluster_layout` = `797 B`), create bucket `nemesis`, and PUT 4 objects (`k0001..k0004`, HTTP `200 OK`).
3. Fill `/mnt/data` to `0` free bytes (`fallocate`, true Linux `-ENOSPC`).
4. Run a routine layout v2 update (`garage layout assign` + `garage layout apply --version 2`) whose encoded `LayoutHistory` exceeds 1 ext4 4 KiB block (`>4096 B` — modeled via node tags in a 1-node test; multi-node production clusters cross `4 KiB` naturally as `LayoutHistory` grows across nodes/versions, and even `<4 KiB` layouts are wiped to `0 B` on any crash between `O_TRUNC` and `write_all` or if a concurrent writer claims the freed block).
   - `File::create` (`O_TRUNC`) truncates the healthy `797 B` `cluster_layout`.
   - `write_all` writes 4096 B and fails with `ENOSPC` allocating block #2.
   - `save_cluster_layout` swallows the error; both CLI commands exit `0`.
5. PUT a 5th small object (`k0005`, `256 B`), which succeeds HTTP `200 OK` inside pre-allocated LMDB space (`5/5` acknowledged).
6. Free disk space (`unlink`) and gracefully stop Garage (`SIGTERM`).
7. Restart Garage cleanly:
   - `debugfs` confirms `/garage_meta/cluster_layout` is truncated at exactly `4096 B` (1 extent).
   - Garage logs:
     - `ERROR garage_util::persister: Unable to decode persisted data file /mnt/data/garage_meta/cluster_layout`
     - `INFO garage_rpc::layout::manager: No valid previous cluster layout stored (...), starting fresh.`
   - `garage layout show` reports `No nodes currently have a role in the cluster.`
   - While underlying `garage_data` blobs remain on disk, every S3 request returns **HTTP 500 `Internal error: Layout not ready`**, rendering all `5/5` acknowledged S3 objects inaccessible (and losing `LayoutHistory` on multi-node clusters).
- **Negative control (identical layout v2 tags, zero `-ENOSPC`):** `5/5` S3 objects recovered cleanly.

*(Related observation while testing `metadata_fsync = true, data_fsync = true` under sudden power-cut on a freshly initialized node: `node_key` (`src/rpc/system.rs:235-247`, caller `:263`) and `garage-marker` are also written without `fsync`, causing permanent boot failure with `Corrupt node_key file` / `Mismatched content for marker file 'garage-marker' in data dir`.)*

### Suggested Fix
1. In `Persister::save` and `Persister::save_async`, write to a sibling temporary file (`<file>.tmp`), call `file.sync_all()` when `metadata_fsync` is enabled, atomically `rename()` over `self.path`, and `sync_all()` the parent directory.
2. Propagate `save_cluster_layout()` errors instead of silently returning success on layout mutations, and refuse to silently reset to an empty version-0 layout when a non-empty `cluster_layout` file exists on disk but fails decoding.
```

---

## 4. New Issue — `meilisearch/meilisearch` (`v1.60.2`)

**Title:** `Index & task compaction calls file.persist(src_path) before file.sync_all(), permanently corrupting data.mdb to all-zeros on transient EIO`

```markdown
### Summary
Both compaction paths in Meilisearch `v1.60.2` atomically replace the live LMDB `data.mdb` **before** calling `file.sync_all()` on the compacted temporary copy:

1. **Stable GA endpoint (`POST /indexes/:uid/compact`) — `crates/index-scheduler/src/scheduler/process_batch.rs:746-751`:**
   ```rust
   match file.persist(src_path) {
       Ok(file) => file.sync_all()?,
       Err(PersistError { error, file: _ }) => return Err(Error::IoError(error)),
   };
   ```
2. **Task queue compaction (`POST /tasks/compact`, PR `#6193`, requires experimental feature `taskQueueCompactionRoute` at `routes/tasks/compact.rs:60`) — `crates/meilisearch/src/routes/tasks/compact.rs:174-180`:**
   ```rust
   let file = dest_file.persist(&src_path)?;

   // If `persist` succeeds, the compaction is considered successful. Any fallible calls that follow are not critical.
   // If one fails, the server will need to be restarted anyway. Conversely, we do not force a server restart
   // if compaction itself failed.
   _ = file.sync_all();
   ```
   *(which additionally ignores any `sync_all()` error and returns HTTP `200 OK`.)*

### Exact Failure Sequence (`v1.60.2`, Verified Live)
1. Index documents `k0001..k0003` (`movies` index, durably flushed).
2. Invoke `POST /indexes/movies/compact`.
3. `file.persist(src_path)` renames `data.mdb.cpy -> data.mdb` (unlinking the healthy old `data.mdb` inode).
4. A single 1-shot `EIO` strikes `file.sync_all()?` (`49,152 B` write). Linux ext4 discards the dirty pages of the renamed `data.mdb`, leaving it all-zeros on an unwritten extent. The compaction task reports `status: "failed"` (`IoError`), **but the healthy old `data.mdb` is already unlinked**, so `k0001..k0003` are already lost on restart even if the operator stops Meilisearch immediately.
5. Moreover, because `process_batch.rs:747` returns early before `close_index` / reopen (lines `759-765`), if the server keeps running it continues accepting subsequent writes (`k0004` returns `status: "succeeded"`) into the **unlinked** old inode.
6. After clean graceful shutdown (`SIGTERM`, zero power-cut, `0` dropped/torn sectors), the unlinked old inode is freed by the kernel.
7. **Disk forensics (`debugfs`):** `/meili_data/indexes/<uuid>/data.mdb` (`49,152 B`, 12 pages) sits on unwritten extent `(0-11[u]):1621-1632` with **`0` non-zero bytes**.
8. On restart, querying `movies` permanently fails with HTTP `500` `invalid_store_file` (`The database file is in an invalid state.`), losing **`4/4` acknowledged documents**.
- **Negative control (identical compaction + `k0004` + clean reboot, zero `EIO`):** `4/4` docs recovered cleanly.

*(Bonus note regarding closed issue `#4584` "Sometimes VERSION files can be created empty": `crates/meilisearch-types/src/versioning.rs:24-30` calls `file.flush()?` — which is a no-op on `std::fs::File` — rather than `file.as_file().sync_all()?` + parent directory `fsync()`. Under an abrupt power-cut (`DropAllUnflushed`, zero `EIO`), fresh Meilisearch `v1.60.2` still permanently fails to start with `Meilisearch (v1.60.2) failed to infer the version of the database.`.)*

### Suggested Fix
1. Call `file.as_file().sync_all()?` **before** `file.persist(src_path)?` in both `process_batch.rs:746` and `routes/tasks/compact.rs:174`, followed by `File::open(parent_dir)?.sync_all()?`.
2. In `routes/tasks/compact.rs`, propagate `sync_all()` errors before `persist()` instead of discarding them with `_ = file.sync_all();`.
3. In `crates/meilisearch-types/src/versioning.rs:28`, replace `file.flush()?` with `file.as_file().sync_all()?` before `file.persist(version_path)?`, plus parent directory `sync_all()`.
```

---

## 5. New Issue — `weaviate/weaviate` (`v1.41.3`)

**Title:** `cluster: fsmSnapshot.Persist ignores sink.Close() errors and omits sink.Cancel(), causing Raft log compaction with empty snapshots/ and permanent boot panic (log not found)`

```markdown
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
1. **Unchecked `sink.Close()` error:** When `Encode()` succeeds into page cache and `sink.Close()` fails with `EIO` (or `ENOSPC`), `FileSnapshotSink.Close()` aborts without committing a snapshot — but `defer sink.Close()` discards the error and `Persist()` returns `nil`. `hashicorp/raft` then immediately calls `compactLogs()`, permanently deleting Raft logs from `raft.db` with **zero snapshot on disk**.
2. **Missing `sink.Cancel()` on `Encode` error:** If `Encode()` fails midway, `defer sink.Close()` still executes instead of `sink.Cancel()`, which can compute a valid CRC64 over truncated JSON, promote the corrupt snapshot, and reap the previous healthy snapshot.

### Reproduction (Verified Live on Official `weaviate-v1.41.3-linux-amd64` Static Binary)
- Started single-node Raft with fast snapshot settings (`RAFT_BOOTSTRAP_EXPECT=1`, `RAFT_SNAPSHOT_INTERVAL=2`, `RAFT_SNAPSHOT_THRESHOLD=4`, `RAFT_TRAILING_LOGS=1`). *(With upstream defaults `RAFT_TRAILING_LOGS=10240`, `RAFT_SNAPSHOT_THRESHOLD=8192`, `RAFT_SNAPSHOT_INTERVAL=30s`, the same unrecoverable log-gap panic triggers on a single `EIO` whenever >10,240 Raft entries commit before the first snapshot tick—e.g. bulk tenant/collection creation—or on 2 consecutive failed snapshots after a prior snapshot, or whenever operators lower `RAFT_TRAILING_LOGS < RAFT_SNAPSHOT_THRESHOLD`.)*
- Created 4 schema collections (`POST /v1/schema` -> `200 OK`), triggering `fsmSnapshot.Persist(sink)`.
- Injected a single 1-shot `EIO` on `state.bin.Sync()` (`110,592 B`) inside `defer sink.Close()`, created a 5th collection (`200 OK`), and performed a **clean graceful shutdown (`SIGTERM`, zero power-cut, `0` dropped/torn sectors)**.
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
- **Negative control (identical Raft snapshot + 5 collections + clean reboot, zero `EIO`):** `5/5` collections recovered cleanly.

### Suggested Fix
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
```

---

## 6. Follow-Up Reproducer Comments on Existing Open Issues

### `valkey-io/valkey#1148`
> Confirmed still reproducible on unmodified `valkey-server 9.2.2` with `--appendonly yes --appendfsync always --aof-load-truncated yes --aof-use-rdb-preamble no`: `ext4` `dioread_nolock` unwritten extent `(0[u])` NUL-pads `incr.aof` after concurrent `BGREWRITEAOF` + abrupt power-cut (`0` torn sectors) -> `Bad file format reading the append only file`. Committed a `<2 KB` 1-command rootless reproducer (`valkey-9.2.2-aof-zero-pad-1148.seed`) that reproduces deterministically in `411 ms`.

### `quickwit-oss/tantivy#3276`
> Confirmed still reproducible on `tantivy v0.27.0`: `save_metas()` omits a trailing `sync_directory()`, silently losing acknowledged `IndexWriter::commit()` documents under `DropAllUnflushed` (0-FP negative control passes when parent dir is synced). Committed a `<2 KB` 1-command rootless reproducer (`tantivy-0.27.0-save-metas-lost-commit-3276.seed`) reproducing in `801 ms` live / `404 ms` exact-disk.
