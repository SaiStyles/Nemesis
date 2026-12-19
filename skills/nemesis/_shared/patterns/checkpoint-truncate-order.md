# Pattern: Checkpoint / Snapshot Truncate Ordering (`checkpoint-truncate-order.md`)

## Signature
- `LostAcknowledgedWrite`, `VerifyCmdFailed`, or boot failure (`log not found`, missing snapshot, empty state) after a power cut during checkpointing, compaction, or Raft log compaction.
- `nemesis inspect` shows the failing crash cut falls right between checkpoint/snapshot creation and WAL truncation or segment deletion.

## Root Mechanism
Compaction/checkpointing moves committed state from source segments (WAL / Raft log / active memtable) into a new consolidated file (checkpoint / snapshot / SSTable) and then frees the old source segments. If the old segments are unlinked or truncated *before* the new checkpoint file AND its parent directory entry (and any manifest/CURRENT pointer) are `fsync`ed to disk, a crash drops the new checkpoint while keeping the unlink/truncation of the old WAL — permanently erasing committed data or leaving Raft unable to boot (`log not found`).

## How Nemesis Catches It
- `Reorder` and `DropAllUnflushed` crash cuts between the checkpoint write barrier and the WAL unlink/truncate barrier.
- `disk_eio` armed on the checkpoint/snapshot marker (`eio_at_marker`) catching unverified sink/snapshot closes before log compaction proceeds.

## Root-Cause Fix
Enforce a strict durability barrier before any destructive cleanup:
1. Write complete checkpoint/snapshot/SSTable to a temp file.
2. `fsync(temp_fd)` and verify `Ok` (abort + cancel sink on ANY error; never proceed to compaction).
3. Atomically `rename(temp, final)` + update manifest if applicable, then `fsync(manifest_fd)` and `fsync(parent_dir_fd)`.
4. **ONLY AFTER** step 3 succeeds, truncate/unlink old WAL segments or advance Raft compaction index, then `fsync(wal_dir_fd)`.

## False-Fix Trap
- Ignoring `sink.Close()` error or omitting `sink.Cancel()` in Raft `FSMSnapshot.Persist`: the Raft library assumes snapshot succeeded and compacts the log even when the snapshot directory is empty.
- Calling `ftruncate(wal, 0)` without a preceding `fsync(checkpoint)` + `fsync(dir)`.
