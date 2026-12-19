# Pattern: Swallowed `fsync` / `Close` `EIO` During Compaction (`swallowed-fsync-eio-compact.md`)

## Signature
- `LostAcknowledgedWrite`, `VerifyCmdFailed`, or all-zero data/checkpoint files after transient `disk_eio = true` (`FlushAfterMarker` / `eio_at_marker`).
- Target returns HTTP `200` / `Ok` even though NBD returned `EIO` on `NBD_CMD_FLUSH` or `NBD_CMD_WRITE`, then deletes source WAL segments or promotes a zero-filled compaction artifact.

## Root Mechanism
Many storage engines wrap file close/sync in helper methods (`WL.Close()`, `sink.Close()`, `compact()`, `tempfile.persist()`) that either:
1. Ignore the error returned by `fsync(fd)` / `Close()` (e.g., Go `defer f.Close()` without checking return value, or Rust ignoring `sync_all()` error),
2. Persist/rename the destination file *before* calling `sync_all()`, leaving an all-zero file at the live path when `EIO` aborts sync, or
3. Proceed to delete source WAL segments / compact the Raft log despite the failed checkpoint flush.

## How Nemesis Catches It
- Arms causal `FlushAfterMarker` / `WriteEio` right on `eio_at_marker` (e.g., compaction or checkpoint marker) and disarms cleanly on `after_<marker>`.
- Boots recovery VM to prove whether committed writes survived or turned into all-zero / missing state.

## Root-Cause Fix
1. Always call `fsync(fd)` explicitly **before** `close(fd)` AND **before** `rename()`/`persist()`.
2. Never discard `Close()` / `sync_all()` errors (`defer` in Go must assign named `err` return!).
3. On ANY `write`/`fsync`/`close` error: abort the promotion, cancel/remove the temp artifact, preserve all source WAL segments untouched, and surface the error to the caller.

## False-Fix Trap
- Catching `EIO` only on `write()` while ignoring `fsync()`/`Close()`: on Linux buffered I/O, block-layer writeback errors are normally delivered asynchronously on `fsync()`, NOT on `write()`.
