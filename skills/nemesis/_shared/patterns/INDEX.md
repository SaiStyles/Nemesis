# Crash-Consistency Bug-Class Pattern Index

Use this table as a diagnostic compass — load only the matching cards (keeping step context `<6.5k tok`). These 8 cards cover common Linux storage & side-effect classes, **not every possible bug** — if evidence points outside them (e.g., distributed consensus, lockfiles, protocol framing, concurrency), diagnose from first principles.

| Pattern Card | Primary Symptom / Signature | Typical Fault Mode |
|---|---|---|
| `ext4-uninit-guard.md` | FIEMAP reports `UNWRITTEN` extents or Row-1 `ext4` advisory; data disappears or reads zero after torn/power-cut on `ext4` | `power_cut` / `torn_4k` on `ext4` -> verify on `fs = "xfs"` |
| `in-place-multipage-torn.md` | Corrupted header, broken B-tree/page checksum, or boot crash after 4 KiB torn overwrite of >4 KiB block | `torn_4k` / `power_cut` on multi-page file overwrite |
| `atomic-rename-dir-sync.md` | Committed file vanishes or reverts to old version after `write -> fsync(file) -> rename` without parent-dir `fsync` | `power_cut` (`DropAllUnflushed` / `Reorder`) |
| `checkpoint-truncate-order.md` | WAL/source deleted or truncated before checkpoint/snapshot file + parent directory are durable | `power_cut` between checkpoint write and WAL unlink |
| `swallowed-fsync-eio-compact.md` | Compaction/checkpoint `Close()`/`fsync()` ignores `EIO`, promotes all-zero file, or drops source segments | `disk_eio` (`FlushAfterMarker` / `eio_at_marker`) |
| `fsyncgate-errseq-poison.md` | After first `fsync` `EIO`, Linux `errseq_t` clears error; subsequent `fsync` returns `0` while dirty pages were discarded | `disk_eio` + `continue_after_fault` |
| `init-and-zero-pad-recovery.md` | Boot panic (`unexpected EOF`, `log not found`, `bad magic`) on empty/zero-padded WAL tail or uninitialized state dir | `power_cut` / `enospc` during bootstrap or tail append |
| `idempotency-and-side-effects.md` | `ExternalSideEffectDivergence`: Duplicate charge, Orphan external call (`E_ext \ E_db`), or Phantom DB record (`E_db \ E_ext`) | `[[service.mocks]]` `commit_before_fault` + TCP/SSE drop + crash |
