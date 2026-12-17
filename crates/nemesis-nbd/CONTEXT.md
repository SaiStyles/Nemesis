# nemesis-nbd — Context Contract (ICM)

## Purpose
Layer 1 Virtual Block Crash-Amnesia Engine: an async Rust RFC-compliant NBD server over a local Unix socket connected to QEMU `virtio-blk` (`cache.no-flush=off`, `write-cache=on`).

## Owned Interfaces
- `store.rs` — `BaseDisk`, validated `DurableSnapshot` (CoW 512B sector overlay with monotonic `seq` and reboot epoch normalization), `BlockStore` (strict 512B sector-aligned volatile write cache, zero-allocation `ZeroSectors`, faithful `FLUSH`/`FUA`/`TRIM`/`WRITE_ZEROES`, FUA pruning, optional `PreFlushBarrier` CoW capture), `NbdTraceEvent`.
- `crash.rs` — `CrashPolicy` (`DropAllUnflushed`, `KeepAllUnflushed`, `ReorderSubset`, `TornWrite`, `PrefixCut`, `ExplicitMask`), pure `apply_crash()` producing `CrashOutcome` and hardened `CowDiskPatch`.
- `protocol.rs` & `server.rs` — Spec-validated Fixed Newstyle NBD server with unified `Mutex<NbdSharedState>` + `watch::channel` freeze/shutdown (zero TOCTOU, zero lost-wakeup, zero idle-client shutdown deadlock).

## Hard Invariants
- All block I/O is strictly 512B sector-aligned (`offset % 512 == 0 && len % 512 == 0 && len > 0`); no sub-sector live-RMW byte smuggling.
- `NBD_CMD_FLUSH` commits all prior completed volatile ops; `NBD_CMD_FLAG_FUA` commits *only* that op's sectors and prunes shadowed earlier volatile sectors.
- Rebooted post-crash snapshots (`CowDiskPatch::apply_to_base`, `normalize_for_reboot`) reset durable sector `seq = 0` so subsequent boot writes (`op_seq >= 1`) never silently drop.
- Never advertise `NBD_FLAG_CAN_MULTI_CONN`.
