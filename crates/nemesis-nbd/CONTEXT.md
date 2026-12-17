# nemesis-nbd — Context Contract (ICM)

## Purpose
Layer 1 Virtual Block Crash-Amnesia & Live Block-Fault Engine: an async Rust RFC-compliant NBD server over a local Unix socket connected to QEMU `virtio-blk` (`cache.no-flush=off`, `write-cache=on`).

## Owned Interfaces
- `store.rs` — `BaseDisk`, validated `DurableSnapshot` (CoW 512B sector overlay with monotonic `seq` and reboot epoch normalization), `BlockStore` (strict 512B sector-aligned volatile write cache, zero-allocation `ZeroSectors`, faithful `FLUSH`/`FUA`/`TRIM`/`WRITE_ZEROES`, FUA pruning, optional `PreFlushBarrier` CoW capture with exact `metrics_before_flush`/`trace_seq_before_flush`), `NbdTraceEvent`.
- `crash.rs` — `CrashPolicy` (`DropAllUnflushed`, `KeepAllUnflushed`, `ReorderSubset`, `TornWrite`, `TornWrite4K` with `Tear4kPattern`, `PrefixCut`, `ExplicitMask`), `NbdErrKind` (`Eio`/`Enospc`), `NbdFaultSchedule`, pure `apply_crash()` producing `CrashOutcome` and hardened `CowDiskPatch`.
- `protocol.rs` & `server.rs` — Spec-validated Fixed Newstyle NBD server with unified `Mutex<NbdSharedState>` + `watch::channel` freeze/shutdown, live `EIO`/`ENOSPC` injection (`faults_injected()`), and zero TOCTOU/lost-wakeup deadlocks.

## Hard Invariants
- All block I/O is strictly 512B sector-aligned (`offset % 512 == 0 && len % 512 == 0 && len > 0`); no sub-sector live-RMW byte smuggling.
- `TornWrite4K` only commits or drops complete 4 KiB-aligned page groups (never splits inside a 4 KiB NVMe/EBS page).
- Injected `EIO`/`ENOSPC` returns the exact POSIX NBD error code without mutating the volatile/durable store.
- `NBD_CMD_FLUSH` commits all prior completed volatile ops; `NBD_CMD_FLAG_FUA` commits *only* that op's sectors and prunes shadowed earlier volatile sectors.
- Rebooted post-crash snapshots (`CowDiskPatch::apply_to_base`, `normalize_for_reboot`) reset durable sector `seq = 0`.
- Never advertise `NBD_FLAG_CAN_MULTI_CONN`.
