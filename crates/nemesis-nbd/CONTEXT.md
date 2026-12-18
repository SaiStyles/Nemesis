# nemesis-nbd — Context Contract (ICM)

## Purpose
Layer 1 Virtual Block Crash-Amnesia & Live Block-Fault Engine: an async Rust RFC-compliant NBD server over a local Unix socket connected to QEMU `virtio-blk` (`cache.no-flush=off`, `write-cache=on`).

## Owned Interfaces
- `store.rs` — `BaseDisk`, validated `DurableSnapshot` (32 KiB / 64-sector `Arc<DurableChunk>` CoW overlay with monotonic `seq`, reboot epoch normalization, and `SuperblockHealth` / `read_fs_superblock_health()` for ext4 `0xEF53` + XFS `XFSB`), `BlockStore` (strict 512B sector-aligned volatile write cache, O(1) `written_bitmap` for `is_inplace`, `VolatileOp::sector_number_at`, zero-allocation `ZeroSectors`, faithful `FLUSH`/`FUA`/`TRIM`/`WRITE_ZEROES`, FUA pruning, multi-page `> 4 KiB` FUA pre-barrier capture with `PreFlushBarrier.{is_fua, op_marker_id, op_index}`, `set_op_marker` / `current_marker`, `first_fault_op_seq` / `last_ok_barrier_op_seq`, capped `read_4k_blocks_by_marker`, `NbdEventKind::{OpMarker, FaultInjected}` & `StoreMetrics.faults_injected`), `NbdTraceEvent`.
- `crash.rs` — `CrashPolicy` (`DropAllUnflushed`, `KeepAllUnflushed`, `ReorderSubset`, `TornWrite`, `TornWrite4K` grouping by actual physical 4 KiB page `sector_number_at(idx) / 8` with O(1) RAM fast path for `ZeroSectors`, `PrefixCut`, `ExplicitMask`), pure `apply_crash()` producing `CrashOutcome` and hardened `CowDiskPatch`.
- `protocol.rs` & `server.rs` — Spec-validated Fixed Newstyle NBD server with unified `Mutex<NbdSharedState>` + `watch::channel` freeze/shutdown, `NbdErrKind` (`Eio`/`Enospc`), `NbdFaultCmd`, causal `NbdFaultMatcher::{NthCmd, WriteShape, OffsetRange, ContentMagic, FlushAfterMarker}`, `NbdFaultRule`, `NbdFaultSchedule` (`fail_write_at`/`fail_flush_at`/`fail_read_at`/`rules`), split `sticky_write_err` vs `sticky_read_err`, `NBD_CMD_READ` EIO returning strictly zero payload bytes per NBD RFC, and `NbdServerHandle::{set_op_marker, reads_seen, is_sticky_write_fault_active}`.

## Hard Invariants
- All block I/O is strictly 512B sector-aligned (`offset % 512 == 0 && len % 512 == 0 && len > 0`); no sub-sector live-RMW byte smuggling.
- `TornWrite4K` only commits or drops complete 4 KiB-aligned page groups (never splits inside a 4 KiB NVMe/EBS page).
- Injected `EIO`/`ENOSPC` returns the exact POSIX NBD error code without mutating the volatile/durable store.
- `NBD_CMD_FLUSH` commits all prior completed volatile ops; `NBD_CMD_FLAG_FUA` commits *only* that op's sectors and prunes shadowed earlier volatile sectors.
- Rebooted post-crash snapshots (`CowDiskPatch::apply_to_base`, `normalize_for_reboot`) reset durable sector `seq = 0`.
- Never advertise `NBD_FLAG_CAN_MULTI_CONN`.
