# nemesis-nbd — Context Contract (ICM)

## Purpose
Layer 1 Virtual Block Crash-Amnesia Engine: an async Rust RFC-compliant NBD server over a local Unix socket connected to QEMU `virtio-blk` (`cache.no-flush=off`, `write-cache=on`).

## Owned Interfaces
- `store.rs` — `BaseDisk`, `DurableSnapshot` (CoW 512B sector overlay with monotonic `seq`), `BlockStore` (volatile write cache + faithful `FLUSH`/`FUA`/`TRIM`/`WRITE_ZEROES` barrier semantics), `NbdTraceEvent`.
- `crash.rs` — `CrashPolicy` (`DropAllUnflushed`, `ReorderSubset`, `TornWrite`, `PrefixCut`, `ExplicitMask`), pure `apply_crash()` producing a post-crash `DurableSnapshot`, `CrashDecisionLog`, and compact gzip+base64 `CowDiskPatch`.
- `protocol.rs` & `server.rs` — Fixed newstyle NBD handshake (`NBD_OPT_GO` + `NBD_INFO_EXPORT` + `NBD_INFO_BLOCK_SIZE`, `NBD_REP_ERR_UNSUP` for extended/structured) and transmission loop with atomic freeze & optional before-flush trigger.

## Hard Invariants
- `NBD_CMD_FLUSH` commits all prior completed volatile ops; `NBD_CMD_FLAG_FUA` commits *only* that op's sectors and stamps `durable[s].seq` so older non-FUA ops can never clobber newer FUA sectors.
- Never advertise `NBD_FLAG_CAN_MULTI_CONN`.
- Identical `(BaseDisk, DurableSnapshot, volatile_ops, CrashPolicy, seed)` MUST yield bit-identical `post_crash_disk_sha256`.
