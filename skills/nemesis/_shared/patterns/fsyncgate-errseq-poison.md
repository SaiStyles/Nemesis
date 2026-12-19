# Pattern: `fsyncgate` / Linux `errseq_t` Silent Error Clearing (`fsyncgate-errseq-poison.md`)

## Signature
- First `fsync()` after `disk_eio` fails (or logs an error), application retries `fsync()` (or accepts a subsequent write + `fsync()` on the same open FD), the second `fsync()` returns `0` (`Ok`), and subsequent `?wait=true` / committed writes silently vanish after restart.
- Caught by Nemesis under `disk_eio = true` (or `nemesis run`/`search` with `--continue-after-fault`) when `op_1` hits `EIO`, `op_2` appears to commit cleanly, and recovery loses both `op_1` and `op_2`.

## Root Mechanism
In Linux >=4.13, page-cache writeback errors are tracked per-inode via `errseq_t` and reported **at most once per open file description (`struct file`)**. When writeback fails with `EIO`:
1. The kernel **evicts/marks clean** the failed dirty pages in the page cache (their bytes are GONE from RAM and never reached disk).
2. The first `fsync(fd)` returns `-EIO` and advances `file->f_wb_err`.
3. A **second `fsync(fd)`** on the same FD (or a new FD opened after the error) sees no *new* writeback error and returns `0` — even though the earlier writes were silently discarded and the active WAL segment is now diverged or truncated!

## How Nemesis Catches It
- Injects transient `FlushAfterMarker` `EIO` on `byo_op:k`, continues the workload (`continue_after_fault`) to commit `byo_op:k+1`, then crashes/reboots and verifies every committed receipt.

## Root-Cause Fix
- Treat ANY `fsync()` / `fdatasync()` `EIO` on an active WAL or data file as **fatal for that segment/handle** (never keep appending to the same open segment FD and returning success!).
- Either: (a) fail-stop / panic the writer immediately (Postgres `PANIC` on `fsync` failure) so recovery replays from last known durable checkpoint, OR (b) poison the handle/segment permanently and reject all writes until a clean reopen + segment truncation/recovery restores consistency.

## False-Fix Trap
- Simply retrying `fsync(fd)` in a loop until it returns `0` makes the bug **worse**: the retry almost always succeeds immediately while silently dropping the failed pages!
