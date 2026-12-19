# Pattern: Bootstrap & Zero-Padded WAL Tail Recovery (`init-and-zero-pad-recovery.md`)

## Signature
- `RecoveryHealthViolation` or `VerifyCmdFailed`: target panics or refuses to start on recovery with `unexpected EOF`, `invalid header`, `bad magic`, `log not found`, or `corrupt tail record`.
- Happens under `power_cut` during first initialization, segment creation, or `enospc = true` when a partial or all-zero tail record was left in a WAL/log file.

## Root Mechanism
During append or `enospc`, the filesystem may persist an increased file size (`i_size`) before data blocks flush, leaving trailing zero bytes (`0x00...`) or a half-written record at the end of the active WAL segment — or a newly created empty metadata/snapshot file before its first payload flushed. If recovery treats a torn/zero tail record as fatal corruption instead of truncating cleanly back to the last valid checksummed commit boundary, a single power cut bricks the service permanently.

## How Nemesis Catches It
- `power_cut` (`DropAllUnflushed`, `Prefix`, `TornWrite4K`) across newly created files and WAL tail appends.
- `enospc = true` (`FillDisk` inside guest at exact marker ordinal) causing partial writes at `0` free blocks, followed by restart after cleanup/recovery.

## Root-Cause Fix
1. **Bootstrap atomicity:** Initialize required directories/metadata files into a temp file, `fsync(tmp)`, `rename` to final, `fsync(dir)` so startup never sees a half-initialized directory.
2. **Self-delimiting checksummed WAL records:** Frame every record with `(magic, len, crc32c, payload)`.
3. **Graceful tail truncation on recovery:** On replay, if the *final* segment ends in zeros or a truncated/bad-CRC tail record (strictly at the unacknowledged tail — never silently skip mid-log corruption!), truncate the file to the end of the last valid committed record, `fsync(wal)`, and boot cleanly.
4. **Never drop committed records:** Only uncommitted tail fragments may be truncated; every receipt already acknowledged to the client must already be safely behind an `fsync` barrier.

## False-Fix Trap
- Silently ignoring *mid-file* corruption or wiping the entire WAL on any decode error hides real data loss and will fail `verify_cmd` on missing receipts.
