# Pattern: `ext4` Unwritten Extent & Kernel Attribution (`ext4-uninit-guard.md`)

## Signature
- `check.md` or `verdict.json` carries a Row-1 FIEMAP advisory mentioning `ext4` unwritten extents (`FIEMAP_EXTENT_UNWRITTEN`) or `ext4` `fallocate`/delayed-allocation zeroing after a power cut.
- App wrote to a newly allocated region, called `fsync()`, or crashed mid-allocation, and recovery sees zero-filled blocks on `ext4`.

## Root Mechanism
Linux `ext4` preallocation (`fallocate`) and delayed allocation separate extent tree metadata updates from data-block conversion (`unwritten` -> `written`). Under sudden power loss without proper `fsync(fd)` (or with `barrier=0` / missing data flush), metadata can show allocated extents whose blocks still read as zeros, OR torn writeback on `ext4` differs from `xfs` extent conversion ordering. Nemesis's `attribute_fiemap_quirk()` inspects pre-crash durable blocks vs guest `FS_IOC_FIEMAP` extents and emits an **advisory** (it never silently hides a real violation).

## How Nemesis Catches & Disambiguates It
1. Boot-1 records `FS_IOC_FIEMAP` extents and compares them against `pre_amnesia_durable` NBD blocks.
2. When Row-1 triggers, re-run the exact same workload on **XFS** (`fs = "xfs"` under `[service]`, or `--fs xfs`).
   - If it **fails on both `ext4` and `xfs`**: confirmed filesystem-independent application durability bug (missing `fsync`, unchecksummed tail, or unsafe `fallocate` assumption).
   - If it **only happens on `ext4` without `fsync`**: the app relied on `ext4` `data=ordered` accident instead of explicit `fsync`.

## Root-Cause Fix
- Never assume `fallocate()` or `write()` persists data without `fsync(fd)` (and `fsync(parent_dir)` for newly created files).
- For WAL/log files using preallocation, include per-record length + CRC32C/XXH3 checksums and treat trailing zero blocks as clean EOF rather than valid records or fatal corruption.

## False-Fix Trap
- Do NOT dismiss a Row-1 advisory without running `fs = "xfs"` and verifying the app actually issued `fsync(fd)` before acknowledging the write.
