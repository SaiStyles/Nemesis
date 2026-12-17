# Week-2 Empirical Findings: NBD-Barrier CoW Sweeps, Nested Crashes & Independent Automated Discovery of `duckdb/duckdb#27837`

**Date:** 2026-12-17  
**Engine:** Nemesis (`nemesis-nbd` + `nemesis-vm` + `nemesis-oracle`, 100% rootless Linux `microvm` KVM)  
**Target Under Test:** Official unmodified upstream **`DuckDB v2.0.1 (Cyanoptera)`** (`duckdb-cli-linux-amd64-musl.tar.gz`, SHA-256 `a4b71ca703c143b1ee198a1d2d4c49778fc6660157098782acb94973a3ebcea1`)  
**Guest OS / Filesystem:** Reproducible Alpine `v3.25.1` (`linux-virt 7.3.9`, `ext4` with `barrier=1,data=ordered`, `write_cache = write back`, pinned `mke2fs 1.47.4`, `base-ext4-32m.img` SHA-256 `3b92d4f5ce90eaf159f31f856a90348599b436db70a0051c78efc7442d017188`)

---

## Executive Summary

During Week-2 validation of Nemesis's **NBD-Barrier CoW Branching (`nemesis sweep`)** and **Recursive Nested Recovery Crash (`--nested-crash`)** engines:

1. **Zero-False-Positive Negative Control (`sqlite-wal-full`):**
   - Full NBD-barrier CoW sweep + recursive nested double-crashes during SQLite WAL recovery:
     - **303 / 303 PASSED (0 false positives)** across **84 / 85 `NBD_CMD_FLUSH` barriers**, **135 unique crashed disks**, and **168 nested recovery double-crashes** (`336` DB recovery barriers, `125.88 s`).
   - Also confirmed an authentic Linux `ext4` kernel behavior when fuzzing `mount()` itself (`recovery_flush = 1`): tearing the unjournaled 1024-byte primary ext4 superblock across sectors 2–3 triggers `EXT4-fs` `metadata_csum` `-EBADMSG`. Nemesis therefore separates `mount()` barriers (`<= rec_mount_end_epoch`) from database recovery barriers (`> rec_mount_end_epoch`) by default so database sweeps never false-flag ext4's unjournaled superblock.

2. **Independent Automated Discovery of `duckdb/duckdb#27837` in Unmodified `DuckDB v2.0.1`:**
   - **Upstream Status:** At discovery, tracked upstream as open issue **[duckdb/duckdb#27837](https://github.com/duckdb/duckdb/issues/27837)** (filed 2026-10-25, root-caused 2026-11-21) with fix PRs **#29393** (*"Never rewrite a metadata block the active header references"*) and **#29518** (*"Fix sigkill metadata reuse policy"*). *Status update (`2026-12-17`): `#27837` was closed upstream on `2026-12-17`; the bug remains reproducible in released `DuckDB v2.0.1`.* Nemesis discovered and localized it autonomously in **28.2 seconds** (and **1.25 s / 1 boot** once Week-3 UCB1 `nemesis search` was added) with zero prior knowledge of `#27837`.
   - **Severity:** Critical — permanent, unrecoverable `Data Corruption Error` on a clean `ext4` filesystem under DuckDB's default durable `fsync_mode = STANDARD` (note: on Linux, DuckDB's `fsync_mode = FULL` falls through to the exact same `fdatasync(fd)` path in `src/common/local_file_system.cpp:829-850`; `F_FULLFSYNC` is macOS/iOS only).
   - **1-Command Reproducer (`2,097 B` UCB1 seed at `freeze_before_flush: 28`, `5` acked ops + exact-disk sidecar; initial linear sweep also hit `FLUSH #38`, `7` acked ops):**
     - Live end-to-end KVM replay (`~1.07 s`, `exact_digest_match=true`):
       `./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed`
     - Bit-exact disk replay (`~0.49 s`, `exact_digest_match=true`):
       `./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk`

---

## Root Cause Analysis: In-Place 256 KiB Metadata Block Overwrite During `CHECKPOINT`

### Observed Failure (Verbatim from Official `DuckDB v2.0.1`)

```text
Data Corruption Error: Corrupt database file: computed checksum 15543755144887200318 does not match stored checksum 12332023857095756864 in block at location 12288
```

### Exact Upstream DuckDB `v2.0.1` C++ Call Chain

1. `src/storage/metadata/metadata_manager.cpp:54-96`: `MetadataManager::AllocateHandle()` reuses active disk-backed `block_id = 0` (`!free_blocks.empty()`), sets `block.dirty = true` (L81), and calls `ConvertToTransient(guard, block)` (L85).
2. `src/storage/metadata/metadata_manager.cpp:138-165`: `MetadataManager::ConvertToTransient()` copies Block 0 into a transient buffer while **retaining `metadata_block.block_id = 0`**.
3. `src/storage/single_file_block_manager.cpp:1340-1428`: `SingleFileBlockManager::WriteHeader()` calls `metadata_manager.Flush(context)` (L1392) **before** `handle->Sync()` (L1402) and **before** rotating the inactive 4 KiB `DatabaseHeader` (`ChecksumAndWrite` at L1424, `handle->Sync()` at L1428).
4. `src/storage/metadata/metadata_manager.cpp:292-328` → `SingleFileBlockManager::Write` (`single_file_block_manager.cpp:1237-1240`) → `ChecksumAndWrite(context, buffer, 12288)` (L795-825): overwrites all **262,144 bytes** of active Block 0 (`location 12288`) **in-place** with a single new 8-byte checksum at bytes `0..8` (4 KiB Page 0).
5. On reopen: `SingleFileBlockManager::LoadExistingDatabase` (`single_file_block_manager.cpp:709-730`) picks the pre-checkpoint active header, calls `LoadFreeList` (L729) → `ReadAndChecksum` (L779-793) → `CheckChecksum` (L755-777) → throws `DataCorruptionException` before WAL replay ever runs (losing all previously checkpointed rows `k0001..k0006` as well as `k0007` in `.wal`).

### Forensic Disk, Extent & 4 KiB-Page-Atomic Checksum Proof

Inspecting the crashed ext4 disk image (`e2fsck -fy` clean, `mount_ok = true`, `ext4_errors_count = 0`):
- `debugfs -R "extents test.duckdb"` maps logical blocks `3..=258` (file offset `12,288..1,060,864`) directly to physical ext4 blocks `2093..=2348` (`2093 × 4096 = 8,572,928`), matching the single faulted 262,144-byte NBD write (`op_seq = 57` at `FLUSH #38`).
- Testing strictly **4 KiB-page-atomic partial writes** (zero 512B sector tearing — valid on every modern 4Kn NVMe drive, AWS EBS volume, and Linux `generic_perform_write` `SIGKILL` interruption) on `op_seq = 57`:

| Partial-Write Scenario (100% 4 KiB-aligned, 0 512B tears) | `computed` checksum | `stored` checksum | Result |
| --- | --- | --- | --- |
| `DropAllUnflushed` (0 of 64 pages written) | `12332023857095756864` | `12332023857095756864` | PASS (`7` acked rows recovered) |
| `KeepAllUnflushed` (64 of 64 pages written) | `16011416267687741691` | `16011416267687741691` | PASS (`8` rows: `7` acked + committed in-flight `k0008`) |
| **In-order 4 KiB prefix cut** (Page `0` only; Pages `1..63` dropped) | `12332023857095756864` | `16011416267687741691` | **PERMANENT CORRUPTION (`0/7` rows)** |
| **Out-of-order 4 KiB writeback** (Pages `1..63` only; Page `0` dropped) | `16011416267687741691` | `12332023857095756864` | **PERMANENT CORRUPTION (`0/7` rows)** |

### Upstream Fix (Matches Open PR `#29393` + `#29518`)

Never overwrite an active 256 KiB metadata block ID referenced by the active `DatabaseHeader` in-place: copy-on-write dirty metadata blocks to fresh block IDs, `fsync()` the database file, rotate and `fsync()` the alternating 4 KiB `DatabaseHeader`, and only release old metadata block IDs after the header switch is durable (preserving DuckDB's on-disk format and whole-block AES-GCM encryption).

---

## Complete Week-2 Empirical Sweep Ledger

| Suite | Target & Config | Barriers Tested | Unique Crashed Disks | Nested Recovery Crashes | Outcome | Wall Time |
| --- | --- | --- | --- | --- | --- | --- |
| Negative Control (Single) | `sqlite-wal-full` (`bootstrap_durable`, `ckpt=4`) | `84 / 85` | `141` | `0` | **141 / 141 PASS (0 FP)** | `60.4 s` |
| Negative Control (Nested) | `sqlite-wal-full` (`bootstrap_durable`, `ckpt=4`, `--nested-crash`) | `84 / 85` | `135` | `168` (`336` rec barriers) | **303 / 303 PASS (0 FP)** | `125.9 s` |
| Calibration Control | `duckdb-wal-none` (`fsync_mode=NONE`, `ops=8`, `ckpt=4`) | live run | `1` | `0` | **BUG CAUGHT** (`IO Error` + `8/8` lost, `535 ms` exact replay) | `1.2 s` |
| Hunt A | `duckdb-wal-standard` (fresh DB, `ops=12`, `auto=4`, `ckpt=6`, nested) | `43 / 44` | `59` | `82` (`226` rec barriers) | **141 / 141 PASS** | `79.9 s` |
| Hunt B | `duckdb-wal-standard` (`bootstrap`, `mix_deletes`, `ops=15`, `val=3500`, nested) | `57 / 71` | `88` | `142` (`368` rec barriers) | **230 / 230 PASS** | `129.1 s` |
| **Hunt C** | **`duckdb-wal-standard` (`bootstrap`, `mix_deletes`, `ops=24`, `val=16384`, `auto=3`, `ckpt=6`, nested)** | **`94 / 108`** | **`48`** | **`72` (`198` rec barriers)** | **119 / 120 — BUG CAUGHT (`#27837` Block 0 corruption at `FLUSH #47`)** | **`69.0 s`** |
| Hunt D | `duckdb-wal-standard` (pure WAL, `auto=0`, `ckpt=0`, `mix_deletes`, `ops=18`, nested) | `36 / 50` | `55` | `159` (`265` rec barriers) | **214 / 214 PASS** | `119.1 s` |
| **Minimal Reproducer** | **`duckdb-wal-standard` (fresh DB, plain `INSERT`, `ops=8`, `val=1024`, `ckpt=2`)** | **`35 / 40`** | **`48`** | **`0`** | **47 / 48 — BUG CAUGHT (`#27837` at `FLUSH #38`, `<1.1 s` live / `<0.5 s` exact replay)** | **`28.2 s`** |
