# Week-2 Empirical Findings: NBD-Barrier CoW Sweeps, Nested Crashes & Real `DuckDB v2.0.1` Crash-Consistency Bug

**Date:** 2026-12-17  
**Engine:** Nemesis (`nemesis-nbd` + `nemesis-vm` + `nemesis-oracle`, 100% rootless Linux `microvm` KVM)  
**Target Under Test:** Official unmodified upstream **`DuckDB v2.0.1 (Cyanoptera)`** (`duckdb-cli-linux-amd64-musl.tar.gz`, SHA-256 `a4b71ca703c143b1ee198a1d2d4c49778fc6660157098782acb94973a3ebcea1`)  
**Guest OS / Filesystem:** Reproducible Alpine `v3.25.1` (`linux-virt 7.3.9`, `ext4` with `data=ordered`, `write_cache = write back`, pinned `mke2fs 1.47.4`, `base-ext4-32m.img` SHA-256 `3b92d4f5ce90eaf159f31f856a90348599b436db70a0051c78efc7442d017188`)

---

## Executive Summary

During Week-2 validation of Nemesis's **NBD-Barrier CoW Branching (`nemesis sweep`)** and **Recursive Nested Recovery Crash (`--nested-crash`)** engines:

1. **Zero-False-Positive Negative Control (`sqlite-wal-full`):**
   - Full NBD-barrier CoW sweep + recursive nested double-crashes during SQLite WAL recovery:
     - **303 / 303 PASSED (0 false positives)** across **84 / 85 `NBD_CMD_FLUSH` barriers**, **135 unique crashed disks**, and **168 nested recovery double-crashes** (`336` DB recovery barriers, `84 × nested:torn_write`, `84 × nested:reorder_subset`, `125.88 s`).
   - Also confirmed an authentic Linux `ext4` kernel behavior when fuzzing `mount()` itself (`recovery_flush = 1`): tearing the unjournaled 1024-byte primary ext4 superblock across sectors 2–3 triggers `EXT4-fs` `metadata_csum` `-EBADMSG`. Nemesis therefore separates `mount()` barriers (`<= rec_mount_end_epoch`) from database recovery barriers (`> rec_mount_end_epoch`) by default so database sweeps never false-flag ext4's unjournaled superblock.

2. **Real Upstream Bug #1 Found in Unmodified `DuckDB v2.0.1 (Cyanoptera)` — Permanent Database Corruption Under `fsync_mode=STANDARD` AND `fsync_mode=FULL`:**
   - **Severity:** Critical — permanent, unrecoverable `Data Corruption Error` on a clean `ext4` filesystem, losing **100% of previously committed & checkpointed rows** (even with intact `.wal` and `fsync_mode = FULL`).
   - **Trigger:** Power loss during `CHECKPOINT` (or `wal_autocheckpoint`) mid-write of an active 256 KiB metadata block (`Block ID 0`, file offset `12,288`) — **reproducible with strict 4 KiB-page-atomic writes (zero 512B sector tearing!)**, under **both** strictly in-order 4 KiB prefix flush and out-of-order 4 KiB writeback.
   - **1-Command Reproducers (`2.0 KB`, `<1.1 s` live KVM replay, `exact_digest_match=true`):**
     - Default `fsync_mode=STANDARD`: `nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed`
     - Maximum `fsync_mode=FULL`: `nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-full.seed`

---

## Root Cause Analysis: In-Place 256 KiB Metadata Block Overwrite During `CHECKPOINT`

### Observed Failure (Verbatim from Official `DuckDB v2.0.1`)

```text
Data Corruption Error: Corrupt database file: computed checksum 12332023857095756864 does not match stored checksum 16011416267687741691 in block at location 12288
```

### Forensic Disk & Header Evidence

Inspecting the crashed ext4 disk image (`e2fsck -fy` clean, `mount_ok = true`, `ext4_errors_count = 0`):

1. **Physical-to-Logical Extent Mapping (`debugfs -R "extents test.duckdb"`):**
   - Logical blocks `0..=2` (`0..12,288` B: `MainHeader`, `DatabaseHeader[0]`, `DatabaseHeader[1]`) → Physical ext4 blocks `1581..=1583`.
   - Logical blocks `3..=258` (`12,288..1,060,864` B: 256 KiB Blocks `0..3`) → Physical ext4 blocks `2093..=2348`.
   - The minimal faulted NBD write isolated by `nemesis run --shrink` (`op_seq=72` in Hunt C / `op_seq=57` in the 8-op minimal reproducer) is a **single 262,144-byte write at physical offset `8,572,928` (`2093 × 4096`)**, which maps bit-for-bit to **`test.duckdb` file offset `12,288` (`Block ID 0`, 256 KiB = `64 × 4 KiB` pages)**.

2. **Both `DatabaseHeader` Slots Reference `Block ID 0`:**
   - In Hunt C before `FLUSH #47`:
     - `DatabaseHeader[0]` (`iter = 3`, offset `4096`): `meta_blk = (0 << 56) | 0`, `free_blk = (7 << 56) | 0` → **`block_id = 0`**.
     - `DatabaseHeader[1]` (`iter = 4`, active, offset `8192`): `meta_blk = (3 << 56) | 0`, `free_blk = (8 << 56) | 0` → **`block_id = 0`**.

3. **Why In-Place Overwrite Violates Crash Safety Even on 4Kn NVMe / Cloud EBS:**
   - DuckDB's `MetadataManager` packs up to `64 × 4 KiB` metadata sub-blocks into a single **256 KiB** storage block (`Block ID 0`) protected by **one 8-byte block checksum** at bytes `0..8` of the 256 KiB block (i.e., inside 4 KiB Page 0).
   - During a subsequent `CHECKPOINT`, while the currently active `DatabaseHeader` still points to live 4 KiB sub-blocks inside `Block ID 0`, `MetadataManager` allocates new free 4 KiB sub-blocks *inside that same active 256 KiB `Block ID 0`*, updates the whole-block 8-byte checksum on Page 0, and overwrites all **262,144 bytes in-place** before `fsync()` and before rotating the 4 KiB `DatabaseHeader`.
   - No Linux filesystem, NVMe drive, or cloud block device (AWS EBS, GCP PD) guarantees atomicity for a **262,144-byte (64-page)** write.

4. **Symmetric Checksum Proof (Zero 512B Tearing — Strictly 4 KiB-Page-Atomic Partial Writes):**
   On the minimal 8-op plain-`INSERT` + `CHECKPOINT` workload (`fsync_mode = FULL`, `op_seq = 57` at `FLUSH #38`):

   | Partial-Write Scenario (100% 4 KiB-aligned, 0 512B tears) | `computed` checksum | `stored` checksum | Result |
   | --- | --- | --- | --- |
   | `DropAllUnflushed` (0 of 64 pages written) | `12332023857095756864` | `12332023857095756864` | PASS (`7/7` rows) |
   | `KeepAllUnflushed` (64 of 64 pages written) | `16011416267687741691` | `16011416267687741691` | PASS (`7/7` rows) |
   | **In-order 4 KiB prefix cut** (Page `0` only; Pages `1..63` dropped) | `12332023857095756864` | `16011416267687741691` | **PERMANENT CORRUPTION (`0/7` rows)** |
   | **Out-of-order 4 KiB writeback** (Pages `1..63` only; Page `0` dropped) | `16011416267687741691` | `12332023857095756864` | **PERMANENT CORRUPTION (`0/7` rows)** |

   The exact swap of `12332023857095756864` ↔ `16011416267687741691` proves that **regardless of page flush order**, any power loss between the first 4 KiB page and the final dirty 4 KiB page of the in-place 256 KiB metadata block rewrite permanently bricks the database.

### Recommended Upstream Fix for DuckDB

Either:
1. **True Copy-on-Write for Active 256 KiB Metadata Blocks:** Never overwrite a 256 KiB metadata block ID referenced by the active `DatabaseHeader` in-place; copy modified metadata blocks to a fresh block ID, `fsync()` the data file, rotate and `fsync()` the alternating 4 KiB `DatabaseHeader`, and only release the previous metadata block ID after the header switch is durable; **or**
2. **Per-4 KiB Sub-Block Checksums:** Store an independent checksum inside each 4 KiB metadata sub-block rather than one block-wide checksum spanning all 256 KiB, so unmodified live 4 KiB sub-blocks referenced by the active `DatabaseHeader` remain valid even if newly written free 4 KiB sub-blocks are torn.

---

## Complete Week-2 Empirical Sweep Ledger

| Suite | Target & Config | Barriers Tested | Unique Crashed Disks | Nested Recovery Crashes | Outcome | Wall Time |
| --- | --- | --- | --- | --- | --- | --- |
| Negative Control (Single) | `sqlite-wal-full` (`bootstrap_durable`, `ckpt=4`) | `84 / 85` | `141` | `0` | **141 / 141 PASS (0 FP)** | `60.4 s` |
| Negative Control (Nested) | `sqlite-wal-full` (`bootstrap_durable`, `ckpt=4`, `--nested-crash`) | `84 / 85` | `135` | `168` (`336` rec barriers) | **303 / 303 PASS (0 FP)** | `125.9 s` |
| Calibration Control | `duckdb-wal-none` (`fsync_mode=NONE`, `ops=8`, `ckpt=4`) | live run | `1` | `0` | **BUG CAUGHT** (`IO Error` + `8/8` lost, `535 ms` exact replay) | `1.2 s` |
| Hunt A | `duckdb-wal-standard` (fresh DB, `ops=12`, `auto=4`, `ckpt=6`, nested) | `43 / 44` | `59` | `82` (`226` rec barriers) | **141 / 141 PASS** | `79.9 s` |
| Hunt B | `duckdb-wal-standard` (`bootstrap`, `mix_deletes`, `ops=15`, `val=3500`, nested) | `57 / 71` | `88` | `142` (`368` rec barriers) | **230 / 230 PASS** | `129.1 s` |
| **Hunt C** | **`duckdb-wal-standard` (`bootstrap`, `mix_deletes`, `ops=24`, `val=16384`, `auto=3`, `ckpt=6`, nested)** | **`94 / 108`** | **`48`** | **`72` (`198` rec barriers)** | **119 / 120 — BUG CAUGHT (Block 0 corruption at `FLUSH #47`)** | **`69.0 s`** |
| Hunt D | `duckdb-wal-standard` (pure WAL, `auto=0`, `ckpt=0`, `mix_deletes`, `ops=18`, nested) | `36 / 50` | `55` | `159` (`265` rec barriers) | **214 / 214 PASS** | `119.1 s` |
| **Minimal Reproducer** | **`duckdb-wal-full` (fresh DB, plain `INSERT`, `ops=8`, `val=1024`, `ckpt=2`)** | **`35 / 40`** | **`48`** | **`0`** | **47 / 48 — BUG CAUGHT (Block 0 corruption at `FLUSH #38`, `<1.1 s` 4 KiB-atomic replay)** | **`28.2 s`** |
