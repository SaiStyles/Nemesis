# Pattern: In-Place Multi-Page Torn Overwrite (`in-place-multipage-torn.md`)

## Signature
- `ViolationKind::CorruptedWriteValue`, `VerifyCmdFailed`, or engine boot panic (checksum mismatch, invalid header magic, corrupt B-tree/metadata page) under `TornWrite4K` / `torn_4k = true`.
- `nemesis inspect` shows a single logical write >4 KiB (e.g., 8 KiB, 16 KiB, 64 KiB, 256 KiB) overwriting live bytes in-place at fixed file offset (commonly offset `0` / superblock / header block).

## Root Mechanism
NVMe/SATA/Linux page-cache flushes are at best 4 KiB sector/page atomic — NEVER atomic across multi-page writes. Overwriting a live 8 KiB–256 KiB block in-place means a sudden power cut can persist the first 4 KiB of the new version alongside the remaining 4 KiB pages of the old version (or vice versa under `OutOfOrderSubset` / `TailOnly`). Even if `fsync()` follows the `pwrite()`, a crash *during* writeback before `fsync()` returns leaves a permanently torn page on disk.

## How Nemesis Catches It
- `TornWrite4K` splits dirty writes >4 KiB across 4 KiB page boundaries (`InOrderPrefix`, `OutOfOrderSubset`, `HeadOnly`, `TailOnly`, `Random`) before barrier completion.
- `nemesis-search` prioritizes barriers with >4 KiB in-place overwrites.

## Root-Cause Fix
1. **Copy-on-Write / Double-Buffered Headers (A/B slots):** Write the new header/block to an inactive slot (e.g., slot B with monotonic generation + CRC), `fsync()`, then switch or keep both slots and pick the highest valid checksummed generation on boot.
2. **WAL-before-overwrite (Redo/Undo logging):** Append the full page image or redo record + checksum to an append-only WAL, `fsync(wal)`, and only then overwrite the main file in-place. On recovery, replay WAL over any torn main-file page.
3. **Temp-file + `fsync` + `rename` + `fsync(dir)`** for small whole-file state/manifests.

## False-Fix Trap
- Adding an extra `fsync()` *after* an in-place multi-page `pwrite()` does NOT fix crashes that occur *while* the kernel is flushing dirty pages before `fsync()` completes.
