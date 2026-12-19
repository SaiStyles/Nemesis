# Pattern: Atomic Rename Without Parent Directory `fsync` (`atomic-rename-dir-sync.md`)

## Signature
- `LostAcknowledgedWrite` or `VerifyCmdFailed`: committed key/file vanishes completely or reverts to its previous version after power cut (`DropAllUnflushed` or `Reorder`), even though the app called `fsync()` on the file itself.
- `nemesis scan` `sync_sites` shows `fsync`/`sync_all` on data files, followed by `rename`/`persist`, with zero `fsync` on the parent directory FD.

## Root Mechanism
POSIX `rename(tmp, target)` is atomic in memory, NOT durable on disk until the parent directory's metadata is flushed via `fsync(dir_fd)`. Similarly, `creat()`/`open(O_CREAT)` makes a new file's directory entry durable only after syncing the parent directory. Even worse, calling `rename(tmp, target)` *before* `fsync(tmp)` allows the directory entry to commit while the temp file's data blocks are still zero-filled on disk (classic `persist-before-sync_all` all-zero corruption!).

## How Nemesis Catches It
- Captures every `NBD_CMD_FLUSH` / `FUA` barrier and evaluates `DropAllUnflushed`, `Reorder`, and `Prefix` cuts immediately before/after file `fsync` and `rename`.
- Under `disk_eio`, catches `rename` executed before `fsync(tmp)` returns or when `fsync(tmp)` fails.

## Root-Cause Fix
Enforce the exact 4-step durability sequence (in this strict order):
1. Write full bytes to `tmp_path` in the **same directory** as `target_path`.
2. `fsync(tmp_fd)` and **check error** — abort and unlink `tmp_path` if it fails!
3. `rename(tmp_path, target_path)` (atomic directory entry swap).
4. Open parent directory `O_RDONLY | O_DIRECTORY`, call `fsync(dir_fd)`, check error, close `dir_fd`.

## False-Fix Trap
- Calling `file.persist(target)` (e.g. Rust `tempfile::NamedTempFile::persist`) *before* `file.sync_all()`: on crash or `EIO` between rename and sync, `target` is replaced with an all-zero file.
- Syncing the file FD again *after* `rename` does NOT sync the parent directory inode on Linux `ext4`/`xfs`.
