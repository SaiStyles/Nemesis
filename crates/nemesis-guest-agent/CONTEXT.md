# nemesis-guest-agent — Context Contract (ICM)

## Purpose
Minimal static `x86_64-unknown-linux-musl` daemon running inside the QEMU `microvm` guest, controlled by `nemesis-vm` over framed `nemesis-protocol` NDJSON on the `nemesis.ctl` `virtio-serial` port.

## Owned Interfaces
- Implements `nemesis-protocol` v2 (`RpcRequest`/`RpcResponse` with `id` framing, `ReadyInfo` with `remounted_ro` & `ext4_errors_count`).
- **Dual-fence `PersistentSqlite`:** Single-threaded `libc::poll(2)` draining stdout + stderr with in-band dual-stream fences (`.output stderr`/`stdout`), hex-encoded `CAST(X'...' AS TEXT)` writes, validated `PRAGMA journal_mode`/`synchronous`, checked `wal_checkpoint` `busy == 0`, and reaping `Drop`.
- **Corruption-as-data recovery:** `KvState` reports non-UTF-8/EIO `.val` files cleanly as `CorruptFileEntry` (never crashing the harness); `SqliteVerify` runs a single `sqlite3` invocation with lossless `hex(CAST(... AS BLOB))` row decoding and `symlink_metadata` file inspection.

## Hard Rules
- Pure Rust (`std` + `libc` + `serde`/`serde_json` + `nemesis-protocol`) for zero-dependency musl builds.
- Never mask upstream SQLite durability with extra manual `fsync`s during workloads.
