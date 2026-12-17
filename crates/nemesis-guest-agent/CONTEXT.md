# nemesis-guest-agent — Context Contract (ICM)

## Purpose
Minimal static `x86_64-unknown-linux-musl` daemon running inside the QEMU `microvm` guest, controlled by `nemesis-vm` over framed `nemesis-protocol` v3 NDJSON on the `nemesis.ctl` `virtio-serial` port.

## Owned Interfaces
- Implements `nemesis-protocol` v3 (`RpcRequest`/`RpcResponse` with `id` framing, `ReadyInfo` with `sqlite_version`, `duckdb_version`, `remounted_ro`, `ext4_errors_count`, and dynamic `--block-name` sysfs discovery).
- **Shared dual-fence `PersistentSqlCli`:** Single-threaded `libc::poll(2)` draining stdout + stderr with in-band dual-stream fences (`.output stderr`/`stdout`) used by BOTH `/usr/bin/sqlite3` and `/mnt/tools/bin/duckdb`.
- **Corruption-as-data recovery:** `KvState`, `SqliteVerify`, and `DuckdbVerify` (single-shot WAL recovery, `count(*) == count(DISTINCT k)` ART PK index check, hex row scan, optional post-recovery `CHECKPOINT;`, and ext4 health checks).

## Hard Rules
- Pure Rust (`std` + `libc` + `serde`/`serde_json` + `nemesis-protocol`) for zero-dependency musl builds.
- Never mask upstream SQLite or DuckDB durability with extra manual `fsync`s during active workloads.
