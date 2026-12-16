# nemesis-guest-agent — Context Contract (ICM)

## Purpose
Minimal static `x86_64-unknown-linux-musl` daemon running inside the QEMU `microvm` guest, controlled by `nemesis-vm` over line-delimited JSON (`NDJSON`) on the `nemesis.ctl` `virtio-serial` port.

## Owned Interfaces
- **Protocol v1 (`nemesis.ctl`):** Emits `ready` greeting on boot (`protocol_version`, `write_cache`, `mount_ok`, `sqlite_version`), handles `ping`, `kv_put` (`naive_no_fsync` | `no_dir_fsync` | `full_fsync`), `kv_read_all`, `sqlite_open`, `sqlite_put`, `sqlite_verify`, `exec`, `fsck`, `shutdown`.
- **SQLite Realism:** Keeps a single persistent `/usr/bin/sqlite3` child process open across transactions so `-wal` and `mmap(MAP_SHARED)` `-shm` remain live until host `SIGKILL`. Recovery verification spawns a fresh `/usr/bin/sqlite3` process to exercise full WAL recovery and `PRAGMA integrity_check`.

## Hard Rules
- Pure Rust (`std` + `serde`/`serde_json` only) so `x86_64-unknown-linux-musl` builds statically with zero C cross-compilers.
- Never mask upstream SQLite behavior with extra manual `fsync`s.
