# nemesis-guest-agent — Context Contract (ICM)

## Purpose
Minimal static `x86_64-unknown-linux-musl` daemon running inside the QEMU `microvm` guest, controlled by `nemesis-vm` over framed `nemesis-protocol` v4 NDJSON on the `nemesis.ctl` `virtio-serial` port.

## Owned Interfaces
- Implements `nemesis-protocol` v4 (`ReadyInfo` with `tools_mounted`, `data2_mounted`, `node_id`, `--block-name`, `--block-name2`).
- **Dual-fence `PersistentSqlCli`:** Single-threaded `libc::poll(2)` with 8s monotonic deadline draining stdout + stderr for `/usr/bin/sqlite3` and `/mnt/tools/bin/duckdb`.
- **`PersistentPackAdapter` & `handle_pack_verify`:** Spawns arbitrary `/mnt/tools/<adapter>` binaries over NDJSON stdin/stdout (`open`/`put`/`close` and one-shot `verify`), enforcing safe relative paths, 8s deadline, reaping `Drop`, and ext4 health checks on `/mnt/data` & `/mnt/data2`.

## Hard Rules
- Pure Rust (`std` + `libc` + `serde`/`serde_json` + `nemesis-protocol`) for zero-dependency musl builds.
- Never mask target durability with extra manual `fsync`s during active workloads.
