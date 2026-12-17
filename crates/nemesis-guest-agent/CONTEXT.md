# nemesis-guest-agent — Context Contract (ICM)

## Purpose
Minimal static `x86_64-unknown-linux-musl` guest control daemon (launched by PID-1 `/init`) running inside the QEMU `microvm` guest, controlled by `nemesis-vm` over framed `nemesis-protocol` v5 NDJSON on the `nemesis.ctl` `virtio-serial` port.

## Owned Interfaces
- Implements `nemesis-protocol` v5 (`ReadyInfo` with `tools_mounted`, `data2_mounted`, `data2_mount_err`, `data2_write_cache`, `node_id`, `--block-name`, `--block-name2`, `--data2-mount-failed`, `--rpc-timeout-ms`).
- **Process-group timeout isolation:** All child commands run in their own process group (`setpgid(0, 0)`) with bounded `run_command_with_timeout`, `kill(-pgid, SIGKILL)` reaping, and capped non-blocking stderr (`64 KiB`).
- **Dual-fence `PersistentSqlCli`:** Single-threaded `libc::poll(2)` with dynamic `--rpc-timeout-ms` monotonic deadline draining stdout + stderr for `/usr/bin/sqlite3` and `/mnt/tools/bin/duckdb`.
- **`PersistentPackAdapter` & `handle_pack_verify`:** Spawns arbitrary `/mnt/tools/<adapter>` binaries over NDJSON stdin/stdout (`open`/`put`/`close` and one-shot `verify`), enforcing safe relative paths, dynamic deadline, reaping `Drop`, full `data2` plumbing (`NEMESIS_DATA2`, `TriggerWriteback`, `Shutdown`, device-matched `Fsck`), and separated raw ext4 health telemetry (`remounted_ro`, `ext4_errors_count`).

## Hard Rules
- Pure Rust (`std` + `libc` + `serde`/`serde_json` + `nemesis-protocol`) for zero-dependency musl builds.
- Never mask target durability with extra manual `fsync`s during active workloads.
