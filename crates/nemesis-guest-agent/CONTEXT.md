# nemesis-guest-agent — Context Contract (ICM)

## Purpose
Minimal static `x86_64-unknown-linux-musl` guest control daemon (launched by PID-1 `/init`) running inside the QEMU `microvm` guest, controlled by `nemesis-vm` over framed `nemesis-protocol` v8 NDJSON on the `nemesis.ctl` `virtio-serial` port.

## Owned Interfaces
- Implements `nemesis-protocol` v8 (`ReadyInfo` with `tools_mounted`, `data2_mounted`, `data2_mount_err`, `data2_write_cache`, `node_id`, `container_disks`, `--block-name`, `--block-name2`, `--data2-mount-failed`, `--container-disks`, `--rpc-timeout-ms`).
- **Process-group timeout isolation:** All child commands run in their own process group (`setpgid(0, 0)`) with bounded `run_command_with_timeout`, `kill(-pgid, SIGKILL)` reaping, and capped non-blocking stderr (`64 KiB`).
- **Dual-fence `PersistentSqlCli`:** Single-threaded `libc::poll(2)` with dynamic `--rpc-timeout-ms` monotonic deadline draining stdout + stderr for `/usr/bin/sqlite3` and `/mnt/tools/bin/duckdb`.
- **`PersistentPackAdapter` & `handle_pack_verify`:** Spawns arbitrary `/mnt/tools/<adapter>` binaries over NDJSON stdin/stdout (`open`/`put`/`close` and one-shot `verify`), enforcing safe relative paths, dynamic deadline, reaping `Drop`, `NEMESIS_NODE_ID`/`NEMESIS_NODE_IP`, full `data2` plumbing, and separated raw ext4 health telemetry (`remounted_ro`, `ext4_errors_count`).
- **True Guest `-ENOSPC` (`FillDisk`/`ReleaseDisk`):** Preallocates/releases a spacer file on `/mnt/data` leaving exact requested free bytes (`f_bfree` when `leave_bytes == 0` or root-only targets; `f_bavail` when `leave_bytes > 0` with active non-root pods like Postgres).
- **Rootless OCI Container Pod Runtime (`container.rs`):** Handles `ContainerStart`/`ContainerExec` via single-threaded self-re-exec (`--container-supervisor` / `--container-exec`, zero multi-threaded `fork()` UB or FD leaks), `CLONE_NEWNS|CLONE_NEWPID` PID-1 mini-init with `pivot_root`/`MS_MOVE` root switch, `erofs`+`tmpfs`+`overlayfs`, Docker-default capability bounding/effective drop + `PR_SET_NO_NEW_PRIVS`, `MS_NOSUID|MS_NODEV` mounts, RO `/proc/sys` & `/sys`, masked `/proc/sysrq-trigger`, confined rootfs path resolution, unlink-before-write IPv4 `/etc/{hosts,resolv.conf}`, crash-safe atomic `/mnt/data/vol-*` seeding (error on depth > 64), 512 KiB rolling log drainer, clean OCI env + supplementary GID drop, `setns` + post-`setuid` `PR_SET_PDEATHSIG` exec probes (`pg_isready`) with out-of-band `status_file`, `O_EXCL` block-device ownership check before `e2fsck`, and explicit >16 MiB stdout truncation errors.
- **SQLite Integrity-Only Mode:** `SqliteVerify { integrity_only: true }` checks `PRAGMA integrity_check` cleanly on arbitrary user schemas without assuming a `kv` table.
- **`ManagedService` & `ClientWorkerPool` (`client_ops.rs`):** Long-lived pgroup-isolated service runner (`ServiceStart`/`ServiceStop` with TCP/HTTP readiness polling) + bounded concurrent client executor (`8` worker slots, max `16` active ops, zero-dep built-in `"@http"` HTTP/1.1 client with `concurrent: 1..=4` bursts, atomic `Arc<Mutex<File>>` `ctl_write`).

## Hard Rules
- Pure Rust (`std` + `libc` + `serde`/`serde_json` + `nemesis-protocol`) for zero-dependency musl builds.
- Never mask target durability with extra manual `fsync`s during active workloads.
