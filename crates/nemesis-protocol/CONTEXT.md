# nemesis-protocol — Context Contract (ICM)

## Purpose
Single-source, pure-Rust (`serde` only, musl-safe) framed NDJSON control protocol (`nemesis.ctl`) shared by both `nemesis-vm` (host) and `nemesis-guest-agent` (guest).

## Owned Interfaces
- `PROTOCOL_VERSION = 14` (checked strictly at boot by `nemesis-vm`; builds on v10–v13 with `ClockSet`/`ClockStep`, `CLONE_NEWTIME` monotonic offsets, `ProcessFreeze`, `CpuThrottle`, `ThreadJitter`, `ReseedRng`, `MemoryLimit`/`MemoryStats`, `DrainProperties`, `ReadCoverage` with eBPF `syscall_errnos`, and read-only `FiemapScan.include_hashes` returning `content_sha256`, 4 KiB `page_hashes`, `all_zero`, `hash_skipped`, `read_error`, and `extents_truncated`).
- `RpcRequest { id, payload: GuestRequest }` and `RpcResponse { id, payload: GuestResponse }` (enables concurrent `id`-multiplexed RPCs via `MultiplexedVm` and streaming `CmdStreamEvent` frames prior to terminal `CmdResult`).
- Corruption-as-data recovery structs: `KvVerifyResult`, `SqliteVerifyResult`, `DuckdbVerifyResult`, and `PackVerifyResult` (lossless entries map + generalized `fs_health: FsHealthInfo` replacing ext4-only fields).
- `PackOpen`, `PackStep` (with optional atomic `delete_key`), `PackVerify`, `ServiceStart`/`ServiceStop`, `ContainerStart`/`ContainerExec`, `RunCommand`/`CmdMarkerAck`, `MockStart`/`MockDrain`/`MockStop`, `ClientOp` (`"@http"` or persistent `<adapter> client`), `FillDisk`/`ReleaseDisk`, `FsHealth`, `OpMarker`, `FiemapScan`, plus `ReadyInfo.{fs_health, tools_mounted, data2_mounted, data2_mount_err, data2_write_cache, node_id, container_disks}`.
