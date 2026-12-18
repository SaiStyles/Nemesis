# nemesis-protocol — Context Contract (ICM)

## Purpose
Single-source, pure-Rust (`serde` only, musl-safe) framed NDJSON control protocol (`nemesis.ctl`) shared by both `nemesis-vm` (host) and `nemesis-guest-agent` (guest).

## Owned Interfaces
- `PROTOCOL_VERSION = 8` (checked strictly at boot by `nemesis-vm`; adds `ContainerStart`/`ContainerExec`, `ContainerSpec`, `ContainerVolumeMount`, `ContainerExecResult`, and `ReadyInfo.container_disks`, plus v7 `FillDisk`/`ReleaseDisk`).
- `RpcRequest { id, payload: GuestRequest }` and `RpcResponse { id, payload: GuestResponse }` (enables concurrent `id`-multiplexed RPCs via `MultiplexedVm`).
- Corruption-as-data recovery structs: `KvVerifyResult`, `SqliteVerifyResult`, `DuckdbVerifyResult`, and `PackVerifyResult` (lossless entries map, `remounted_ro`, `ext4_errors_count`).
- `PackOpen`, `PackStep` (with optional atomic `delete_key`), `PackVerify`, `ServiceStart`/`ServiceStop`, `ContainerStart`/`ContainerExec`, `ClientOp` (`"@http"` or persistent `<adapter> client`), `FillDisk`/`ReleaseDisk`, `Ext4Health`, plus `ReadyInfo.{tools_mounted, data2_mounted, data2_mount_err, data2_write_cache, node_id, container_disks}`.
