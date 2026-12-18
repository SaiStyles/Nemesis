# nemesis-protocol — Context Contract (ICM)

## Purpose
Single-source, pure-Rust (`serde` only, musl-safe) framed NDJSON control protocol (`nemesis.ctl`) shared by both `nemesis-vm` (host) and `nemesis-guest-agent` (guest).

## Owned Interfaces
- `PROTOCOL_VERSION = 9` (checked strictly at boot by `nemesis-vm`; adds `FsHealth`/`FsHealthInfo`, `OpMarker`/`MarkerFence::{None, QuiesceInflight, DrainDataWriteback}`, `FiemapScan`/`FileExtentMap`/`FileExtent` + `FIEMAP_EXTENT_*` constants, alongside v8 `ContainerStart`/`ContainerExec` and v7 `FillDisk`/`ReleaseDisk`).
- `RpcRequest { id, payload: GuestRequest }` and `RpcResponse { id, payload: GuestResponse }` (enables concurrent `id`-multiplexed RPCs via `MultiplexedVm`).
- Corruption-as-data recovery structs: `KvVerifyResult`, `SqliteVerifyResult`, `DuckdbVerifyResult`, and `PackVerifyResult` (lossless entries map + generalized `fs_health: FsHealthInfo` replacing ext4-only fields).
- `PackOpen`, `PackStep` (with optional atomic `delete_key`), `PackVerify`, `ServiceStart`/`ServiceStop`, `ContainerStart`/`ContainerExec`, `ClientOp` (`"@http"` or persistent `<adapter> client`), `FillDisk`/`ReleaseDisk`, `FsHealth`, `OpMarker`, `FiemapScan`, plus `ReadyInfo.{fs_health, tools_mounted, data2_mounted, data2_mount_err, data2_write_cache, node_id, container_disks}`.
