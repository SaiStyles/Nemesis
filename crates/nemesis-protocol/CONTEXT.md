# nemesis-protocol — Context Contract (ICM)

## Purpose
Single-source, pure-Rust (`serde` only, musl-safe) framed NDJSON control protocol (`nemesis.ctl`) shared by both `nemesis-vm` (host) and `nemesis-guest-agent` (guest).

## Owned Interfaces
- `PROTOCOL_VERSION = 5` (checked strictly at boot by `nemesis-vm`).
- `RpcRequest { id, payload: GuestRequest }` and `RpcResponse { id, payload: GuestResponse }` (eliminates request/response stream desynchronization).
- Corruption-as-data recovery structs: `KvVerifyResult`, `SqliteVerifyResult`, `DuckdbVerifyResult`, and `PackVerifyResult` (lossless entries map, `remounted_ro`, `ext4_errors_count`).
- `PackOpen`, `PackStep` (with optional atomic `delete_key`), `PackVerify`, plus `ReadyInfo.{tools_mounted, data2_mounted, data2_mount_err, data2_write_cache, node_id}`.
