# nemesis-protocol — Context Contract (ICM)

## Purpose
Single-source, pure-Rust (`serde` only, musl-safe) framed NDJSON control protocol (`nemesis.ctl`) shared by both `nemesis-vm` (host) and `nemesis-guest-agent` (guest).

## Owned Interfaces
- `PROTOCOL_VERSION = 2` (checked strictly at boot by `nemesis-vm`).
- `RpcRequest { id, payload: GuestRequest }` and `RpcResponse { id, payload: GuestResponse }` (eliminates request/response stream desynchronization).
- Corruption-as-data recovery structs: `KvVerifyResult` (with `corrupt_files`, `remounted_ro`, `ext4_errors_count`) and `SqliteVerifyResult` (single-shot lossless hex-decoded rows + `db_size_bytes`, `wal_exists`, `shm_exists`, `remounted_ro`, `ext4_errors_count`).
