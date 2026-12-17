# nemesis-protocol — Context Contract (ICM)

## Purpose
Single-source, pure-Rust (`serde` only, musl-safe) framed NDJSON control protocol (`nemesis.ctl`) shared by both `nemesis-vm` (host) and `nemesis-guest-agent` (guest).

## Owned Interfaces
- `PROTOCOL_VERSION = 3` (checked strictly at boot by `nemesis-vm`).
- `RpcRequest { id, payload: GuestRequest }` and `RpcResponse { id, payload: GuestResponse }` (eliminates request/response stream desynchronization).
- Corruption-as-data recovery structs: `KvVerifyResult`, `SqliteVerifyResult`, and `DuckdbVerifyResult` (lossless hex-decoded rows, `db_size_bytes`, `wal_exists`/`wal_size_bytes`, `remounted_ro`, `ext4_errors_count`).
- `DuckdbOpen`, `DuckdbPut` (supports paired atomic `delete_key` + `checkpoint`), `DuckdbVerify` (optional post-recovery `run_checkpoint`), and `ReadyInfo.duckdb_version`.
