# nemesis-vm — Context Contract (ICM)

## Purpose
Layer 2 single-node QEMU 10.2.1 `microvm` launcher (`KVM` fast mode + deterministic `TCG -icount shift=2` fallback), framed `nemesis-protocol` v3 `virtio-serial` client, hard `SIGKILL` power-cut, and recovery booter.

## Owned Interfaces
- Re-exports `nemesis-protocol` v3 types (`GuestRequest`, `GuestResponse`, `ReadyInfo`, `KvSyncMode`, `KvVerifyResult`, `SqliteVerifyResult`, `DuckdbVerifyResult`, `PROTOCOL_VERSION`).
- `runner.rs` — `VmAccel`, `GuestAssets` (including `tools_duckdb` + `validate_duckdb()`), `VmConfig` (optional read-only `tools_disk`), `RunningVm::boot` & `RunningVm::boot_cancellable` (races `accept()` and `Ready` against `nbd.wait_until_frozen()` with deterministic `kill_and_reap`), plus `duckdb_open`/`duckdb_put`/`duckdb_verify`.

## Hard Invariants
- QEMU `microvm` pins `serial=nemesis-data` on `disk0` and `serial=nemesis-tools` (`read-only=true,locking=off`) on optional `tools0` so `/init` never confuses `vda`/`vdb` under `virtio-mmio` enumeration.
- Keeps `rtc=on`, `rerror=report,werror=report`, `write-cache=on,config-wce=on`, `cache.direct=off,cache.no-flush=off`, `nokaslr reboot=t`, `loglevel=4`.
- `TcgIcount` pins `-rtc base=2026-01-01T00:00:00,clock=vm` and `-cpu max,rdrand=off`.
- Zero zombie QEMU processes, zero stderr pipe deadlocks, zero leaked `ctl.sock` files.
