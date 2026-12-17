# nemesis-vm — Context Contract (ICM)

## Purpose
Layer 2 single-node QEMU 10.2.1 `microvm` launcher (`KVM` fast mode + deterministic `TCG -icount shift=2` fallback), framed `nemesis-protocol` v2 `virtio-serial` client, hard `SIGKILL` power-cut, and recovery booter.

## Owned Interfaces
- Re-exports `nemesis-protocol` v2 types (`GuestRequest`, `GuestResponse`, `ReadyInfo`, `KvSyncMode`, `KvVerifyResult`, `SqliteVerifyResult`, `PROTOCOL_VERSION`).
- `runner.rs` — `VmAccel`, `GuestAssets`, `VmConfig`, `RunningVm` (redirects QEMU stderr to `qemu.stderr.log`, single shared boot deadline raced against `child.wait()`, RAII `SocketGuard`, reaping `Drop`, cancellation-safe `stream_poisoned` guard on `call()`, strict `PROTOCOL_VERSION` & `write_cache == "write back"` assertions).

## Hard Invariants
- QEMU `microvm` keeps `rtc=on`, `rerror=report,werror=report`, `write-cache=on,config-wce=on`, `cache.direct=off,cache.no-flush=off`, `nokaslr reboot=t`, `loglevel=6`.
- `TcgIcount` pins `-rtc base=2026-01-01T00:00:00,clock=vm` and `-cpu max,rdrand=off`.
- Zero zombie QEMU processes, zero stderr pipe deadlocks, zero leaked `ctl.sock` files.
