# nemesis-vm — Context Contract (ICM)

## Purpose
Layer 2 single-node QEMU 10.2.1 `microvm` launcher (`KVM` fast mode + `TCG -icount shift=2` fallback), `virtio-serial` (`nemesis.ctl`) NDJSON client, hard `SIGKILL` power-cut, and reboot/recovery lifecycle manager.

## Owned Interfaces
- `protocol.rs` — Host-side mirror of `nemesis.ctl` v1 request/response JSON structs (`GuestRequest`, `GuestResponse`, `ReadyInfo`, `KvSyncMode`, `SqliteVerifyResult`).
- `runner.rs` — `VmAccel` (`Kvm`, `TcgIcount`), `GuestAssets`, `VmConfig`, `RunningVm` (accepts `ctl.sock`, validates `write_cache == "write back"`, runs RPCs with timeouts, `kill_hard()` via `SIGKILL`, `shutdown_graceful()`, and guaranteed `kill_on_drop` cleanup).

## Hard Invariants
- QEMU `microvm` MUST keep `rtc=on`, `rerror=report,werror=report`, `write-cache=on,config-wce=on`, `cache.direct=off,cache.no-flush=off`, and `nokaslr reboot=t`.
- `power_cut` ALWAYS freezes NBD *before* `SIGKILL`ing QEMU and reaping the child process.
- Zero leaked QEMU processes or Unix sockets on drop/error/timeout.
