# nemesis-vm — Context Contract (ICM)

## Purpose
Layer 2 QEMU 10.2.1 `microvm` launcher (`KVM` fast mode + deterministic `TCG -icount shift=2` fallback), framed `nemesis-protocol` v4 `virtio-serial` client, optional 2nd NBD data disk & `virtio-net-device`, hard `SIGKILL` power-cut, and recovery booter.

## Owned Interfaces
- Re-exports `nemesis-protocol` v4 types (`GuestRequest`, `GuestResponse`, `ReadyInfo`, `PackVerifyResult`, `PROTOCOL_VERSION`).
- `runner.rs` — `VmAccel`, `VmNetConfig`, `GuestAssets`, `VmConfig` (optional `tools_disk`, `extra_nbd_socket`, `net`), `RunningVm::boot` & `RunningVm::boot_cancellable`, plus `pack_open`/`pack_step`/`pack_verify` and `exec`.

## Hard Invariants
- Pins `serial=nemesis-data`, `serial=nemesis-tools` (`read-only=true,locking=off`), and optional `serial=nemesis-data2` so `/init` never confuses `vd*` enumeration under `virtio-mmio`.
- Passes `nemesis.expect_tools=1`, `nemesis.expect_data2=1`, and `nemesis.node_id=<N>` on kernel cmdline so guest `/init` fails fast if expected devices are missing.
- Disables all `virtio-net-device` hardware offloads (`csum/gso/tso/ecn/ufo=off`) when attached to `nemesis-net`.
- Zero zombie QEMU processes, zero stderr pipe deadlocks, zero leaked `ctl.sock` files.
