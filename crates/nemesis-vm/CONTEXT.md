# nemesis-vm — Context Contract (ICM)

## Purpose
Layer 2 QEMU `microvm` launcher (`KVM` fast mode + deterministic `TCG -icount shift=2,align=off,sleep=on` fallback), framed `nemesis-protocol` v6 `virtio-serial` client + `id`-demuxed `MultiplexedVm`, optional 2nd NBD data disk & `virtio-net-device`, hard `SIGKILL` power-cut, and recovery booter.

## Owned Interfaces
- Re-exports `nemesis-protocol` v6 types (`GuestRequest`, `GuestResponse`, `ReadyInfo`, `PackVerifyResult`, `PROTOCOL_VERSION`).
- `runner.rs` — `VmAccel`, `VmNetConfig`, `GuestAssets`, `VmConfig` (optional `tools_disk`, `extra_nbd_socket`, `net`), `RunningVm::{boot, boot_cancellable, pack_open, pack_step, pack_verify, service_start, service_stop, ext4_health, client_op, exec, into_multiplexed}`, and `MultiplexedVm` (concurrent `id`-demux background reader with zero stream poisoning on timeout/cancel).

## Hard Invariants
- Pins `serial=nemesis-data`, `serial=nemesis-tools` (`read-only=true,locking=off`), and optional `serial=nemesis-data2` so `/init` never confuses `vd*` enumeration under `virtio-mmio`.
- Passes `nemesis.expect_tools=1`, `nemesis.expect_data2=1`, `nemesis.node_id=<N>` (validated `1..=254`), and `nemesis.rpc_timeout_ms=<ms>` on kernel cmdline; strictly asserts `ready.node_id`, `data2_write_cache == Some("write back")`, and `data2_mounted` on boot.
- Disables all `virtio-net-device` hardware offloads (`csum/gso/tso/ecn/ufo=off`) when attached to `nemesis-net`.
- Zero zombie QEMU processes, zero stderr pipe deadlocks, zero leaked `ctl.sock` files.
