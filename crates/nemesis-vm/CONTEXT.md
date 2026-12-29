# nemesis-vm — Context Contract (ICM)

## Purpose
Layer 2 QEMU `microvm` launcher (`KVM` fast mode, `TcgFast` multi-threaded TCG, and deterministic `TCG -icount shift=2,align=off,sleep=on`), framed `nemesis-protocol` v14 `virtio-serial` client + `id`-demuxed `MultiplexedVm`, QMP Golden RAM Snapshots & `MAP_PRIVATE` CoW forks, ext4/EROFS superblock validation before raw block attachment, rootless ext4 + XFS (`base-xfs-320m.img`) boot/mount routing, read-only OCI EROFS container disks (`nemesis-c0..c3`), `virtio-rng-device` (`rdseed=off`), `virtio-net-device`, hard `SIGKILL` power-cut, and recovery booter.

## Owned Interfaces
- Re-exports `nemesis-protocol` v14 types (`GuestRequest`, `GuestResponse`, `ReadyInfo`, `PackVerifyResult`, `FsHealthInfo`, `MarkerFence`, `FileExtent`, `FileExtentMap`, `ContainerSpec`, `ContainerVolumeMount`, `CommandExecTarget`, `GuestMarkerAction`, `CmdStreamEventKind`, `MockServerSpec`, `MockRuleSpec`, `MockCallMatcher`, `MockFaultSpec`, `MockEffectRecord`, `PROTOCOL_VERSION`).
- `runner.rs` — `VmAccel` (`Kvm`, `TcgFast`, `TcgIcount`), `VmNetConfig`, `GuestAssets` (`base_ext4`, `base_ext4_256m`, `base_xfs` -> `base-xfs-320m.img`, `validate_xfs()`), `VmConfig` (`fs_type: FsType`, optional `tools_disk`, `extra_nbd_socket`, `container_disks`, `net`), `RunCommandOutcome`, `RunningVm::{boot, boot_cancellable, call_with_timeout, pack_open, pack_step, pack_verify, service_start, service_stop, container_start, container_exec, run_command_streaming, mock_start, mock_drain, mock_stop, fill_disk, release_disk, fs_health, op_marker, fiemap_scan, client_op, exec, into_multiplexed}`, and `MultiplexedVm` (concurrent `id`-demux background reader including `fs_health`/`op_marker` with zero stream poisoning on timeout/cancel).

## Hard Invariants
- Pins `serial=nemesis-data`, `serial=nemesis-tools` (`read-only=true,locking=off`), optional `serial=nemesis-data2`, and `serial=nemesis-c0..c3` so `/init` never confuses `vd*` enumeration under `virtio-mmio`.
- Enforces QEMU `microvm` (`acpi=off`) 8-slot `virtio-mmio` cap and a `192 MiB` minimum guest RAM floor (`do_populate_rootfs` safety for ~21 MiB uncompressed initramfs).
- Passes `nemesis.fs=ext4|xfs`, `nemesis.expect_tools=1`, `nemesis.expect_data2=1`, `nemesis.expect_containers=<N>`, `nemesis.node_id=<N>` (validated `1..=254`), and `nemesis.rpc_timeout_ms=<ms>` on kernel cmdline; strictly asserts `ready.node_id`, `data2_write_cache == Some("write back")`, and `data2_mounted` on boot.
- Disables all `virtio-net-device` hardware offloads (`csum/gso/tso/ecn/ufo=off`) when attached to `nemesis-net`.
- Zero zombie QEMU processes, zero stderr pipe deadlocks, zero leaked `ctl.sock` files.
