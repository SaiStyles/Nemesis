# `crates/nemesis-net`

Rootless async Rust Layer-2 virtual Ethernet switch over Unix domain sockets.

## Responsibilities
- Pre-bind one `UnixListener` per cluster node (`net-node-<id>.sock`, enforcing `node_id` in `1..=254`, with RAII `SocketPathsGuard` cleanup) speaking QEMU `-netdev stream` framing (4-byte big-endian length prefix + raw Ethernet frame).
- Perform validated unicast L2 MAC learning (per-node cap 64, purged on disconnect), broadcast/ARP/unknown-unicast flooding, and per-link delivery over a single bounded `AbortOnDrop` writer task with a bounded `BinaryHeap` delay queue and non-blocking `try_send` so dead/frozen VMs never stall live peers.
- Inject deterministic, per-link seeded (`SplitMix64` -> `ChaCha8Rng`) network faults via `NetFaultMatrix`: directed asymmetric partitions (`blocked_links: BTreeSet<(NodeId, NodeId)>`), random frame drop %, frame duplication % (routed through the same delay pipeline), and bounded reorder jitter (`delay_ms`).
- Keep node listeners alive across `SIGKILL` power-cuts with immediate reconnect preemption (`select!`) and zero-spin `watch::Receiver::wait_for` shutdown.
- Emit structured `NetFaultEvent` traces and accurate `NetSwitchStats` (`frames_dropped_queue_full`).

## Boundaries
- Depends only on `tokio`, `rand_chacha`, `serde`, `anyhow`, `tracing` — zero dependency on `nemesis-vm` or `nemesis-nbd`.
- QEMU guest `virtio-net-device` MUST disable offloads (`csum=off,gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off`) so the switch receives pure L2 Ethernet frames (`<=1518B`) with no `vnet_hdr`.
