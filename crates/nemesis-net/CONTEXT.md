# `crates/nemesis-net`

Rootless async Rust Layer-2 virtual Ethernet switch over Unix domain sockets.

## Responsibilities
- Bind one `UnixListener` per cluster node (`net-node-<id>.sock`) speaking QEMU `-netdev stream` framing (4-byte big-endian length prefix + raw Ethernet frame).
- Perform standard L2 MAC learning, broadcast/ARP/unknown-unicast flooding, and per-link delivery over non-blocking bounded outbound channels (`try_send`) so dead/frozen VMs never stall live peers.
- Inject deterministic, seeded network faults via `NetFaultMatrix`: directed asymmetric partitions (`blocked_links: BTreeSet<(NodeId, NodeId)>`), random frame drop %, frame duplication %, and bounded reorder jitter (`delay_ms`).
- Keep node listeners alive across `SIGKILL` power-cuts so rebooted VMs reconnect seamlessly to the same Unix socket.
- Emit structured `NetFaultEvent` traces and `NetSwitchStats`.

## Boundaries
- Depends only on `tokio`, `rand_chacha`, `serde`, `anyhow`, `tracing` — zero dependency on `nemesis-vm` or `nemesis-nbd`.
- QEMU guest `virtio-net-device` MUST disable offloads (`csum=off,gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off`) so the switch receives pure L2 Ethernet frames (`<=1518B`) with no `vnet_hdr`.
