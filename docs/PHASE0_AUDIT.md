# Phase-0 Adversarial Audit Receipts (2026-12-17)

Before writing code, a 3-auditor research pass (`arch-auditor`, `guest-auditor`, `roadmap-auditor`) live-probed QEMU 10.2.1, Alpine v3.25.1 `linux-virt 7.3.9-r0`, and the 2025–2026 competitive landscape. Key locked decisions:

## 1. Architecture & Storage Verdict
- **Layer 1 (`nemesis-nbd` over Unix socket): KEEP.** Strictly superior rootless ratio of simplicity to full `FLUSH`/`FUA`/reorder/512B-torn-sector/CoW-branching control vs `vhost-user-blk`, `blkdebug`, Firecracker, and Cloud Hypervisor.
- **Machine Type: UPGRADE to `-M microvm` (`virtio-mmio`).** Live-benchmarked at **323–326 ms** full spawn → PID-1 → `insmod` → `mount ext4` → `sqlite3` → `virtio-serial` → `umount` → `reboot -f` (2.5× faster than `q35` at ~800 ms).
- **Critical Live-Caught QEMU 10.2.1 Gotchas:**
  1. `microvm` MUST set **`rtc=on`** (`rtc=off` stalls `rtc_cmos` +1,234 ms!).
  2. With `acpi=off`, `poweroff -f` hangs; clean guest exit uses **`reboot -f`** with QEMU `-no-reboot` and kernel cmdline **`reboot=t`**.
  3. Always pass **`rerror=report,werror=report`** on `virtio-blk-device` (default `auto` freezes VM instead of returning I/O errors).
  4. Always pass **`write-cache=on,config-wce=on`** + **`cache.direct=off,cache.no-flush=off`** and advertise NBD `SEND_FLUSH | SEND_FUA | SEND_TRIM | SEND_WRITE_ZEROES` (never `CAN_MULTI_CONN`). Assert `/sys/block/vda/queue/write_cache == "write back"` inside guest `/init`.
  5. QEMU 10.2.1 NBD handshake probes `NBD_OPT_EXTENDED_HEADERS (11)` and `NBD_OPT_STRUCTURED_REPLY (8)` before `NBD_OPT_GO (7)`. Reply `NBD_REP_ERR_UNSUP` to 11 & 8; reply `NBD_INFO_EXPORT (0)` + `NBD_INFO_BLOCK_SIZE (3)` (`512 / 4096 / 32MB`) + `NBD_REP_ACK` to `NBD_OPT_GO`.
  6. `virtio-serial` appeared as `/dev/vport1p1` (not `vport0p1`): discover dynamically by scanning `/sys/class/virtio-ports/*/name` for `nemesis.ctl`.
  7. `mke2fs`: `4M` silently drops the ext4 journal; `8M` errors with `-J size=4`. Use **32 MiB** default with `mke2fs -t ext4 -b 4096 -O has_journal -J size=4 -E lazy_itable_init=0,lazy_journal_init=0 -U <fixed-uuid>` to guarantee a real 4 MiB journal (`Journal inode: 8`), disable `ext4lazyinit` trace pollution, and make base images byte-reproducible.

## 2. Determinism & Replay Architecture Upgrade
- `-icount shift=auto` is non-deterministic; opt-in TCG mode uses `-accel tcg,thread=single -icount shift=2,align=off,sleep=off`.
- Primary KVM mode delivers **Two-Tier `<5s` Deterministic Replay**:
  1. **Logical-Event Replay (`nemesis replay bug.seed`):** Re-executes the exact workload from the deterministic base ext4 disk, triggers crash-amnesia at the exact logical op/flush boundary with the recorded seed + fault policy, and verifies the exact oracle violation.
  2. **Bit-Exact Disk Replay (`nemesis replay bug.seed --exact-disk`):** Reconstructs the bit-identical post-crash disk directly from `base_disk + compact CoW sector patch` embedded in `bug.seed`, boots a fresh KVM microVM, mounts ext4 (replaying journal), and reproduces the exact recovery/integrity/durability failure in **<1.5 s with 100.00% determinism** on any Linux host.

## 3. Roadmap & Bug-Yield Refinements (Weeks 1–8)
- **Week 1 (3-Tier Calibrated Testbench — Honest Framing):**
  - Target A: Custom KV (`naive-no-fsync`, `no-dir-fsync`, and `full-fsync` passing 100+ randomized seeds with 0 false positives).
  - Target B: Unmodified upstream `SQLite 3.54.1` WAL + `mmap(MAP_SHARED)` `-shm` (`synchronous=OFF` integrity corruption + loss, `NORMAL` durability loss, AND `FULL` passing 100+ randomized seeds with 0 false positives).
  - Built-in causal crash-subset shrinker + NBD barrier timeline right in Week 1!
- **Week 2:** Real OSS First Blood on **DuckDB WAL** + NBD-barrier CoW branching (branching crash snapshots right before every `FLUSH` barrier + nested crash during recovery).
- **Weeks 3–4:** `nemesis-net` userspace L2 switch (`-netdev stream` 4B big-endian framed), rootless OCI-image → ext4 rootfs converter, MCTS/UCB1 scheduler, Linearizability & Idempotency oracles.
- **Weeks 5–8 (Ranked High-Yield Targets):** (1) DuckDB WAL/Checkpoint, (2) Litestream/LiteFS, (3) Dragonfly DFS/RDB, (4) NATS JetStream (`sync_interval: always` + Raft filestore), (5) SurrealKV / Fjall / Redb, (6) Valkey multi-part AOF rewrite / rqlite + ChromaDB dual-store AI-memory wedge.
