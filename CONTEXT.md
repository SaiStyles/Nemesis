# Nemesis — Root Context Contract (ICM)

## Mission
Open-core (Apache-2.0) local-first, 100% rootless deterministic crash-consistency, chaos-replay, and AI-PR verification engine for unmodified Linux binaries.

## Non-Negotiable Technical Invariants
1. **Zero `sudo`, zero Docker, zero host kernel patches, zero host `/dev/nbd0`.**
2. **Never use SUD, `zpoline`, `LD_PRELOAD`, or hardware PMU (`rr`/`Hermit`) engines** (live-disproven against `vDSO` and `mmap(MAP_SHARED)`).
3. **Faithful Linux/NVMe storage barrier semantics:**
   - All block I/O is strictly 512B sector-aligned (no sub-sector live-RMW byte smuggling).
   - `NBD_CMD_FLUSH` commits all prior completed volatile writes to durable storage.
   - `NBD_CMD_FLAG_FUA` commits *only* that write's sectors and prunes shadowed earlier volatile sectors.
   - `CrashPolicy::TornWrite4K` never splits a 4 KiB NVMe/EBS atomic page; `NbdFaultSchedule` injects live `EIO`/`ENOSPC` on NBD writes/flushes without mutating durable state.
   - Rebooted post-crash disks normalize durable sector `seq = 0` so new boot writes cleanly supersede crashed blocks.
4. **Machine-readable, versioned external artifacts** (`bug.seed` JSON v1 `<5 KB`, chronological `trace.jsonl` v1, `RunReport` JSON v1, `SweepSummary` JSON v1, `GuidedSearchReport` JSON v1) and byte-reproducible guest/pack images (`SOURCE_DATE_EPOCH` + pinned Alpine `mke2fs 1.47.4` & `debugfs 1.47.4` rootless uid/gid/timestamp normalization).

## Active Workspace Map
- `scripts/build-guest.sh` — Hermetic, byte-reproducible, SHA-256 pinned Alpine v3.25.1 (`linux-virt 7.3.9` + `sqlite 3.54.1` + `e2fsprogs 1.47.4` + `e2fsprogs-extra 1.47.4` + `libstdc++` + `virtio_net`) `microvm` initramfs, 32 MiB ext4 base disk, read-only `tools-duckdb.img`, and staged pinned host `mke2fs`/`debugfs` for `nemesis pack`.
- `scripts/build-packs.sh` — Hermetic, SHA-256 pinned musl pack builder for the 7 external target packs (`valkey`, `tantivy`, `turso`, `fjall`, `redb`, `litestream`, `nats`) into `.nemesis-cache/packs/*.img`.
- `crates/nemesis-protocol` — Single-source framed `nemesis.ctl` v5 NDJSON wire protocol shared by host and guest (KV, SQLite WAL, DuckDB WAL, `GenericPack`, `data2`, `node_id`).
- `crates/nemesis-nbd` — Spec-validated async Unix-socket NBD server, CoW 512B block store, 4 KiB-atomic `TornWrite4K`, unified post-validation live `EIO`/`ENOSPC` `NbdFaultSchedule` (`server.rs`), `PreFlushBarrier` CoW recorder.
- `crates/nemesis-net` — Rootless async Rust L2 Ethernet switch over Unix sockets (QEMU `-netdev stream` 4B-BE framing), bounded MAC table & delay heap, asymmetric directed partitions, duplication, jitter/reorder, and reconnect across VM power-cuts.
- `crates/nemesis-vm` — Supervised QEMU 10.2.1 `microvm` (`KVM` + deterministic `TCG -icount shift=2,align=off,sleep=on`) launcher, cancellable boot, read-only tools disk (`serial=nemesis-tools`), optional 2nd NBD disk (`serial=nemesis-data2`), optional `virtio-net-device`, `virtio-serial` client, `SIGKILL` power-cut & recovery booter.
- `crates/nemesis-guest-agent` — Static `x86_64-unknown-linux-musl` guest control daemon launched by PID-1 `/init` (`PersistentSqlCli`, `PersistentPackAdapter`, process-group timeout isolation, corruption-as-data verifiers, ext4 health telemetry).
- `crates/nemesis-search` — UCB1 Guided Fault Optimizer (`BarrierClass` structural priors + novelty/violation rewards).
- `crates/nemesis-oracle` — Versioned v1 schemas, oracles, bounded parallel KVM pool (`--jobs`), `run_barrier_sweep`, `run_guided_search`, nested recovery crashes, campaigns, and `ddmin` shrinker.
- `crates/nemesis-cli` — User-facing `nemesis` CLI (`run`, `campaign`, `sweep`, `search`, `replay`, `inspect`, `pack`, `gate`, `net-smoke`).
- `nemesis-action/` & `examples/ai-pr-ledger-gate/` — Composite GitHub Action (`auto` `/dev/kvm` vs TCG detection) and zero-compile AI-PR merge-gate demo.
- `_shared/change-impact.md` — Cross-crate schema & wire-protocol impact table.
- `docs/` — Phase-0 audit, Week-2 DuckDB hunt report, Week-3 multi-target hunt report, and committed `<5 KB` `.seed` reproducers.
