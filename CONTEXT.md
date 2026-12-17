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
   - `CrashPolicy::TornWrite4K` never splits a 4 KiB NVMe/EBS atomic page; `NbdFaultSchedule` injects live block `EIO` (note: QEMU `virtio-blk` maps wire NBD `ENOSPC` to guest `-EIO`, while Protocol v7 `FillDisk`/`ReleaseDisk` delivers true guest Linux VFS `-ENOSPC` without mutating NBD barriers).
   - Rebooted post-crash disks normalize durable sector `seq = 0` so new boot writes cleanly supersede crashed blocks.
4. **Machine-readable, versioned external artifacts** (`bug.seed` / `http_service_seed` / `cluster_seed` JSON v1 `<5 KB`, chronological `trace.jsonl` v1, `cluster-history.jsonl`, `RunReport` JSON v1, `SweepSummary` JSON v1, `GuidedSearchReport` JSON v1, `HttpServiceGateReport` JSON v1, `ClusterTrialReport` JSON v1) and byte-reproducible guest/pack images (`SOURCE_DATE_EPOCH` + pinned Alpine `mke2fs 1.47.4` & `debugfs 1.47.4` rootless uid/gid/timestamp normalization).

## Active Workspace Map
- `scripts/build-guest.sh` — Hermetic, byte-reproducible, SHA-256 pinned Alpine v3.25.1 (`linux-virt 7.3.9` + `sqlite 3.54.1` + `e2fsprogs 1.47.4` + `e2fsprogs-extra 1.47.4` + `libstdc++` + `virtio_net`) `microvm` initramfs, 32 MiB ext4 base disk, read-only `tools-duckdb.img`, and staged pinned host `mke2fs`/`debugfs` for `nemesis pack`.
- `scripts/build-packs.sh` — Hermetic, SHA-256 pinned pack builder for the 7 core packs (`valkey`, `tantivy`, `turso`, `fjall`, `redb`, `litestream`, `nats`), Week-4 single-node & 3-node cluster packs (`qdrant`, `pg18`, `etcd-cluster`, `nats-cluster`, `valkey-cluster`, plus deterministic `base-ext4-256m.img`), and Week-5 targets (`prometheus-tsdb`, `garage`, `meilisearch`, `weaviate`).
- `crates/nemesis-protocol` — Single-source framed `nemesis.ctl` v7 NDJSON wire protocol shared by host and guest (KV, SQLite WAL, DuckDB WAL, `GenericPack`, `ServiceStart`/`ServiceStop`, `ClientOp` + built-in `@http`, `FillDisk`/`ReleaseDisk` true `-ENOSPC`, `Ext4Health`, `data2`, `node_id`).
- `crates/nemesis-nbd` — Spec-validated async Unix-socket NBD server, CoW 512B block store, 4 KiB-atomic `TornWrite4K`, dynamic live `EIO`/`ENOSPC` `NbdFaultSchedule` (`set_fault_schedule`, `wait_for_flush`), atomic relative `arm_relative_freeze_before_flush`, `PreFlushBarrier` CoW recorder (`set_barrier_recording`, zero-copy `take_barriers`).
- `crates/nemesis-net` — Rootless async Rust L2 Ethernet switch over Unix sockets (QEMU `-netdev stream` 4B-BE framing), bounded MAC table & delay heap, asymmetric directed partitions, per-link `LinkImpairment` overrides, duplication, jitter/reorder, and reconnect across VM power-cuts.
- `crates/nemesis-vm` — Supervised QEMU `microvm` (`KVM` + deterministic `TCG -icount shift=2,align=off,sleep=on`) launcher, cancellable boot, read-only tools disk (`serial=nemesis-tools`), optional 2nd NBD disk (`serial=nemesis-data2`), optional `virtio-net-device`, `virtio-serial` client + `id`-demuxed `MultiplexedVm`, `SIGKILL` power-cut & recovery booter.
- `crates/nemesis-guest-agent` — Static `x86_64-unknown-linux-musl` guest control daemon launched by PID-1 `/init` (`PersistentSqlCli`, `PersistentPackAdapter`, `ManagedService`, zero-dep `@http` HTTP/1.1 client, bounded `ClientWorkerPool`, process-group timeout isolation, corruption-as-data verifiers, ext4 health telemetry).
- `crates/nemesis-search` — UCB1 Guided Fault Optimizer (`BarrierClass` structural priors + novelty/violation rewards).
- `crates/nemesis-oracle` — Versioned v1 schemas, crash-consistency oracles, pure-Rust Wing-Gong/Porcupine linearizability oracle (`linearizability.rs`), Conservation/Idempotency ledger oracle (`ledger.rs`), 3-node cluster chaos orchestrator (`cluster.rs`), zero-adapter HTTP service merge gate (`http_gate.rs`), bounded parallel KVM pool (`--jobs`), `run_barrier_sweep`, `run_guided_search`, nested recovery crashes, campaigns, and `ddmin` shrinker.
- `crates/nemesis-cli` — User-facing `nemesis` CLI (`run`, `campaign`, `sweep`, `search`, `cluster`, `replay`, `inspect`, `pack`, `gate`, `doctor`, `init`, `net-smoke`).
- `nemesis-action/` & `examples/ai-pr-ledger-gate/` — Composite GitHub Action (`auto` `/dev/kvm` vs TCG detection + `$GITHUB_STEP_SUMMARY` Markdown reports) and both `GenericPack` + Zero-Adapter HTTP Payment Ledger API (`http-ledger/`) AI-PR merge-gate demos.
- `_shared/change-impact.md` — Cross-crate schema & wire-protocol impact table.
- `docs/` — Phase-0 audit, Week-2/3/4/5 hunt reports, Week-5 upstream disclosure drafts, and committed `<5 KB` `.seed` reproducers (10 real upstream bugs + 3-node cluster).
