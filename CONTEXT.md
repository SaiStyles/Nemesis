# Nemesis — Root Context Contract (ICM)

## Mission
Open-core (Apache-2.0) local-first, 100% rootless deterministic crash-consistency, chaos-replay, and AI-PR verification engine for unmodified Linux binaries and OCI containers.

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
- `scripts/build-guest.sh` — Hermetic, byte-reproducible, SHA-256 pinned Alpine v3.25.1 (`linux-virt 7.3.9` + `sqlite 3.54.1` + `e2fsprogs 1.47.4` + `erofs-utils 1.9.4` + `erofs.ko`/`overlay.ko`/`virtio-rng.ko`/`virtio_net.ko`) `microvm` initramfs, 32 MiB & 256 MiB ext4 base disks, read-only `tools-duckdb.img`, and staged pinned host `mke2fs`/`debugfs`/`mkfs.erofs`.
- `scripts/build-packs.sh` — Hermetic, SHA-256 pinned pack builder for database & cluster packs (`valkey`, `tantivy`, `turso`, `fjall`, `redb`, `litestream`, `nats`, `qdrant`, `pg18`, `etcd-cluster`, `nats-cluster`, `valkey-cluster`, `prometheus-tsdb`, `meilisearch`, `weaviate`).
- `scripts/fetch-oci-tar.py` — Pure Python stdlib rootless OCI v2 image puller (SHA-256 verified) & deterministic app-layer overlay builder (zero Docker daemon needed).
- `crates/nemesis-oci` — Rootless `docker-archive`/`oci-archive` (file or stdin) -> deterministic LZ4 EROFS converter (`mkfs.erofs --tar=f`), zero host-FS extraction, O(k) whiteouts, Debian usrmerge symlink resolution, hardlinks, SUID strip, `$PGDATA` + `Volumes` inference, content-addressed `.nemesis-cache/oci/` + `oci:<tag>` pointers.
- `crates/nemesis-protocol` — Single-source framed `nemesis.ctl` v8 NDJSON wire protocol shared by host and guest (KV, SQLite WAL, DuckDB WAL, `GenericPack`, `ServiceStart`/`ServiceStop`, `ContainerStart`/`ContainerExec`, `ClientOp` + built-in `@http`, `FillDisk`/`ReleaseDisk` true `-ENOSPC`, `Ext4Health`, `container_disks`, `data2`, `node_id`).
- `crates/nemesis-nbd` — Spec-validated async Unix-socket NBD server, 32 KiB `Arc`-chunked CoW 512B block store, 4 KiB-atomic `TornWrite4K`, dynamic live `EIO`/`ENOSPC` `NbdFaultSchedule`, atomic relative `arm_relative_freeze_before_flush`, `PreFlushBarrier` CoW recorder (`set_barrier_recording`, zero-copy `take_barriers`).
- `crates/nemesis-net` — Rootless async Rust L2 Ethernet switch over Unix sockets (QEMU `-netdev stream` 4B-BE framing), bounded MAC table & delay heap, asymmetric directed partitions, per-link `LinkImpairment` overrides, duplication, jitter/reorder, and reconnect across VM power-cuts.
- `crates/nemesis-vm` — Supervised QEMU `microvm` (`KVM`, `TcgFast` MTTCG, and deterministic `TcgIcount`) launcher, 192 MiB RAM floor, `virtio-rng-device`, strict 8-slot `virtio-mmio` cap, `serial=nemesis-c0..c3` OCI EROFS disks, `id`-demuxed `MultiplexedVm`, dynamic per-RPC timeouts, `SIGKILL` power-cut & recovery booter.
- `crates/nemesis-guest-agent` — Static `x86_64-unknown-linux-musl` guest daemon (`PersistentSqlCli`, `PersistentPackAdapter`, `ManagedService`, rootless `CLONE_NEWNS|CLONE_NEWPID` EROFS+tmpfs+overlayfs container pod runtime + `setns` `ContainerExec`, built-in `@http`, `ClientWorkerPool`, ext4 health telemetry).
- `crates/nemesis-search` — UCB1 Guided Fault Optimizer (`BarrierClass` structural priors + novelty/violation rewards).
- `crates/nemesis-oracle` — Versioned v1 schemas, crash-consistency oracles, Porcupine linearizability oracle (`linearizability.rs`), Conservation/Idempotency ledger oracle (`ledger.rs`), 0-FP generic webhook/CRUD oracle (`webhook.rs`), 3-node cluster chaos (`cluster.rs`), zero-adapter HTTP & OCI Pod merge gate (`http_gate.rs` with Zero-Write Blindspot Guard & `bug.seed` secret redaction), parallel KVM sweeps, and `ddmin` shrinker.
- `crates/nemesis-cli` — User-facing `nemesis` CLI (`run`, `campaign`, `sweep`, `search`, `cluster`, `replay [--binary|--image]`, `inspect`, `pack`, `oci-import`, `gate`, `doctor`, `init`, `net-smoke`).
- `nemesis-action/`, `.github/workflows/release.yml`, & `examples/` — Composite GitHub Action (3-line `/dev/kvm` unlock, prebuilt static musl + `guest-core` download, fork-safe sticky PR comment bot + AI-agent repair instructions) + Python 3.12/SQLite WAL, Node 22/Postgres 18 Pod, and Rust HTTP Ledger PR gate examples.
- `_shared/change-impact.md` — Cross-crate schema & wire-protocol impact table.
- `docs/` — Phase-0 audit, Week-2/3/4/5 hunt reports, filed upstream disclosures (`qdrant#12243`, `prometheus#20932`, `meilisearch#6813`, `weaviate#14378`, `inngest#5492`/`#5335`, `turso#12816`, `valkey#1148`, `tantivy#3276`), and committed `<5 KB` `.seed` reproducers.
