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
   - Rebooted post-crash disks normalize durable sector `seq = 0` so new boot writes cleanly supersede crashed blocks.
4. **Machine-readable, versioned external artifacts** (`bug.seed` JSON v1 `<5 KB`, chronological `trace.jsonl` v1, `RunReport` JSON v1, `SweepSummary` JSON v1) and byte-reproducible guest images (`SOURCE_DATE_EPOCH` + pinned Alpine `mke2fs 1.47.4`).

## Active Workspace Map
- `scripts/build-guest.sh` — Hermetic, byte-reproducible, SHA-256 pinned Alpine v3.25.1 (`linux-virt 7.3.9` + `sqlite 3.54.1` + `e2fsprogs 1.47.4` + `libstdc++`) `microvm` initramfs, 32 MiB ext4 base disk, and read-only 84 MiB `tools-duckdb.img` (`DuckDB v2.0.1`).
- `crates/nemesis-protocol` — Single-source framed `nemesis.ctl` v3 NDJSON wire protocol shared by host and guest (KV, SQLite WAL, DuckDB WAL).
- `crates/nemesis-nbd` — Spec-validated async Unix-socket NBD server, CoW 512B block store, crash-amnesia engine, `PreFlushBarrier` CoW recorder.
- `crates/nemesis-vm` — Supervised QEMU 10.2.1 `microvm` (`KVM` + deterministic `TCG -icount shift=2`) launcher, cancellable boot, read-only tools disk (`serial=nemesis-tools`), `virtio-serial` client, `SIGKILL` power-cut & recovery booter.
- `crates/nemesis-guest-agent` — Static `x86_64-unknown-linux-musl` PID-1 daemon (shared `poll(2)` dual-fence `PersistentSqlCli` for `sqlite3` and `duckdb`, corruption-as-data verifiers, dynamic block-name ext4 health telemetry).
- `crates/nemesis-oracle` — Versioned v1 schemas, Durability/Integrity/Delete-Zombie/Atomicity oracles, NBD-Barrier CoW Sweep (`run_barrier_sweep`), Nested Crash During Recovery (`--nested-crash`), flush-calibrated campaigns, and violation-preserving memoized `ddmin` shrinker.
- `crates/nemesis-cli` — User-facing `nemesis` CLI (`run`, `campaign`, `sweep`, `replay`, `inspect`).
- `_shared/change-impact.md` — Cross-crate schema & wire-protocol impact table.
- `docs/PHASE0_AUDIT.md` — Live-verified Phase-0 architecture, boot, and bug-yield audit receipts.
- `docs/WEEK2_DUCKDB_HUNT.md` — Week-2 empirical sweep ledger and forensic root-cause report for the `DuckDB v2.0.1` Block-0 in-place metadata overwrite bug (`docs/reproducers/`).
