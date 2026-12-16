# Nemesis — Root Context Contract (ICM)

## Mission
Open-core (Apache-2.0) local-first, 100% rootless deterministic crash-consistency, chaos-replay, and AI-PR verification engine for unmodified Linux binaries.

## Non-Negotiable Technical Invariants
1. **Zero `sudo`, zero Docker, zero host kernel patches, zero host `/dev/nbd0`.**
2. **Never use SUD, `zpoline`, `LD_PRELOAD`, or hardware PMU (`rr`/`Hermit`) engines** (live-disproven against `vDSO` and `mmap(MAP_SHARED)`).
3. **Faithful Linux/NVMe storage barrier semantics:**
   - `NBD_CMD_FLUSH` commits all prior completed volatile writes to durable storage.
   - `NBD_CMD_FLAG_FUA` commits *only* that write's sectors (and prevents older non-FUA writes from clobbering newer FUA sectors).
   - Unflushed volatile writes may be dropped, reordered, or torn at 512B sector granularity on sudden `SIGKILL` power-cut.
4. **Machine-readable, versioned external artifacts** (`bug.seed` JSON v1, `trace.jsonl` v1, `RunReport` JSON v1) so future commercial orchestrators/UIs wrap `nemesis` CLI cleanly without refactoring core crates.

## Active Workspace Map
- `scripts/build-guest.sh` — Reproducible, SHA-256 pinned rootless Alpine v3.25.1 (`linux-virt 7.3.9` + `sqlite 3.54.1` + `e2fsprogs`) `microvm` initramfs & deterministic 32 MiB ext4 base disk builder.
- `crates/nemesis-nbd` — Async Rust Unix-socket NBD server, CoW block store, volatile write-cache & crash-amnesia engine, block-event tracer.
- `crates/nemesis-vm` — QEMU 10.2.1 `microvm` (+ `q35` / `TCG -icount` fallback) launcher, `virtio-serial` JSON protocol client, hard `SIGKILL` power-cut & recovery booter.
- `crates/nemesis-guest-agent` — Static `x86_64-unknown-linux-musl` PID-1 workload agent (Target A: KV durability calibration; Target B: unmodified `/usr/bin/sqlite3` WAL + `PRAGMA integrity_check`).
- `crates/nemesis-oracle` — Versioned `bug.seed` / `trace.jsonl` / `RunReport` schemas, Durability + Integrity oracles, and causal volatile-write delta-shrinker.
- `crates/nemesis-cli` — User-facing `nemesis` CLI (`run`, `campaign`, `replay`, `shrink`, `inspect`).
- `_shared/change-impact.md` — Cross-crate schema & wire-protocol impact table.
- `docs/PHASE0_AUDIT.md` — Live-verified Phase-0 architecture, boot, and bug-yield audit receipts.
