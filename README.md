# Nemesis

**Open-Core, Local-First, 100% Rootless Deterministic Crash-Consistency & Chaos-Replay Engine for Unmodified Linux Binaries.**

- **Zero `sudo`, zero Docker, zero host kernel patches, zero host `/dev/nbd0`.**
- Runs unmodified Linux databases, storage engines, and stateful backends inside fast **~325 ms KVM `microvm`** guests (or deterministic single-vCPU `TCG -icount` fallback) backed by a custom async Rust **NBD server over a local Unix socket**.
- Captures **100% of `mmap(MAP_SHARED)` dirty flushes (`SQLite WAL`, `PostgreSQL`), `ext4` journal writes, and `fsync`/`fdatasync` (`NBD_CMD_FLUSH` / `NBD_CMD_FLAG_FUA`) barriers** as exact 512-byte sector operations.
- Simulates realistic physical NVMe/SSD crash amnesia on sudden `SIGKILL` power cuts: volatile write-cache drops, out-of-order block persistence, and **512-byte torn sector writes** mid-4 KiB page.
- Automatically shrinks failing volatile-write crashes down to the minimal causal write mask (`<5 KB` `bug.seed`) with **1-command `<5s` replay (`nemesis replay bug.seed`)**.

## Quickstart (Linux x86_64 with `/dev/kvm` or TCG)

```bash
# 1. Build the reproducible, SHA-256 pinned rootless Alpine microvm guest + 32 MiB ext4 base disk
./scripts/build-guest.sh

# 2. Build the CLI
cargo build --release -p nemesis-cli

# 3. Catch a real missing-parent-dir-fsync crash bug on ext4 and shrink it to a <5 KB bug.seed
./target/release/nemesis run --target kv-no-dir-fsync --policy drop-all --shrink --out-seed runs/nodir.seed --trace runs/nodir.trace.jsonl

# 4. Reproduce the exact bug in one command (<2s live, or <1s bit-exact disk replay)
./target/release/nemesis replay runs/nodir.seed
./target/release/nemesis replay runs/nodir.seed --exact-disk

# 5. Inspect the bug.seed and NBD FLUSH barrier timeline
./target/release/nemesis inspect runs/nodir.seed --trace runs/nodir.trace.jsonl

# 6. Run a 100-seed randomized negative-control campaign (SQLite 3.54.1 WAL synchronous=FULL)
./target/release/nemesis campaign --target sqlite-wal-full --seeds 100 --ops 12
```

## Workspace Architecture

| Crate | Layer | Responsibility |
|---|---|---|
| `crates/nemesis-nbd` | Layer 1 | Async Unix-socket NBD server, CoW 512B sector store, faithful `FLUSH`/`FUA` volatile write cache, deterministic crash-amnesia + `CowDiskPatch` |
| `crates/nemesis-vm` | Layer 2 | QEMU `microvm` (`KVM` + `TCG -icount shift=2`) launcher, `virtio-serial` (`nemesis.ctl`) NDJSON client, `SIGKILL` power-cut & recovery |
| `crates/nemesis-guest-agent` | Guest | Static `x86_64-unknown-linux-musl` PID-1 workload daemon (KV calibration modes + persistent upstream `/usr/bin/sqlite3` WAL runner) |
| `crates/nemesis-oracle` | Layer 4 | Versioned v1 schemas (`BugSeed`, `RunReport`, `TraceRecord`), Durability & Integrity oracles, multi-seed campaigns, causal delta-shrinker (`ddmin`) |
| `crates/nemesis-cli` | CLI | `nemesis` binary (`run`, `campaign`, `replay`, `inspect`) |

## License

Apache-2.0 — see [LICENSE](LICENSE).
