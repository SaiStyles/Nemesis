# Nemesis

**Open-Core, Local-First, 100% Rootless Deterministic Crash-Consistency & Chaos-Replay Engine for Unmodified Linux Binaries.**

- **Zero `sudo`, zero Docker, zero host kernel patches, zero host `/dev/nbd0`.**
- Runs unmodified Linux databases, storage engines, and stateful backends inside fast **~305–390 ms KVM `microvm`** guests (or deterministic single-vCPU `TCG -icount` fallback) backed by a custom async Rust **NBD server over a local Unix socket**.
- Captures **100% of `mmap(MAP_SHARED)` dirty flushes (`SQLite WAL`, `PostgreSQL`), `ext4` journal writes, and `fsync`/`fdatasync` (`NBD_CMD_FLUSH` / `NBD_CMD_FLAG_FUA`) barriers** as exact 512-byte sector operations.
- **NBD-Barrier CoW Branching (`nemesis sweep`) + Recursive Nested Recovery Crashes (`--nested-crash`):** records one workload run, branches crash-amnesia snapshots right before *every* `NBD_CMD_FLUSH` barrier in 0 ms via CoW, and recursively injects Crash #2 during WAL replay / recovery checkpointing.
- Automatically shrinks failing volatile-write crashes down to the minimal causal write mask (`<5 KB` `bug.seed`) with **1-command `<2s` live replay (`nemesis replay bug.seed`)** and **`<500ms` bit-exact replay (`--exact-disk`)**.

## Real Upstream Bug Independently Discovered (Week 2)

- **Official `DuckDB v2.0.1 (Cyanoptera)` — Independent Automated Discovery of [`duckdb/duckdb#27837`](https://github.com/duckdb/duckdb/issues/27837) (unfixed in `v2.0.1`, fix PRs `#29393`/`#29518` open):**
  - Caught autonomously in `28.2 s` under default durable `fsync_mode=STANDARD`: in-place 256 KiB metadata block rewrite (`Block ID 0`, offset `12,288`) while active `DatabaseHeader` slots still reference `Block ID 0`; any partial write even at strict **4 KiB-page atomicity** (0 512B tearing, in-order or out-of-order) permanently bricks the database (`Data Corruption Error: computed checksum ... does not match stored checksum ... in block at location 12288`).
  - Full forensic report: [docs/WEEK2_DUCKDB_HUNT.md](docs/WEEK2_DUCKDB_HUNT.md)
  - Reproduce in **~1.1 s** live (or **~0.5 s** `--exact-disk`) from a **2.4 KB** seed:
    ```bash
    ./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed
    ./target/release/nemesis replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk
    ```

## Quickstart (Linux x86_64 with `/dev/kvm` or TCG)

```bash
# 1. Build reproducible, SHA-256 pinned rootless Alpine microvm guest + ext4 base disk + DuckDB v2.0.1 tools disk
./scripts/build-guest.sh

# 2. Build the CLI
cargo build --release --bin nemesis

# 3. Catch a real missing-parent-dir-fsync crash bug on ext4 and shrink it to a <5 KB bug.seed
./target/release/nemesis run --target kv-no-dir-fsync --policy drop-all --shrink --out-seed runs/nodir.seed --trace runs/nodir.trace.jsonl

# 4. Reproduce any bug.seed in one command (<2s live, or <0.5s bit-exact disk replay)
./target/release/nemesis replay runs/nodir.seed
./target/release/nemesis replay runs/nodir.seed --exact-disk

# 5. Exhaustive NBD-Barrier CoW Sweep + Nested Recovery Crashes (0 FP on SQLite 3.54.1 WAL FULL)
./target/release/nemesis sweep --target sqlite-wal-full --bootstrap-durable --ops 12 --checkpoint-every 4 --branches-per-barrier 3 --nested-crash

# 6. Sweep real unmodified upstream DuckDB v2.0.1 under documented durable config
./target/release/nemesis sweep --target duckdb-wal-standard --bootstrap-durable --mix-deletes --ops 15 --checkpoint-every 5 --branches-per-barrier 3 --nested-crash --nested-checkpoint
```

## Workspace Architecture

| Crate | Layer | Responsibility |
|---|---|---|
| `crates/nemesis-protocol` | Wire | Pure-Rust framed NDJSON `nemesis.ctl` v3 protocol shared by host & guest |
| `crates/nemesis-nbd` | Layer 1 | Async Unix-socket NBD server, CoW 512B sector store, faithful `FLUSH`/`FUA` volatile cache, `PreFlushBarrier` recorder, deterministic crash-amnesia + `CowDiskPatch` |
| `crates/nemesis-vm` | Layer 2 | QEMU `microvm` (`KVM` + `TCG -icount shift=2`) launcher, cancellable boot, read-only tools disk, `virtio-serial` client, `SIGKILL` power-cut & recovery |
| `crates/nemesis-guest-agent` | Guest | Static `x86_64-unknown-linux-musl` PID-1 daemon (`poll(2)` dual-fence `PersistentSqlCli` for `sqlite3` & `duckdb`, corruption-as-data verifiers, ext4 health) |
| `crates/nemesis-oracle` | Layer 4 | Versioned v1 schemas, Durability/Integrity/Zombie-Delete/Atomicity oracles, NBD-Barrier CoW Sweep, Nested Recovery Crashes, campaigns, memoized `ddmin` shrinker |
| `crates/nemesis-cli` | CLI | `nemesis` binary (`run`, `campaign`, `sweep`, `replay`, `inspect`) |

## License

Apache-2.0 — see [LICENSE](LICENSE).
