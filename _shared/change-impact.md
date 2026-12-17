# Nemesis — Cross-Crate Change Impact Contract (ICM)

Whenever any interface below changes, update **every** listed consumer and re-run the required verification checks before committing.

| Contract / Interface | Authoritative Definition | Consumers | Required Verification |
|---|---|---|---|
| **NBD Barrier Semantics & 512B Sector Enforcement** | `crates/nemesis-nbd/src/store.rs`, `protocol.rs`, `server.rs` | `nemesis-nbd/src/crash.rs`, `nemesis-oracle` | `cargo test -p nemesis-nbd` + Week-1 (`verify-first-blood.sh`) & Week-2 (`verify-week2.sh`) 0-FP negative controls |
| **`CrashPolicy` / `CowDiskPatch` JSON format** | `crates/nemesis-nbd/src/crash.rs` | `nemesis-oracle/src/{schema,engine,shrink}.rs`, `nemesis-cli` | Bump `SCHEMA_VERSION` if breaking; verify `nemesis replay` + `nemesis replay --exact-disk` + OOB/duplicate patch tests |
| **`virtio-serial` Framed Protocol v3 (`nemesis.ctl`)** | `crates/nemesis-protocol/src/lib.rs` | `nemesis-vm/src/runner.rs`, `nemesis-guest-agent/src/main.rs`, `nemesis-oracle/src/engine.rs` | Bump `PROTOCOL_VERSION` on wire break; rebuild guest via `./scripts/build-guest.sh` + live VM tests |
| **QEMU `microvm` Flags, Guest `/init` & Reproducible Images** | `crates/nemesis-vm/src/runner.rs`, `scripts/build-guest.sh` | All live trials, DuckDB sweeps (`tools-duckdb.img`), `--exact-disk` replays (`base_sha256`) | Rebuild guest twice & verify identical SHA-256 across all 4 images; verify `serial=nemesis-data`/`nemesis-tools`, `<450ms` boot, `0` leaked QEMU/tmp |
| **`BugSeed` / `RunReport` / `SweepSummary` / `TraceRecord` Schemas (`schema_version = 1`)** | `crates/nemesis-oracle/src/schema.rs` | `crates/nemesis-oracle/src/{oracle,engine,shrink}.rs`, `nemesis-cli`, future cloud/UI wrappers | Keep `bug.seed` strictly `<5 KB`; verify chronological `trace.jsonl`, `nemesis inspect`, and strict `nemesis replay` (including committed `docs/reproducers/*.seed`) |
