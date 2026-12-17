# Nemesis — Cross-Crate Change Impact Contract (ICM)

Whenever any interface below changes, update **every** listed consumer and re-run the required verification checks before committing.

| Contract / Interface | Authoritative Definition | Consumers | Required Verification |
|---|---|---|---|
| **NBD Barrier Semantics & 512B Sector Enforcement** | `crates/nemesis-nbd/src/store.rs`, `protocol.rs`, `server.rs` | `nemesis-nbd/src/crash.rs`, `nemesis-oracle` | `cargo test -p nemesis-nbd` + 100-seed negative controls (`kv-full-fsync` & `sqlite-wal-full` = 0 FP) |
| **`CrashPolicy` / `CowDiskPatch` JSON format** | `crates/nemesis-nbd/src/crash.rs` | `nemesis-oracle/src/{schema,engine,shrink}.rs`, `nemesis-cli` | Bump `SCHEMA_VERSION` if breaking; verify `nemesis replay` + `nemesis replay --exact-disk` + OOB/duplicate patch tests |
| **`virtio-serial` Framed Protocol v2 (`nemesis.ctl`)** | `crates/nemesis-protocol/src/lib.rs` | `nemesis-vm/src/runner.rs`, `nemesis-guest-agent/src/main.rs`, `nemesis-oracle/src/engine.rs` | Bump `PROTOCOL_VERSION` on wire break; rebuild guest via `./scripts/build-guest.sh` + live VM tests |
| **QEMU `microvm` Flags, Guest `/init` & Reproducible Base Disk** | `crates/nemesis-vm/src/runner.rs`, `scripts/build-guest.sh` | All live trials, `--exact-disk` replays (`base_sha256`) | Rebuild guest twice & verify identical `base-ext4-32m.img` & `initramfs.cpio` SHA-256; verify `<400ms` boot & `0` leaked QEMU/tmp |
| **`BugSeed` / `RunReport` / `TraceRecord` Schemas (`schema_version = 1`)** | `crates/nemesis-oracle/src/schema.rs` | `nemesis-oracle/src/{engine,shrink}.rs`, `nemesis-cli`, future cloud/UI wrappers | Keep `bug.seed` strictly `<5 KB`; verify chronological `trace.jsonl`, `nemesis inspect`, and strict `nemesis replay` |
