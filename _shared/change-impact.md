# Nemesis — Cross-Crate Change Impact Contract (ICM)

Whenever any interface below changes, update **every** listed consumer and re-run the required verification checks before committing.

| Contract / Interface | Authoritative Definition | Consumers | Required Verification |
|---|---|---|---|
| **NBD Barrier Semantics, 4 KiB Torn Writes & Live `EIO`/`ENOSPC`** | `crates/nemesis-nbd/src/{store,protocol,server,crash}.rs` | `nemesis-oracle`, `nemesis-search`, `nemesis-cli` | `cargo test -p nemesis-nbd` + Week-1/2/3 0-FP negative controls |
| **`CrashPolicy` / `NbdFaultSchedule` / `CowDiskPatch` JSON format** | `crates/nemesis-nbd/src/crash.rs` | `nemesis-oracle/src/{schema,engine,shrink}.rs`, `nemesis-cli` | Bump `SCHEMA_VERSION` if breaking; verify `nemesis replay` + `--exact-disk` + OOB/duplicate patch tests |
| **`virtio-serial` Framed Protocol v4 (`nemesis.ctl`)** | `crates/nemesis-protocol/src/lib.rs` | `nemesis-vm/src/runner.rs`, `nemesis-guest-agent/src/main.rs`, `nemesis-oracle/src/engine.rs` | Bump `PROTOCOL_VERSION` on wire break; rebuild guest via `./scripts/build-guest.sh` + live VM tests |
| **`GenericPack` NDJSON Stdio Adapter & `nemesis.toml` Contract** | `crates/nemesis-guest-agent/src/main.rs`, `crates/nemesis-cli/src/pack.rs` | `nemesis-oracle`, `nemesis-cli`, `nemesis-action`, `examples/ai-pr-ledger-gate/`, `targets/` | Verify 2× identical `nemesis pack` SHA-256 + `nemesis gate` under `--accel kvm` and `--accel tcg` |
| **QEMU `-netdev stream` L2 Switch Wire Framing (4B-BE)** | `crates/nemesis-net/src/lib.rs`, `crates/nemesis-vm/src/runner.rs` | `nemesis-cli/src/net_smoke.rs`, guest `/init` (`nemesis.node_id`) | `cargo test -p nemesis-net` + live 3-node `nemesis net-smoke` (mesh, asymmetric partition, dup, dual power-cut reboot) |
| **QEMU `microvm` Flags, Guest `/init` & Reproducible Images** | `crates/nemesis-vm/src/runner.rs`, `scripts/build-guest.sh` | All live trials, packs, `--exact-disk` replays (`base_sha256`) | Rebuild guest twice & verify identical SHA-256; verify `serial=nemesis-data`/`nemesis-tools`/`nemesis-data2`, `<450ms` boot, `0` leaked QEMU/tmp |
| **`BugSeed` / `RunReport` / `SweepSummary` / `GuidedSearchReport` Schemas (`schema_version = 1`)** | `crates/nemesis-oracle/src/schema.rs` | `nemesis-oracle`, `nemesis-search`, `nemesis-cli`, future cloud/UI wrappers | Keep `bug.seed` strictly `<5 KB`; verify chronological `trace.jsonl`, `nemesis inspect`, and strict `nemesis replay` on committed `docs/reproducers/*.seed` |
