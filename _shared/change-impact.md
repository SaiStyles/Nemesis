# Nemesis — Cross-Crate Change Impact Contract (ICM)

Whenever any interface below changes, update **every** listed consumer and re-run the required verification checks before committing.

| Contract / Interface | Authoritative Definition | Consumers | Required Verification |
|---|---|---|---|
| **NBD Barrier Semantics (`FLUSH`, `FUA`, `TRIM`, `WRITE_ZEROES`)** | `crates/nemesis-nbd/src/store.rs` | `nemesis-nbd/src/server.rs`, `nemesis-nbd/src/crash.rs`, `nemesis-oracle` | `cargo test -p nemesis-nbd` + 100-seed negative controls (`kv-full-fsync` & `sqlite-wal-full` = 0 false positives) |
| **`CrashPolicy` / `CowDiskPatch` JSON format** | `crates/nemesis-nbd/src/crash.rs` | `nemesis-oracle/src/schema.rs`, `nemesis-oracle/src/shrink.rs`, `nemesis-cli` | Bump `SCHEMA_VERSION` if breaking; re-test `nemesis replay` + `nemesis replay --exact-disk` |
| **`virtio-serial` Protocol v1 (`nemesis.ctl` NDJSON)** | `crates/nemesis-guest-agent/src/main.rs` & `crates/nemesis-vm/src/protocol.rs` | `nemesis-vm/src/runner.rs`, `nemesis-oracle/src/engine.rs` | Rebuild guest via `./scripts/build-guest.sh` (re-embeds musl agent into `initramfs.cpio`) + live VM test |
| **QEMU `microvm` Launch Flags & Guest `/init`** | `crates/nemesis-vm/src/runner.rs` & `scripts/build-guest.sh` | All live trials & replays | Verify boot `<500ms`, guest `write_cache == "write back"`, `EXT4-fs (vda): recovery complete`, and zero leaked `qemu-system-x86_64` procs |
| **`BugSeed` / `RunReport` / `TraceRecord` Schemas (`schema_version = 1`)** | `crates/nemesis-oracle/src/schema.rs` | `nemesis-oracle/src/engine.rs`, `nemesis-oracle/src/shrink.rs`, `nemesis-cli`, future cloud/UI wrappers | Keep `bug.seed` strictly `<5 KB`; verify JSON roundtrip + `nemesis inspect` + `nemesis replay` |
| **Pinned Alpine Guest Manifest & `base-ext4-32m.img` UUID** | `scripts/build-guest.sh` | `CowDiskPatch` (`base_sha256` validation) | Re-verify all 12 SHA-256 hashes + confirm `Journal inode: 8` on `base-ext4-32m.img` |
