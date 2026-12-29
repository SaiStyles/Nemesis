# Nemesis Roadmap

This document tracks what has shipped in Nemesis and what is planned next.

## Design principles

1. **Deterministic, offline core in Rust:** The `nemesis` CLI and GitHub Action (`nemesis-action`) run without network API calls, LLM dependencies, `sudo`, or Docker.
2. **No repo clutter:** Target repositories commit only `nemesis.toml`, `.nemesis/scripts/*`, and an optional workflow file. Ephemeral runs stay in gitignored `.nemesis-cache/`.
3. **Non-vacuous verdicts:** Every `PASS` passes through one `TrialVerdict` / `CoverageProof` gate enforcing zero NBD evictions or drops, non-zero disk writes and barriers, fired faults, and (for `[workload.byo]`) a 4-part anti-tautology canary.
4. **Anti-cheat verification & secret safety:** BYO workloads run strictly inside the isolated guest microVM, all outputs pass through a single env-taint `Redactor`, and `nemesis verify-fix` hash-locks `nemesis.toml`, scripts, and the original `bug.seed`.

---

## Shipped

### `v0.2` — Sealed verdicts, portability, and redaction
- NBD store hardening (`reset_to_durable` barrier clearing, `trace_events_dropped`, multi-page FUA barrier capture) and non-root `FillDisk`.
- Versioned `SCHEMA_VERSION = 2` (v1 backward-compatible), sealed `TrialVerdict` / `CoverageProof`, and native `--check-out check.md` (`<= 6144 B`).
- Unified env-taint `Redactor`, content-addressed `ArtifactResolver`, `[service]` custom `headers` + `setup_cmd`, and hardened CI/Action/installer flows.

### `v0.3` — Causal faults, `XFS`, FIEMAP attribution, and `verify-fix`
- `PROTOCOL_VERSION = 9`, `OpMarker` + `MarkerFence` quiescing, read-only `FS_IOC_FIEMAP` (`O_NOATIME`, `fm_flags = 0`), and 7-row `ext4` unwritten-extent attribution.
- Causal `NbdFaultMatcher` (`NthCmd`, `WriteShape`, `OffsetRange`, `ContentMagic`, `FlushAfterMarker`) and RFC zero-payload `NBD_CMD_READ` `EIO`.
- Rootless deterministic `base-xfs-320m.img` and `--fs ext4|xfs`.
- First-class hash-locked `nemesis verify-fix` (100% anchored causal barrier window evaluation, zero subsampling, `--exact-disk` forbidden on write-path fixes).
- Multi-modal cost-aware UCB1 guided fault optimizer (`nemesis search`) across CoW amnesia, live `EIO`, and `-ENOSPC`.

### `v0.4` (`v0.4.0` → `v0.4.3`) — Universal BYO, declarative mocks, and Agent Skill
- Split `engine` and `http_gate` modules cleanly; upgraded to `PROTOCOL_VERSION = 10` with `ContainerSpec.idle_init` (`oneshot = true` OCI containers) and streaming `RunCommand` with kernel `inotify(IN_OPEN)` receipt-read verification.
- Generic `[workload.byo]` supporting HTTP APIs, Unix-socket daemons, OCI pods, and `oneshot = true` CLIs, guarded by the 4-part anti-tautology canary (intact check, blank-disk canary, CSPRNG phantom-receipt canary, and `inotify` receipt check).
- Declarative loopback HTTP/1.1 + SSE chaos server (`[[service.mocks]]`) with pure-data `stripe`, `openai-sse`, and `anthropic-sse` presets catching duplicate, orphan, and phantom external side effects (`ExternalSideEffectDivergence`).
- Built-in guest HTTP/1.1 client (`/usr/bin/nemesis-http`), language-agnostic `nemesis scan [DIR] --json` (`<= 2048 B`), scan-powered 2-mode `nemesis init`, `nemesis gate` CLI overrides (`--fs`, `--disk-eio`, `--enospc`, `--enospc-release-before-crash`), full verifier `Stderr Tail`, chronological NBD `trace.jsonl` (including `verify-fix.trace.jsonl`), and active `[marker=...]` labels.
- Optional zero-API-key Agent Skill (`skills/nemesis/`, bundled in `install.sh` and accessible via `nemesis skill`), validated end-to-end on unmodified non-database repos (`pueue`, `zoxide`, and `dufs`).

### `v0.5` (`v0.5.0` → `v0.5.1`) — Live non-`fsync` chaos, CoW multiverse hunting, properties, and 5-second demo
- Upgraded to `PROTOCOL_VERSION = 11` and `SCHEMA_VERSION = 3` with live wall-clock jumps (`--clock-step`), zero-signal cgroup v2 process freezes (`--cpu-freeze-ms`), QMP hypervisor pauses, CPU throttling (`--cpu-throttle-pct`), memory pressure & OOMKills (`--mem-pressure-pct`, `--oom-kill`), pre-commit slow-disk NBD stalls (`--slow-disk-ms`), and L2/L4 gray-link chaos (jitter, Gilbert-Elliott burst loss, RFC-1624 MSS clamping, RFC-5961 mid-flight `TCP RST`).
- Multi-vCPU KVM (`--vcpus 1..=4` / `[service].vcpus`) hash-locked into `workload_sha256`, `config_sha256`, and snapshot `topology_sha256`.
- Depth-1 Golden VM RAM snapshots (~10 ms save) & ~50 ms `MAP_PRIVATE` CoW forks driving `nemesis hunt` across 11 fault families (including `DiskEio`, true VFS `Enospc`, power cuts, 4 KiB torn writes, clock jumps, freezes, slow-disk, and OOM) with AFL-style directed edge coverage (`sdk/cov/`), UCB1 steering, replayable `bug.seed` output, and zero-CDN interactive HTML reports (`nemesis report`).
- Zero-dependency 5-modality Antithesis-style property assertion SDKs (`sdk/{rust,go,python,ts,c}/`) and `@http-stateful` / S3 ETag CAS linearizability fuzzing (`[workload.fuzz]`).
- `O(volatile)` NBD CoW overlay, 5-second zero-setup `nemesis demo`, hardened `https://` URL replay/inspect, upgraded `nemesis-action` (`gate`/`hunt`, `fs`, `disk-eio`, `enospc`, `vcpus`, `branches`, HTML report upload & sticky PR comments), and 7-verb primary CLI `--help`.

### `v0.6` (`v0.6.0`) — Zero-adapter BYO/OCI clusters, unified causal & compound multiverse, and forensic disk diffing
- Upgraded to `PROTOCOL_VERSION = 14` with zero-adapter multi-node BYO & OCI clusters (`[cluster]` + `[[cluster.nodes]]` + `[workload.byo]` + `[[cluster.faults]]` / presets), per-node `CLONE_NEWTIME` monotonic offsets, multi-step clock schedules (`+Δ -> -Δ`), consistent all-N-node `ExactDisks`, `<5 KB` `cluster.seed`, and auto-repacking `nemesis verify-fix --config`.
- Unified causal & compound multiverse (`nemesis hunt` v2 across 14 arm families): FIEMAP WAL/Manifest `DiskEio`, interior `PreFlushBarrier` `TornWrite4K`, 0-RAM-snapshot mid-recovery double crashes (`RecoveryCrash`), replayable compound chains (`Enospc -> PowerCut`, `OomKill -> PowerCut`, `Clock -> Freeze -> PowerCut`), zero-recompile read-only eBPF `raw_syscalls/sys_exit` UCB1 coverage, per-TID `SCHED_IDLE` jitter, zero-RAM `pread(2)` `BaseDisk`, `rdseed=off` + post-restore `RNDADDENTROPY`/`RNDRESEEDCRNG` CRNG reseed, and multi-page 4 KiB–256 KiB + RFC-2046 `multipart/form-data` payloads in `[workload.fuzz]`.
- Pure forensic clean-vs-crashed disk & extent diffing (`nemesis diff <seed>`) across `BugSeed`, `HttpServiceSeed`, `ClusterSeed`, and `ClusterByoSeed`, read-only SHA-256 + 4 KiB page hashing in `FiemapScan`, side-by-side HTML diff panel embedded in `report.html` (including `nemesis demo`), and unlocked `nemesis inspect <seed> --trace` across all 4 seed kinds.

### `v0.6.1` — Auto-diff CI wiring, write-skew concurrency oracle, macOS Lima, and `DurabilityBench`
- Wired automatic clean-vs-crashed forensic diffing (`diff.json` + HTML `#diff-panel`) directly into `nemesis hunt`, `nemesis-action`, and `docs/demo-report.html`.
- Added a 0-FP 3-way concurrent distinct-debit write-skew wave to the HTTP payment ledger gate (`MultiplexedVm`), exposing missing row-locking / `SERIALIZABLE` overdraft bugs with full `replay` and 3-attempt `verify-fix` parity.
- Shipped a pinned, checksum-verified x86_64 macOS Lima quick-start template (`scripts/nemesis-lima.yaml`).
- Shipped live-verified `DurabilityBench` (`bench/cases.json`, `bench/run.py`, `.github/workflows/durability-bench.yml`, `docs/bench/index.html`), generating every scoreboard row and embedded forensic diff directly from real KVM executions with zero hardcoded metrics.

### `v0.7.0` — Zero-adapter multi-node `[workload.fuzz]` and adaptive cluster hunting
- Hardened S3 conditional CAS classification so HTTP `409 Conflict` maps to `Indeterminate` (only HTTP `412 Precondition Failed` proves `swapped = false`).
- Unlocked `[workload.fuzz]` inside `[cluster]` (`[[cluster.nodes]]` + 3-wave concurrent multi-node execution + Porcupine linearizability + `<5 KB` `cluster.seed` with sound witness-prefix trimming + `<5 ms` offline `--check-history` + `--exact-disks` + `inspect --trace` fuzz history + quorum-safe 3-attempt `verify-fix`).
- Added cold-boot priority-weighted UCB1 multi-node cluster hunting (`nemesis hunt --config cluster.toml`) across 13 distributed presets (including bidirectional `gray-link-quorum` and `tcp-rst-storm`), with automatic `diff.json` + `hunt.html` generation and non-poisoning handling of optional arm-applicability misses.

### `v0.7.1` — Rootless `curl` OCI pull, runnable `nemesis init`, and modern examples
- Added zero-crate-bloat, `curl`-powered rootless OCI pulling (`nemesis oci-import --pull <ref>` and `image = "docker://..."` in `nemesis.toml`) with HTTPS-only public-DNS validation, manual cross-origin auth-stripping redirects, stdin-only Bearer header config, streaming byte caps, and end-to-end SHA-256 verification of manifests, configs, and layer blobs.
- Replaced the `nemesis init` `verify.sh` `TODO exit 1` stub with a runnable `/usr/bin/nemesis-http` verification scaffold and added commented `[[service.sidecars]]` hints detected from `docker-compose.yml`.
- Added runnable `examples/byo-sqlite-cli/` (zero-build oneshot SQLite CLI) and `examples/cluster-3node-kv/` (zero-adapter 3-node cluster linearizability & hunt) examples, and clarified `examples/python-fastapi-gate/`.

---

## Next

- **Additional real-world targets:** Expand verified reproducers on real storage engines (such as `cockroachdb/pebble`) and full-stack container services.
- **CI adoption:** Refine `nemesis-action` and `DurabilityBench` ergonomics based on feedback from external repositories running them on pull requests and nightlies.

---

## Future ideas (unscheduled)

Longer-term ideas to evaluate only if real usage calls for them:
- `aarch64` Linux builds and native macOS Apple Silicon (`qemu-system-aarch64 -M virt -accel hvf`) local runner support.
- 3-node synchronized post-election Golden Cluster CoW snapshots (`restore_paused()` + simultaneous `qmp_cont()`).
- Additional filesystems (`btrfs`) and an optional Elle-lite SQL ACID isolation oracle.
