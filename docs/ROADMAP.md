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

---

## Next

- **`DurabilityBench`:** A version-pinned, reproducible multi-engine scoreboard (`FAIL @ vX.Y.Z -> PASS @ fixed`) generated directly from `verdict.json` over committed `<5 KB` seeds.
- **Additional real-world targets:** Expand verified reproducers on real storage engines (such as `cockroachdb/pebble`) and full-stack container services.
- **CI adoption:** Refine `nemesis-action` ergonomics based on feedback from external repositories running it on pull requests and nightlies.

---

## Future ideas (unscheduled)

Longer-term ideas to evaluate only if real usage calls for them:
- `aarch64` Linux builds and native macOS Apple Silicon (`qemu-system-aarch64 -M virt -accel hvf`) local runner support.
- 3-node synchronized post-election Golden Cluster CoW snapshots (`restore_paused()` + simultaneous `qmp_cont()`).
- Additional filesystems (`btrfs`) and an optional Elle-lite SQL ACID isolation oracle.
