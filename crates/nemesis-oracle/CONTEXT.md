# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Single-Node & Distributed Oracles (Wing-Gong/Porcupine Linearizability + Ledger Conservation/Idempotency), Multi-Node Cluster Chaos Orchestrator, Zero-Adapter HTTP Service Gate, Parallel KVM Barrier-Sweep Engine, UCB1 Guided Search Runner, Nested Recovery Crash Injector, and Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v1 schemas (`TargetSpec`, `WorkloadSpec`, `CrashSpec`, `BugSeed` `<5 KB`, `RunReport`, `SweepSummary`, `TraceRecord`).
- `oracle.rs` — Panic-free `evaluate_oracles_full` + additive distributed/ledger `ViolationKind` variants.
- `linearizability.rs` — Pure-Rust Wing-Gong/Porcupine single-key linearizability oracle (`u32` interning, `BitSet512`, multi-exit component propagation, Herlihy-Wing `Indeterminate`, eager matching-read/failed-CAS reduction, 3-way verdict).
- `ledger.rs` — Conservation (`i128`), non-negativity, exact-once idempotency (white-box `committed_keys` + black-box meet-in-the-middle subset-sum over `<=24` indeterminate keys), and cross-node convergence.
- `cluster.rs` — Multi-node `nemesis cluster` orchestrator (`10.77.0.1..=N` + Client VM `10.77.0.10`, optional `data_disk_img`, 6 chaos presets + custom JSON schedules, `<5 KB` `ClusterSeed`, 3 replay modes: live, `--exact-disks`, `<10ms` offline `--check-history`).
- `http_gate.rs` — Zero-adapter `[service]` HTTP merge gate (2-VM KVM asymmetric response blackhole + concurrent retry storm + NBD-Barrier CoW parallel sweep + post-crash reboot retry; 1-VM loopback TCG fallback).
- `engine.rs` & `shrink.rs` — Bounded parallel KVM pool, deferred post-`TargetReady` barrier recording (`set_barrier_recording` / zero-copy `take_barriers`), UCB1 search, campaigns, strict replay, and `ddmin` shrinker.

## Hard Invariants
- Never modify `schema_version = 1` field semantics silently; record breaking changes in `_shared/change-impact.md`.
- Dedup cache keys include `(disk_sha, acked_op_count, in_flight_op, bootstrap_completed)`.
- Nested recovery sweeps filter out ext4 `mount()` barriers (`<= rec_mount_end_epoch`) by default.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
