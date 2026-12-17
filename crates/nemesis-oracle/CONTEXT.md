# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Oracles, Parallel KVM Barrier-Sweep Engine, UCB1 Guided Search Runner, Nested Recovery Crash Injector, and Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v1 schemas (`TargetSpec` including `GenericPack`, `WorkloadSpec`, `CrashSpec` with `NbdFaultSchedule` & `NestedCrashSpec`, `BugSeed` `<5 KB`, `RunReport`, `SweepSummary`, `GuidedSearchReport`, `TraceRecord`).
- `oracle.rs` — Panic-free `evaluate_oracles_full` checking `MountFailure`, `IntegrityCorruption`, `LostAcknowledgedWrite`, `CorruptedWriteValue`, `ZombieDeletedKey`, `NonAtomicTransaction`, and unexpected phantom keys.
- `engine.rs` — RAII `TempDirGuard`, `run_trial` (with graceful `faults_injected() > 0` in-flight abort handling), bounded parallel KVM pool (`Arc<Semaphore>` + `JoinSet` + deterministic task ordering) in `run_barrier_sweep`, UCB1 `run_guided_search`, `run_campaign`, and strict `replay_seed` (`FullEndToEnd` & `ExactDisk`).
- `shrink.rs` — Violation-preserving, memoized Zeller `ddmin` shrinker preserving recovered values and verifying `(op_seq, offset, len)` match counts.

## Hard Invariants
- Never modify `schema_version = 1` field semantics silently; record breaking changes in `_shared/change-impact.md`.
- Dedup cache keys include `(disk_sha, acked_op_count, in_flight_op, bootstrap_completed)`.
- Nested recovery sweeps filter out ext4 `mount()` barriers (`<= rec_mount_end_epoch`) by default.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
