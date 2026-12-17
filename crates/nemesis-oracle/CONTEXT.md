# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Oracles, Parallel KVM Barrier-Sweep Engine, UCB1 Guided Search Runner, Nested Recovery Crash Injector, and Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v1 schemas (`TargetSpec` including `GenericPack`, `WorkloadSpec`, `CrashSpec` with `NbdFaultSchedule` & `NestedCrashSpec`, `BugSeed` `<5 KB`, `RunReport`, `SweepSummary`, `TraceRecord`, `NbdSummary.faults_injected`).
- `oracle.rs` — Panic-free `evaluate_oracles_full` checking `MountFailure`, `IntegrityCorruption`, `LostAcknowledgedWrite`, `CorruptedWriteValue`, `ZombieDeletedKey`, `NonAtomicTransaction`, and unexpected phantom keys.
- `engine.rs` — `GuidedSearchReport`, `validate_target_assets` (streaming `tools_sha256` verification), RAII `TempDirGuard`, `run_trial` (per-RPC `faults_injected()` delta handling + ext4 `s_error_count` delta tracking `post_errs <= boot_ext4_errors`), gap-free bounded parallel KVM pool (`Arc<Semaphore>` + `JoinSet` with deterministic `0..m-1` evaluation matching `--jobs 1`) in `run_barrier_sweep`, UCB1 `run_guided_search` (always evaluating final post-workload cut), `run_campaign`, and strict `replay_seed` / `replay_seed_with_overrides` (`FullEndToEnd` & `ExactDisk`, `--accel` override, PR target rebinding).
- `shrink.rs` — Violation-preserving, memoized Zeller `ddmin` shrinker preserving recovered values, ext4 error-count delta semantics, and verifying `(op_seq, offset, len)` match counts.

## Hard Invariants
- Never modify `schema_version = 1` field semantics silently; record breaking changes in `_shared/change-impact.md`.
- Dedup cache keys include `(disk_sha, acked_op_count, in_flight_op, bootstrap_completed)`.
- Nested recovery sweeps filter out ext4 `mount()` barriers (`<= rec_mount_end_epoch`) by default.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
