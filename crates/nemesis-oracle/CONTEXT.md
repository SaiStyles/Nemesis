# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Oracles, Trial/Campaign/Barrier-Sweep Engine, Nested Recovery Crash Injector, and Violation-Preserving Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v1 schemas (`TargetSpec` including `DuckdbWal`, `WorkloadSpec`, `CrashSpec` with optional `NestedCrashSpec`, `NestedCrashSummary`, `BugSeed` `<5 KB`, `RunReport`, `SweepSummary`, `TraceRecord` with `NestedPowerCut`, `FailureSignature`, `ShrinkReport`).
- `oracle.rs` — Panic-free `evaluate_oracles_full` checking `MountFailure`, `IntegrityCorruption`, `LostAcknowledgedWrite`, `CorruptedWriteValue`, `ZombieDeletedKey`, and `NonAtomicTransaction` (multi-statement SQL txn atomicity).
- `engine.rs` — RAII `TempDirGuard`, unified `TrialArtifacts::assemble_from_outcome`, `run_trial` (single + nested recovery crash), `run_barrier_sweep` (single recording VM → CoW branching across every `NBD_CMD_FLUSH` barrier + recursive nested DB recovery barriers), `run_campaign`, and strict `replay_seed` (`FullEndToEnd` & `ExactDisk`).
- `shrink.rs` — Violation-preserving, memoized Zeller `ddmin` shrinker with explicit `KeepAllUnflushed` vs resilient `(op_seq, offset, len)` `ExplicitMask`.

## Hard Invariants
- Never modify `schema_version = 1` field semantics silently; record any breaking changes in `_shared/change-impact.md`.
- Nested recovery sweeps filter out ext4 `mount()` barriers (`<= rec_mount_end_epoch`) by default to avoid false-flagging Linux ext4's unjournaled 1024B primary superblock `metadata_csum` tear, focusing 100% on DB WAL/checkpoint recovery barriers.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
