# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Oracles, Trial/Campaign Engine, and Violation-Preserving Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v1 schemas (`TargetSpec`, `WorkloadSpec`, `BugSeed` `<5 KB`, `RunReport`, `TraceRecord`, `FailureSignature`, `ShrinkReport`).
- `oracle.rs` — Panic-free `DurabilityOracle` & `IntegrityOracle` (UTF-8 safe previews, content-hashed `CorruptedWriteValue` digests, clean `MountFailure` separation, structured ext4/KV/SQLite corruption handling).
- `engine.rs` — RAII `TempDirGuard`, unified `TrialArtifacts::assemble_from_outcome`, chronological incremental `trace.jsonl`, flush-calibrated `run_campaign` with honest non-empty CoW branching, and strict `replay_seed` (`FullEndToEnd` & `ExactDisk` SHA-256 + kind/digest validation).
- `shrink.rs` — Violation-preserving, memoized Zeller `ddmin` shrinker with explicit `KeepAllUnflushed` vs resilient `(op_seq, offset, len)` `ExplicitMask`.

## Hard Invariants
- Never modify `schema_version = 1` field semantics silently; record any breaking changes in `_shared/change-impact.md`.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
- Shrinker MUST preserve every `ViolationKind` present in the original failure.
