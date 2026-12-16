# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Oracles, Trial/Campaign Engine, and Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v1 machine-readable schemas: `TargetSpec`, `WorkloadSpec`, `BugSeed` (`<5 KB`), `RunReport`, `TraceRecord` (`trace.jsonl`), `FailureSignature`.
- `oracle.rs` — Zero-config `DurabilityOracle` ("no lost acknowledged writes") and `IntegrityOracle` (clean ext4 mount + SQLite `PRAGMA integrity_check == ok`), plus canonical failure digesting.
- `engine.rs` — End-to-end single-trial runner (`run_trial`), multi-seed campaign runner (`run_campaign`), full replay (`replay_seed`), and bit-exact CoW disk replay (`replay_exact_disk`).
- `shrink.rs` — Causal delta-minimizer (`shrink_to_minimal_mask`) reducing a failing volatile-write crash into the smallest `ExplicitMask` that still triggers the bug.

## Hard Invariants
- Never modify `schema_version = 1` field semantics silently; record any breaking changes in `_shared/change-impact.md`.
- Oracles check ONLY writes acknowledged BEFORE `SIGKILL` for durability; integrity is ALWAYS checked even for crashes mid-write.
