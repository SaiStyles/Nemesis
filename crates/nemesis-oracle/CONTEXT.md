# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Single-Node & Distributed Oracles (Wing-Gong/Porcupine Linearizability + Ledger Conservation/Idempotency), Multi-Node Cluster Chaos Orchestrator, Zero-Adapter HTTP Service Gate, Parallel KVM Barrier-Sweep Engine, UCB1 Guided Search Runner, Nested Recovery Crash Injector, and Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v2 schemas (`SCHEMA_VERSION = 2`, `MIN_SUPPORTED_SCHEMA_VERSION = 1` reading v1 seeds cleanly; `FsType::{Ext4, Xfs}`, `BarrierAnchor` + `CausalTarget` / `parse_op_marker_id`, `ArtifactRef`, `TargetSpec`, `WorkloadSpec`, `CrashSpec.continue_after_fault`, `BugSeed` `<5 KB` with `config_sha256` & `workload_sha256`, `RunReport`, `SweepSummary`, `TraceRecord::{OpMarker, FiemapForensics}`).
- `verdict.rs` — Sealed `TrialVerdict` / `CoverageProof` / private `PassProof` (`RC-B`) with `anchored_window_*`, `window_multipage_ops`, `fua_writes_in_window`, `artifact_changed`, `require_exhaustive_window`, `require_artifact_changed`, plus atomic `write_verdict_json_atomic` and native ICM `write_check_md_atomic` (`<= 6144 B`).
- `verify_fix.rs` — First-class `nemesis verify-fix` engine (`VerifyFixConfig`, `VerifyFixReport`, `match_barrier_window` `±1` op causal window + fail-fast Tier 0–4 sort + zero subsampling, `verify_fix_bug_seed`) enforcing `WORKLOAD_HASH_MISMATCH`, `CONFIG_HASH_MISMATCH`, identical-artifact anti-flake guard, and sealed `TrialVerdict`.
- `redact.rs` — Unified single-boundary env-taint + pattern secret scrubber & ANSI/CSI control-character stripper (`RC-C`) applied across `bug.seed`, `verdict.json`, `trace.jsonl`, `summary.md`, `check.md`, CLI stdout, and `--json`.
- `artifacts.rs` — Portable SHA-first `ArtifactResolver` & `normalize_artifact_path_for_seed` (`RC-A`) stripping host-absolute cache paths and supporting `--sidecar` overrides.
- `oracle.rs` — Panic-free `evaluate_oracles_with_ambiguous` (`continue_after_fault`) + 7-row `attribute_fiemap_quirk()` (`FiemapAttribution`, `FiemapEvidence`) + `ViolationKind::{KernelFsQuirk, ExternalSideEffectDivergence, VerifyCmdFailed}`.
- `linearizability.rs` — Pure-Rust Wing-Gong/Porcupine single-key linearizability oracle (`u32` interning, `BitSet512`, multi-exit component propagation, Herlihy-Wing `Indeterminate`, eager matching-read/failed-CAS reduction, strictly deterministic `max_visited_states` termination with zero wall-clock cutoffs).
- `ledger.rs` — Conservation (`i128`), non-negativity, exact-once idempotency (white-box `committed_keys` + black-box meet-in-the-middle subset-sum over `<=24` indeterminate keys), and cross-node convergence.
- `webhook.rs` — Zero-FP generic idempotent webhook / CRUD durability & deduplication oracle (`HttpWebhookWorkloadSpec`, `208` default duplicate status, decimal-aware numeric comparison, `parse_webhook_list_json` with `links.next`/`@odata.nextLink`/`total > len` pagination truncation detection, `evaluate_webhook_oracle`).
- `cluster.rs` — Multi-node `nemesis cluster` orchestrator (`10.77.0.1..=N` + Client VM `10.77.0.10`, `--fs ext4|xfs`, generalized `FsHealthInfo`, optional `data_disk_img`, 6 chaos presets + custom JSON schedules, secret-scrubbed `<5 KB` `ClusterSeed`, aggregate NBD eviction/barrier/trace checks wired into `TrialVerdict`, 3 replay modes).
- `http_gate.rs` — Zero-adapter `[service]` HTTP & OCI multi-container Pod merge gate (`--fs ext4|xfs`, `HttpFaultsSpec.{disk_eio, nbd_fault_schedule, eio_at_op}`, `OpMarker` + `DrainDataWriteback`, FUA `trace_seq` barrier filter fix, lazy post-failure FIEMAP attribution, `BarrierAnchor` + `config_sha256`/`workload_sha256`/`live_committed_count`, and `verify_fix_http_service_seed`).
- `engine.rs` & `shrink.rs` — Bounded parallel KVM pool, `emit_op_marker`, `run_forensic_fiemap_attribution`, `select_base_disk_for_fs`, marker-aware `map_barrier_with_marker`, `continue_after_fault`, multi-modal `run_guided_search` (`SearchMode`, `CostAwareUcb1Scheduler`), campaigns, strict replay, and `ddmin` shrinker.

## Hard Invariants
- Never modify `SCHEMA_VERSION = 2` field semantics silently; preserve `v1..=v2` read compatibility and record breaking changes in `_shared/change-impact.md`.
- Dedup cache keys include `(disk_sha, acked_op_count, in_flight_op, bootstrap_completed)`.
- Nested recovery sweeps filter out ext4 `mount()` barriers (`<= rec_mount_end_epoch`) by default.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
