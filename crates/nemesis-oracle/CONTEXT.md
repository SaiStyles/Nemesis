# nemesis-oracle — Context Contract (ICM)

## Purpose
Layer 4 Versioned Artifacts, Single-Node & Distributed Oracles (Wing-Gong/Porcupine Linearizability + Ledger Conservation/Idempotency), Multi-Node Cluster Chaos Orchestrator, Zero-Adapter HTTP Service Gate, Parallel KVM Barrier-Sweep Engine, UCB1 Guided Search Runner, Nested Recovery Crash Injector, and Causal Delta-Shrinker.

## Owned Interfaces
- `schema.rs` — Versioned v2 schemas (`SCHEMA_VERSION = 2`, `MIN_SUPPORTED_SCHEMA_VERSION = 1` reading v1 seeds cleanly; `FsType`, `BarrierAnchor`, `ArtifactRef`, `TargetSpec`, `WorkloadSpec`, `CrashSpec`, `BugSeed` `<5 KB`, `RunReport`, `SweepSummary`, `TraceRecord`).
- `verdict.rs` — Sealed `TrialVerdict` / `CoverageProof` / private `PassProof` (`RC-B`) + atomic `write_verdict_json_atomic` and native ICM `write_check_md_atomic` (`<= 6144 B`, Line-1 grammar `pass` / `fail: violation: ...` / `fail: inconclusive: ...` / `fail: harness_error: ...`).
- `redact.rs` — Unified single-boundary env-taint + pattern secret scrubber & ANSI/CSI control-character stripper (`RC-C`) applied across `bug.seed`, `verdict.json`, `trace.jsonl`, `summary.md`, `check.md`, CLI stdout, and `--json`.
- `artifacts.rs` — Portable SHA-first `ArtifactResolver` & `normalize_artifact_path_for_seed` (`RC-A`) stripping host-absolute cache paths and supporting `--sidecar` overrides.
- `oracle.rs` — Panic-free `evaluate_oracles_full` + additive distributed/ledger/v2 `ViolationKind` variants (`KernelFsQuirk`, `ExternalSideEffectDivergence`, `VerifyCmdFailed`).
- `linearizability.rs` — Pure-Rust Wing-Gong/Porcupine single-key linearizability oracle (`u32` interning, `BitSet512`, multi-exit component propagation, Herlihy-Wing `Indeterminate`, eager matching-read/failed-CAS reduction, strictly deterministic `max_visited_states` termination with zero wall-clock cutoffs).
- `ledger.rs` — Conservation (`i128`), non-negativity, exact-once idempotency (white-box `committed_keys` + black-box meet-in-the-middle subset-sum over `<=24` indeterminate keys), and cross-node convergence.
- `webhook.rs` — Zero-FP generic idempotent webhook / CRUD durability & deduplication oracle (`HttpWebhookWorkloadSpec`, `208` default duplicate status, decimal-aware numeric comparison, `parse_webhook_list_json` with `links.next`/`@odata.nextLink`/`total > len` pagination truncation detection, `evaluate_webhook_oracle`).
- `cluster.rs` — Multi-node `nemesis cluster` orchestrator (`10.77.0.1..=N` + Client VM `10.77.0.10`, optional `data_disk_img`, 6 chaos presets + custom JSON schedules, secret-scrubbed `<5 KB` `ClusterSeed`, aggregate NBD eviction/barrier/trace checks wired into `TrialVerdict`, 3 replay modes: live, `--exact-disks`, `<10ms` offline `--check-history`).
- `http_gate.rs` — Zero-adapter `[service]` HTTP & OCI multi-container Pod merge gate (static binaries + OCI EROFS app & sidecar containers, `[service].headers` with `${ENV}` expansion, one-shot `setup_cmd`, `[workload.http]` ledger & `[workload.webhook]` generic modes, asymmetric response blackhole + concurrent retry storm + live `-ENOSPC` + NBD-Barrier CoW parallel sweep + post-crash reboot retry, sealed `TrialVerdict` returning `exit 3 INCONCLUSIVE` on `MisconfiguredDataMount` or unmet preconditions, explicit TCG partial-coverage note, redacted `verdict.json` + `trace.jsonl`, post-stop `sqlite_integrity_check`, 150k-sector `.cow.json` cap, and `replay_http_service_seed_with_sidecars` enforcing KVM↔TCG parity across both barrier and live-network phases).
- `engine.rs` & `shrink.rs` — Bounded parallel KVM pool, deferred post-`TargetReady` barrier recording (`set_barrier_recording` / zero-copy `take_barriers`), `TrialVerdict` wiring across trials/sweeps/search/replay, UCB1 search, campaigns, strict replay, and `ddmin` shrinker preserving both violation kinds and missing-key subset.

## Hard Invariants
- Never modify `SCHEMA_VERSION = 2` field semantics silently; preserve `v1..=v2` read compatibility and record breaking changes in `_shared/change-impact.md`.
- Dedup cache keys include `(disk_sha, acked_op_count, in_flight_op, bootstrap_completed)`.
- Nested recovery sweeps filter out ext4 `mount()` barriers (`<= rec_mount_end_epoch`) by default.
- Zero leaked `/tmp/nemesis-*` directories on any error path.
