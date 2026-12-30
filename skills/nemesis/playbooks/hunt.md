# Playbook: Hunt Real Crash-Consistency Bugs (`hunt.md`)

**Goal:** Systematically expose real durability, corruption, `EIO`/`ENOSPC`, or external side-effect divergence bugs with a minimized, `<5 KB` reproducible `bug.seed`.

## Step 1 — Run the Baseline Gate into `.nemesis-cache/runs/`

Never leave scratch artifacts in tracked directories:

```bash
RUN_DIR=".nemesis-cache/runs/$(git rev-parse --short HEAD)-hunt"
mkdir -p "$RUN_DIR"
nemesis gate nemesis.toml --accel auto --out-dir "$RUN_DIR" --check-out "$RUN_DIR/check.md"
```

Read ONLY `$RUN_DIR/check.md` first (`<= 6144 B`):
- Line 1: `pass` | `fail: violation: <Kind> ...` | `fail: inconclusive: <Reason>` | `fail: harness_error: ...`
- Line 2: `seed_sha256: <hex>` (when a `bug.seed` was emitted)

## Step 2 — Escalate Fault Matrix (When Baseline Passes)

If baseline `power_cut + torn_4k` on `ext4` passes, expand fault coverage systematically using **CLI override flags** (`--fs xfs`, `--disk-eio`, `--enospc`, `--enospc-release-before-crash`) so `nemesis.toml` stays untouched and `config_sha256` matches seamlessly during `nemesis verify-fix --config nemesis.toml`:

1. **Filesystem matrix (`ext4` vs `xfs`):**
   - Run `nemesis gate nemesis.toml --fs xfs --accel auto --out-dir "$RUN_DIR-xfs" --check-out "$RUN_DIR-xfs/check.md"` (no temp config copy needed — `config_sha256` stays locked to `nemesis.toml` while `bug.seed` records `fs_type = "xfs"`).
   - XFS enforces strict delayed-allocation / zeroing semantics and surfaces bugs masked by `ext4` `data=ordered` metadata commits — AND resolves `ext4` uninit-extent kernel advisories cleanly.
2. **Mid-operation block `EIO` (`--disk-eio` or `[faults] disk_eio = true`):**
   - Run `nemesis gate nemesis.toml --disk-eio --accel auto --out-dir "$RUN_DIR-eio" --check-out "$RUN_DIR-eio/check.md"` (or set `eio_at_marker = "<marker_id>"` in `nemesis.toml`).
   - High-yield bug class: swallowed `fsync()`/`Close()` `EIO` returning `Ok(nil)` and deleting source WAL segments or promoting zero-filled files.
   - **Tip for `workload.sh`:** When an app correctly returns an error on `EIO`, catch the non-zero exit in `workload.sh` and emit `NEMESIS_AMBIGUOUS <id> <payload>` instead of letting `set -eu` abort before reaching `min_receipts`!
3. **Disk full (`--enospc` or `[faults] enospc = true`):**
   - By default, `--enospc` fills `/mnt/data` mid-workload and **keeps it full during recovery** (tests whether reads/startup survive a full disk). Pass `--enospc-release-before-crash` (or `enospc_release_before_crash = true`) to free space before reboot so you isolate pure **crash-consistency corruption** (partial/0-byte files overwriting live state) from read-path full-disk errors.
4. **External side-effect & stream chaos (`[[service.mocks]]`):**
   - Configure `commit_before_fault = true` with `fault = "drop_after_bytes:12"` (payments/webhooks) or `fault = "sse_drop_after_chunk:1"` (LLM streams), plus `dedup_by_effect_id = true`.
   - Catches `ExternalSideEffectDivergence`: **Orphan** (external committed, DB rolled back on crash), **Duplicate** (retry without idempotency key double-charged), **Phantom** (DB claims effect external never saw).
5. **Live non-`fsync` chaos, Depth-1 CoW multiverse hunt, eBPF coverage & properties:**
   - Probe clock/scheduler/OOM/slow-disk bugs directly via CLI overrides (keeping `config_sha256` locked):
     `nemesis gate nemesis.toml --clock-step -30000 --cpu-freeze-ms 250 --cpu-throttle-pct 25 --mem-pressure-pct 80 --slow-disk-ms 60 --report-out "$RUN_DIR/report.html"`
   - Add `--oom-kill` (and optionally set `oom_headroom_mb = 4` under `[faults]` in `nemesis.toml`) to test Linux cgroup v2 OOMKill + automatic restart recovery on persistent `/mnt/data`.
   - Run an adaptive coverage-guided Depth-1 CoW multiverse sweep directly against any `[service]` config:
     `nemesis hunt --config nemesis.toml --branches 9 --jobs 4 --out "$RUN_DIR-hunt"` (emits `multiverse.json`, `properties.json`, `verdict.json`, `check.md`, and offline interactive `hunt.html`).
   - Emit zero-dep property assertions (`always` / `always_or_unreachable` / `sometimes` / `reachable` / `unreachable`) to `$NEMESIS_ASSERTIONS_FILE` via `sdk/{rust,go,python,ts,c}/` — evaluated across both Boot-1 and Boot-2 crash-recovery VMs.
6. **Adversarial, target-specific workloads (go beyond toy loops):**
   - Once the smoke onboarding workload passes, design workloads that actually stress the repo's real state transitions: compaction/checkpoint/snapshot triggers, deletes & tombstones, schema migrations, cold bootstrap, concurrent retries, `[workload.fuzz]` concurrent ETag CAS, or multi-step transactions.
7. **Guided search & multi-node distributed clusters (full engine access):**
   - For deep fault discovery on pack/DB targets, escalate to `nemesis search` (multi-modal Cost-Aware UCB1 combining FIEMAP-guided CoW amnesia, causal live `WriteEio`/`FlushEio`/`ReadEio`, and `ENOSPC`) or `nemesis sweep` (exhaustive parallel barrier sweep).
   - For replicated/consensus systems (Raft, gossip, leader election, distributed queues), define declarative multi-node topologies with `[cluster]` + `[[cluster.nodes]]` + `[workload.byo]` or `[workload.fuzz]` (`nemesis gate cluster.toml`, `nemesis hunt --config cluster.toml --branches 8`), or run lower-level `nemesis cluster --nodes 3 --preset partition-and-cut|split-brain|asym-partition|power-cut-leader|fsyncgate-eio|clock-skew|gc-pause-leader|vm-pause-leader|slow-disk-leader|gray-link-quorum|oom-node|tcp-rst-storm` to hunt linearizability violations via Porcupine (`nemesis replay <cluster.seed> --check-history`).

## Step 3 — Verify Reproducibility & Kernel Attribution Before Claiming a Bug

Whenever `nemesis gate` exits `2` and saves `$RUN_DIR/*.seed`:

1. **Confirm bit-identical replay (`<2s`):**
   ```bash
   nemesis replay "$RUN_DIR/<seed>.seed" --exact-disk
   ```
   Must print `[REPRODUCED]` (exit `0`) with `kinds_match=true`.
2. **Confirm live replay (not a one-off flake):**
   ```bash
   nemesis replay "$RUN_DIR/<seed>.seed"
   ```
   Must also print `[REPRODUCED]` (exit `0`) with `kinds_match=true`.
3. **Check FIEMAP kernel attribution in `check.md` / `verdict.json`:**
   - If Nemesis emits an `ext4-uninit-guard` advisory (e.g., Row 1: `ext4` `FIEMAP_EXTENT_UNWRITTEN` / data-blocks-dropped on torn preallocation), re-run with `nemesis gate nemesis.toml --fs xfs` to separate an `ext4`-specific behavior from a filesystem-independent application bug.
   - Load `_shared/patterns/ext4-uninit-guard.md` whenever FIEMAP flags unwritten extents.
4. **Inspect the causal NBD barrier, forensic disk diff & map to code:**
   ```bash
   nemesis diff "$RUN_DIR/<seed>.seed"
   nemesis inspect "$RUN_DIR/<seed>.seed" --trace
   ```
   Cross-reference the missing/corrupt files, dirty NBD sectors, failing `barrier_idx`, `op_marker`, `violation_kind`, and `sync_sites` from `nemesis scan --dir . --json`.

## Step 4 — Classify via Pattern Compass (or First Principles)

Open `_shared/patterns/INDEX.md` and load only the matching bug-class cards if a known class fits. These cards are a compass, not a closed list — if evidence points to a novel bug class (consensus, lockfiles, protocol framing, concurrency), diagnose directly from `nemesis inspect`, kernel/VFS semantics, and source code before moving to `playbooks/repair.md` (or filing a minimal upstream reproducer).
