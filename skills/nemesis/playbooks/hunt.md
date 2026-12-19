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

If baseline `power_cut + torn_4k` on `ext4` passes, expand fault coverage systematically (use CLI flags like `--fs xfs` directly, or test fault toggles in `nemesis.toml` and only commit those that prove valuable for CI):

1. **Filesystem matrix (`ext4` vs `xfs`):**
   - Run `nemesis gate nemesis.toml --fs xfs --accel auto --out-dir "$RUN_DIR-xfs" --check-out "$RUN_DIR-xfs/check.md"` (no temp config copy needed — `config_sha256` stays locked to `nemesis.toml` while `bug.seed` records `fs_type = "xfs"`).
   - XFS enforces strict delayed-allocation / zeroing semantics and surfaces bugs masked by `ext4` `data=ordered` metadata commits — AND resolves `ext4` uninit-extent kernel advisories cleanly.
2. **Mid-operation block `EIO` (`disk_eio = true`):**
   - Target checkpoint, compaction, WAL flush, or rename paths via `eio_at_marker = "<marker_id>"` (defaults to `byo_op:0` when `min_receipts <= 1`, else `byo_op:1`).
   - High-yield bug class: swallowed `fsync()`/`Close()` `EIO` returning `Ok(nil)` and deleting source WAL segments or promoting zero-filled files.
3. **Disk full (`enospc = true`):**
   - Exposes partial temp files persisted over live state, uncleaned locks, or panic loops on restart when `/mnt/data` hits 0 free blocks.
4. **External side-effect & stream chaos (`[[service.mocks]]`):**
   - Configure `commit_before_fault = true` with `fault = "drop_after_bytes:12"` (payments/webhooks) or `fault = "sse_drop_after_chunk:1"` (LLM streams), plus `dedup_by_effect_id = true`.
   - Catches `ExternalSideEffectDivergence`: **Orphan** (external committed, DB rolled back on crash), **Duplicate** (retry without idempotency key double-charged), **Phantom** (DB claims effect external never saw).
5. **Multi-barrier / compaction workloads:**
   - Ensure `workload_cmd` triggers the engine's actual flush/checkpoint/compaction/snapshot boundaries (not just tiny in-memory appends).

## Step 3 — Verify Reproducibility & Kernel Attribution Before Claiming a Bug

Whenever `nemesis gate` exits `2` and saves `$RUN_DIR/*.seed`:

1. **Confirm bit-identical replay (`<2s`):**
   ```bash
   nemesis replay "$RUN_DIR/<seed>.seed" --exact-disk
   ```
   Must exit `2` with the exact same violation kind.
2. **Confirm live replay (not a one-off flake):**
   ```bash
   nemesis replay "$RUN_DIR/<seed>.seed"
   ```
3. **Check FIEMAP kernel attribution in `check.md` / `verdict.json`:**
   - If Nemesis emits an `ext4-uninit-guard` advisory (e.g., Row 1: `ext4` `FIEMAP_EXTENT_UNWRITTEN` / data-blocks-dropped on torn preallocation), re-run with `nemesis gate nemesis.toml --fs xfs` to separate an `ext4`-specific behavior from a filesystem-independent application bug.
   - Load `_shared/patterns/ext4-uninit-guard.md` whenever FIEMAP flags unwritten extents.
4. **Inspect the causal NBD barrier & map to code:**
   ```bash
   nemesis inspect "$RUN_DIR/<seed>.seed"
   ```
   Cross-reference the failing `barrier_idx`, `op_marker`, `violation_kind`, and `sync_sites` from `nemesis scan --dir . --json`.

## Step 4 — Classify via Pattern Index

Open `_shared/patterns/INDEX.md` and load **at most 2** matching bug-class cards to confirm the root cause before moving to `playbooks/repair.md` (or filing a minimal upstream reproducer).
