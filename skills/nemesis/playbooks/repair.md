# Playbook: Root-Cause Repair & Anti-Cheat Proof (`repair.md`)

**Goal:** Fix the underlying durability or side-effect root cause in the target codebase and prove the fix with a hash-locked `nemesis verify-fix` (`exit 0`, `pass` in `check.md`).

## Step 1 — Lock Your Baseline Evidence

Record the failing seed path and its exact SHA-256 from `check.md` line 2 (`seed_sha256: <hex>`) and inspect `verdict.json` / `nemesis inspect` for the full failure details:

```bash
SEED_PATH=".nemesis-cache/runs/<run>/<bug>.seed"
SEED_SHA="$(sha256sum "$SEED_PATH" | awk '{print $1}')"
nemesis inspect "$SEED_PATH"
```

Read the failure signature:
- `ViolationKind` (`VerifyCmdFailed`, `ExternalSideEffectDivergence`, `LostAcknowledgedWrite`, `CorruptedWriteValue`, `RecoveryHealthViolation`, etc.)
- `crash.policy`, `barrier_idx`, `marker_id`, `io_fault`, and any FIEMAP attribution note.
- Open `_shared/patterns/INDEX.md` as a compass (load only the matching pattern cards if a known class fits; if the failure is outside the index, diagnose directly from source code, `nemesis inspect`, and first principles).

## Step 2 — Root-Cause Engineering Rules (Zero Band-Aids)

1. **Fix the mechanism, never the symptom:**
   - Missing durability -> sync file data (`fsync`/`fdatasync`), rename atomically, and `fsync` the parent directory FD.
   - Swallowed `EIO` -> propagate errors from `write`/`fsync`/`Close`, abort promotion/truncation, and poison or reopen before accepting further writes (`fsyncgate-errseq-poison.md`).
   - Torn multi-page overwrite -> WAL/shadow-copy + checksums + atomic root switch, never unguarded in-place overwrite.
   - External side-effect divergence -> persist durable outbox/intent BEFORE external call, attach deterministic `Idempotency-Key` / `effect_id`, and reconcile pending intents on recovery before retrying.
2. **NEVER tamper with the test harness:**
   - Do NOT edit `nemesis.toml` or `.nemesis/scripts/*` during repair (`verify-fix` fails closed with `CONFIG_HASH_MISMATCH` / `BYO_SCRIPTS_HASH_MISMATCH`, exit `1`).
   - Do NOT add sleeps, retries-without-idempotency, or silent error-swallowing to hide crashes.

## Step 3 — Rebuild & Run Hash-Locked `nemesis verify-fix`

Rebuild the target binary or OCI image, then run `verify-fix` against the original `bug.seed`:

```bash
RUN_DIR=".nemesis-cache/runs/$(git rev-parse --short HEAD)-verify"
mkdir -p "$RUN_DIR"

# For binary targets:
nemesis verify-fix "$SEED_PATH" \
  --config nemesis.toml \
  --expect-seed-sha256 "$SEED_SHA" \
  --binary ./path/to/fixed-binary \
  --out-dir "$RUN_DIR" \
  --check-out "$RUN_DIR/check.md"

# For multi-binary `pack_dir` targets (stage fixed binaries into a new directory):
# nemesis verify-fix "$SEED_PATH" --config nemesis.toml --expect-seed-sha256 "$SEED_SHA" \
#   --pack-dir .nemesis-pack-fixed --out-dir "$RUN_DIR" --check-out "$RUN_DIR/check.md"

# For OCI container targets:
# nemesis verify-fix "$SEED_PATH" --config nemesis.toml --expect-seed-sha256 "$SEED_SHA" \
#   --image .nemesis-app-fixed.tar --out-dir "$RUN_DIR" --check-out "$RUN_DIR/check.md"
```

**Why `--exact-disk` is forbidden here:** `--exact-disk` replays the old buggy binary's crashed bytes and cannot test a write-path fix. `verify-fix` re-runs live Boot-1 with your patched binary, checks 100% of the anchored causal barrier window (zero subsampling), re-runs the **4-Part Anti-Tautology Canary**, and verifies the full remaining barrier sweep.

## Step 4 — Verify `pass` & Run Full Gate Regression

1. Confirm `verify-fix` exited `0` AND line 1 of `$RUN_DIR/check.md` is literally `pass`.
   - If `exit 2`: inspect the newly caught barrier/violation, refine the root fix, and re-run.
   - If `exit 3`: fix coverage/canary regression (never ignore `Inconclusive`).
   - If `exit 1`: fix hash/config/artifact mismatch without bypassing locks.
2. Stage your fixed build back into the path configured in `nemesis.toml` (e.g., overwrite the binary/pack_dir/image), then run a full fresh `nemesis gate nemesis.toml --accel auto --check-out "$RUN_DIR/gate-check.md"` — and `nemesis gate nemesis.toml --fs xfs --accel auto --check-out "$RUN_DIR/gate-xfs-check.md"` — to confirm zero regressions on fresh `ext4` and `xfs` barriers.
3. If you caught the bug during `onboard` and haven't tested error-path durability yet, loop back to `playbooks/hunt.md` Step 2 to test `--disk-eio` and `--enospc` (verifying temp-file cleanup and abort-before-rename on failed writes/syncs).
4. Only after `verify-fix` exits `0`, consult `_shared/learning-loop.md` to decide whether a generalizable pattern lesson belongs in `_shared/patterns/`.
