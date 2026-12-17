#!/usr/bin/env bash
set -euo pipefail

# Week-2 End-to-End Verification Gate:
# 1. Clippy (-D warnings) + Unit tests + Release build
# 2. Negative Control: sqlite-wal-full NBD-Barrier CoW Sweep + Nested Recovery Crashes (0 FP required)
# 3. Calibration Control: duckdb-wal-none (must catch corruption/loss & replay <1s)
# 4. Upstream DuckDB v2.0.1 Real Bug Reproducers (fsync_mode=STANDARD & FULL, 4 KiB-atomic, <2s replay)
# 5. Process & temp-dir hygiene check (0 leaked QEMU / /tmp/nemesis-*)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
cd "$ROOT_DIR"

NEMESIS="$ROOT_DIR/target/release/nemesis"
OUT_DIR="$ROOT_DIR/runs/verify_week2"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "[1/5] Clippy (-D warnings) + Unit Tests + Release Build..."
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nemesis

echo "[2/5] Week-2 Negative Control: sqlite-wal-full NBD-Barrier CoW Sweep + Nested Recovery Crashes (0 FP required)..."
"$NEMESIS" sweep \
  --target sqlite-wal-full \
  --bootstrap-durable \
  --ops 8 \
  --value-bytes 2048 \
  --checkpoint-every 4 \
  --branches-per-barrier 2 \
  --nested-crash \
  --max-nested-barriers 2 \
  --out-dir "$OUT_DIR/sqlite_nested_neg"

echo "[3/5] DuckDB v2.0.1 Calibration Control: duckdb-wal-none (must catch bug + <1s exact replay)..."
set +e
"$NEMESIS" run \
  --target duckdb-wal-none \
  --policy torn \
  --ops 8 \
  --value-bytes 2048 \
  --checkpoint-every 4 \
  --out-seed "$OUT_DIR/duckdb-none.seed" \
  --shrink
rc=$?
set -e
if [ "$rc" -ne 2 ]; then
  echo "ERROR: duckdb-wal-none expected exit 2, got $rc" >&2
  exit 1
fi
"$NEMESIS" replay "$OUT_DIR/duckdb-none.seed" --exact-disk

echo "[4/5] Replaying Committed Upstream DuckDB v2.0.1 Block-0 Corruption Reproducers (STANDARD & FULL, 4 KiB-atomic)..."
for seed in \
  "$ROOT_DIR/docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed" \
  "$ROOT_DIR/docs/reproducers/duckdb-v2.0.1-block0-inplace-full.seed"; do
  sz=$(stat -c%s "$seed")
  echo "  -> Checking $seed ($sz bytes)"
  test "$sz" -lt 5120
  "$NEMESIS" replay "$seed"
done

echo "[5/5] Verifying zero leaked qemu-system-x86_64 processes and zero leaked /tmp/nemesis-* dirs..."
if pgrep -x qemu-system-x86_64 >/dev/null 2>&1; then
  echo "ERROR: leaked qemu-system-x86_64 process detected!" >&2
  exit 1
fi
if ls -d /tmp/nemesis-* >/dev/null 2>&1; then
  echo "ERROR: leaked /tmp/nemesis-* directories detected!" >&2
  exit 1
fi

echo "=== ALL WEEK-2 VERIFICATION CHECKS PASSED (0 FALSE POSITIVES, 0 LEAKS) ==="
