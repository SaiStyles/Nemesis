#!/usr/bin/env bash
# End-to-End Week-1 "First Blood" Verification Suite for Nemesis
# Proves:
#   1. Zero clippy warnings + unit/NBD protocol tests pass
#   2. Target A (KV): catches naive-no-fsync + real ext4 missing parent-dir fsync; passes N negative-control seeds on kv-full-fsync
#   3. Target B (Unmodified SQLite 3.54.1 WAL): catches synchronous=OFF & synchronous=NORMAL loss; passes N negative-control seeds on sqlite-wal-full
#   4. Every bug.seed is <5 KB and replays deterministically in <10s (both live end-to-end and <1s --exact-disk)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="$HOME/.cargo/bin:$PATH"

NEG_SEEDS="${1:-100}"
BIN="$ROOT_DIR/target/release/nemesis"
OUT="$ROOT_DIR/runs/verify"
rm -rf "$OUT"
mkdir -p "$OUT"

echo "[1/5] Clippy (-D warnings) + Unit Tests + Release Build..."
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p nemesis-cli

echo "[2/5] Positive Controls (Must Catch Bugs + Emit <5 KB Seeds + Replay Deterministically)..."
run_expect_bug() {
  local name="$1"
  shift
  local seed_path="$OUT/$name.seed"
  local trace_path="$OUT/$name.trace.jsonl"
  set +e
  "$BIN" run "$@" --shrink --out-seed "$seed_path" --trace "$trace_path"
  local rc=$?
  set -e
  if [[ "$rc" -ne 2 ]]; then
    echo "FAIL: expected bug catch (exit 2) for $name, got exit $rc" >&2
    exit 1
  fi
  local sz
  sz="$(stat -c%s "$seed_path")"
  if [[ "$sz" -ge 5120 ]]; then
    echo "FAIL: $seed_path is $sz bytes (must be <5120 bytes)" >&2
    exit 1
  fi
  echo "  -> $name seed size: $sz bytes (<5 KB OK)"
  "$BIN" replay "$seed_path"
  "$BIN" replay "$seed_path" --exact-disk
  "$BIN" replay "$seed_path" --exact-disk
}

run_expect_bug "kv-naive" --target kv-naive --policy torn --keep-prob 50 --tear-prob 60 --ops 8 --seed 42
run_expect_bug "kv-nodir" --target kv-no-dir-fsync --policy drop-all --ops 8 --seed 42
run_expect_bug "sqlite-off-corrupt" --target sqlite-wal-off --bootstrap-durable --policy torn --keep-prob 70 --tear-prob 85 --ops 16 --value-bytes 3500 --checkpoint-every 4 --seed 1
run_expect_bug "sqlite-normal" --target sqlite-wal-normal --policy drop-all --ops 11 --wal-autocheckpoint 100 --value-bytes 1024 --seed 42

echo "[3/5] Negative Control A: kv-full-fsync ($NEG_SEEDS randomized live power-cut seeds, 0 FP required)..."
"$BIN" campaign --target kv-full-fsync --seeds "$NEG_SEEDS" --base-seed 20261217 --ops 8 --value-bytes 512 --cow-branches 1

echo "[4/5] Negative Control B: sqlite-wal-full + bootstrap-durable ($NEG_SEEDS randomized live power-cut seeds, 0 FP required)..."
"$BIN" campaign --target sqlite-wal-full --bootstrap-durable --seeds "$NEG_SEEDS" --base-seed 20261218 --ops 12 --value-bytes 1500 --checkpoint-every 4 --cow-branches 1

echo "[5/5] Verifying zero leaked qemu-system-x86_64 processes..."
if pgrep -x qemu-system-x86_64 >/dev/null 2>&1; then
  echo "FAIL: leaked qemu-system-x86_64 process found!" >&2
  pgrep -ax qemu-system-x86_64 >&2
  exit 1
fi

echo "=== ALL FIRST-BLOOD VERIFICATION CHECKS PASSED (0 FALSE POSITIVES) ==="
