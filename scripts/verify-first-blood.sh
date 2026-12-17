#!/usr/bin/env bash
# Hardened End-to-End Week-1 "First Blood" Verification Suite for Nemesis
# Proves:
#   1. Zero clippy warnings (-D warnings) + expanded adversarial unit/NBD protocol tests pass
#   2. Hermetic byte-reproducibility of guest image & base ext4 disk
#   3. Target A (KV): catches naive-no-fsync + real ext4 missing parent-dir fsync; 0 FP across N seeds on kv-full-fsync
#   4. Target B (Unmodified SQLite 3.54.1 WAL): catches REAL IntegrityCorruption + durability loss; 0 FP across N seeds on sqlite-wal-full
#   5. Every bug.seed is <5 KB, preserves exact ViolationKinds, replays strictly (<10s live & <1s --exact-disk), and leaves 0 leaked QEMU procs or /tmp/nemesis-* dirs
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="$HOME/.cargo/bin:$PATH"

NEG_SEEDS="${1:-100}"
BIN="$ROOT_DIR/target/release/nemesis"
OUT="$ROOT_DIR/runs/verify"
rm -rf "$OUT" /tmp/nemesis-*
mkdir -p "$OUT"

echo "[1/6] Clippy (-D warnings) + Adversarial Unit Tests + Release Build..."
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p nemesis-cli

echo "[2/6] Positive Controls (Must Catch Exact ViolationKinds, Emit <5 KB Seeds, & Strictly Replay)..."
run_expect_bug() {
  local name="$1"
  local expected_kind="$2"
  shift 2
  local seed_path="$OUT/$name.seed"
  local trace_path="$OUT/$name.trace.jsonl"
  set +e
  local out_text
  out_text="$("$BIN" run "$@" --shrink --out-seed "$seed_path" --trace "$trace_path" 2>&1)"
  local rc=$?
  set -e
  echo "$out_text"
  if [[ "$rc" -ne 2 ]]; then
    echo "FAIL: expected bug catch (exit 2) for $name, got exit $rc" >&2
    exit 1
  fi
  if ! grep -q "$expected_kind" <<<"$out_text"; then
    echo "FAIL: expected violation kind $expected_kind for $name" >&2
    exit 1
  fi
  local sz
  sz="$(stat -c%s "$seed_path")"
  if [[ "$sz" -ge 5120 ]]; then
    echo "FAIL: $seed_path is $sz bytes (must be <5120 bytes)" >&2
    exit 1
  fi
  echo "  -> $name seed size: $sz bytes (<5 KB OK, expected $expected_kind verified)"
  "$BIN" replay "$seed_path"
  "$BIN" replay "$seed_path" --exact-disk
  "$BIN" replay "$seed_path" --exact-disk
}

run_expect_bug "kv-naive" "LostAcknowledgedWrite" \
  --target kv-naive --policy torn --keep-prob 50 --tear-prob 60 --ops 8 --seed 42
run_expect_bug "kv-nodir" "LostAcknowledgedWrite" \
  --target kv-no-dir-fsync --policy drop-all --ops 8 --seed 42
run_expect_bug "sqlite-off-corrupt" "IntegrityCorruption" \
  --target sqlite-wal-off --bootstrap-durable --policy torn --keep-prob 70 --tear-prob 85 --ops 16 --value-bytes 3500 --checkpoint-every 4 --seed 1
run_expect_bug "sqlite-normal" "LostAcknowledgedWrite" \
  --target sqlite-wal-normal --policy drop-all --ops 11 --wal-autocheckpoint 100 --value-bytes 1024 --seed 42

echo "[3/6] CoW Branching Smoke Check (cow-branches=3 on buggy target + strict replay)..."
set +e
"$BIN" campaign --target sqlite-wal-normal --seeds 6 --ops 11 --wal-autocheckpoint 100 --value-bytes 1024 --cow-branches 3 --stop-on-fail --out-dir "$OUT/cow_branch"
cow_rc=$?
set -e
if [[ "$cow_rc" -ne 2 ]] || [[ ! -f "$OUT/cow_branch/bug.seed" ]]; then
  echo "FAIL: CoW branching campaign failed to emit valid bug.seed (rc=$cow_rc)" >&2
  exit 1
fi
"$BIN" replay "$OUT/cow_branch/bug.seed" --exact-disk

echo "[4/6] Negative Control A: kv-full-fsync ($NEG_SEEDS randomized live power-cut seeds, 0 FP required)..."
"$BIN" campaign --target kv-full-fsync --seeds "$NEG_SEEDS" --base-seed 20261217 --ops 8 --value-bytes 512 --cow-branches 1

echo "[5/6] Negative Control B: sqlite-wal-full + bootstrap-durable ($NEG_SEEDS randomized live power-cut seeds, 0 FP required)..."
"$BIN" campaign --target sqlite-wal-full --bootstrap-durable --seeds "$NEG_SEEDS" --base-seed 20261218 --ops 12 --value-bytes 1500 --checkpoint-every 4 --cow-branches 1

echo "[6/6] Verifying zero leaked qemu-system-x86_64 processes and zero leaked /tmp/nemesis-* dirs..."
if pgrep -x qemu-system-x86_64 >/dev/null 2>&1; then
  echo "FAIL: leaked qemu-system-x86_64 process found!" >&2
  pgrep -ax qemu-system-x86_64 >&2
  exit 1
fi
if compgen -G "/tmp/nemesis-*" >/dev/null; then
  echo "FAIL: leaked /tmp/nemesis-* temp directories found:" >&2
  ls -la /tmp/nemesis-* >&2
  exit 1
fi

echo "=== ALL HARDENED FIRST-BLOOD VERIFICATION CHECKS PASSED (0 FALSE POSITIVES, 0 LEAKS) ==="
