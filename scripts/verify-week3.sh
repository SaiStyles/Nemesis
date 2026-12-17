#!/usr/bin/env bash
# Week-3 End-to-End Institutional Verification Gate
# Verifies all 6 Week-3 engineering pillars + zero leaked QEMU processes or /tmp/nemesis-* dirs.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

NEMESIS="$ROOT/target/release/nemesis"
WORK="$(mktemp -d /tmp/verify-w3-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

echo "=== Gate 1/6: Workspace clippy (-D warnings), unit tests, and release build ==="
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nemesis

echo "=== Gate 2/6: Reproducible guest double-build + DuckDB #27837 replay + SQLite 4KiB parallel 0-FP sweep ==="
./scripts/build-guest.sh >/dev/null
SHA_A="$(sha256sum .nemesis-cache/guest/initramfs.cpio .nemesis-cache/guest/base-ext4-32m.img .nemesis-cache/guest/tools-duckdb.img)"
./scripts/build-guest.sh >/dev/null
SHA_B="$(sha256sum .nemesis-cache/guest/initramfs.cpio .nemesis-cache/guest/base-ext4-32m.img .nemesis-cache/guest/tools-duckdb.img)"
if [ "$SHA_A" != "$SHA_B" ]; then
  echo "FAIL: guest assets are not byte-reproducible!"
  exit 1
fi
echo "[OK] Guest assets byte-reproducible across consecutive builds."

"$NEMESIS" replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk
"$NEMESIS" sweep --target sqlite-wal-full --bootstrap-durable --ops 10 --checkpoint-every 3 \
  --torn-4k --nested-crash --branches-per-barrier 3 --jobs 6 --out-dir "$WORK/sqlite_neg"

echo "=== Gate 3/6: Reproducible nemesis pack double-build + Week-3 reproducer exact-disk replays ==="
"$NEMESIS" pack examples/ai-pr-ledger-gate/pack --out "$WORK/pack_a.img" --size-mb 8
"$NEMESIS" pack examples/ai-pr-ledger-gate/pack --out "$WORK/pack_b.img" --size-mb 8
PA="$(sha256sum "$WORK/pack_a.img" | awk '{print $1}')"
PB="$(sha256sum "$WORK/pack_b.img" | awk '{print $1}')"
if [ "$PA" != "$PB" ]; then
  echo "FAIL: nemesis pack is not byte-reproducible ($PA != $PB)"
  exit 1
fi
echo "[OK] nemesis pack byte-reproducible (sha256=$PA)."

for s in \
  docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed \
  docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed \
  docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed; do
  # Only replay pack-based seeds if their local pack image is present in runs/week3/packs/.
  IMG="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["target"]["tools_img"])' "$s")"
  if [ -f "$IMG" ]; then
    "$NEMESIS" replay "$s" --exact-disk
  else
    echo "[SKIP] $s (optional local pack $IMG not present)"
  fi
done

echo "=== Gate 4/6: UCB1 Guided Search (nemesis search) finds DuckDB #27837 in <15 boots + SQLite 0 FP ==="
set +e
"$NEMESIS" search --target duckdb-wal-standard --ops 8 --checkpoint-every 2 --torn-4k \
  --budget 15 --stop-on-fail --out-dir "$WORK/ucb1_duckdb"
UCB_RC=$?
set -e
if [ "$UCB_RC" -ne 2 ]; then
  echo "FAIL: UCB1 search expected exit 2 on DuckDB v2.0.1, got $UCB_RC"
  exit 1
fi
test -f "$WORK/ucb1_duckdb/bug.seed"
SEED_SZ="$(wc -c < "$WORK/ucb1_duckdb/bug.seed")"
if [ "$SEED_SZ" -ge 5120 ]; then
  echo "FAIL: UCB1 bug.seed exceeds 5 KB ($SEED_SZ bytes)"
  exit 1
fi
"$NEMESIS" replay "$WORK/ucb1_duckdb/bug.seed" --exact-disk
"$NEMESIS" search --target sqlite-wal-full --ops 8 --checkpoint-every 3 --torn-4k --budget 8 --out-dir "$WORK/ucb1_sqlite"

echo "=== Gate 5/6: Rootless 3-node KVM L2 virtual switch (nemesis net-smoke) ==="
"$NEMESIS" net-smoke

echo "=== Gate 6/6: AI-PR Payment Ledger Gate under free-CI TCG (--accel tcg) + 0-leak check ==="
set +e
"$NEMESIS" gate examples/ai-pr-ledger-gate/nemesis-buggy.toml --accel tcg --out-dir "$WORK/gate_tcg_buggy"
TCG_BUG_RC=$?
set -e
if [ "$TCG_BUG_RC" -ne 2 ]; then
  echo "FAIL: buggy AI-PR gate under TCG expected exit 2, got $TCG_BUG_RC"
  exit 1
fi
test -f "$WORK/gate_tcg_buggy/bug.seed"
"$NEMESIS" gate examples/ai-pr-ledger-gate/nemesis-fixed.toml --accel tcg --out-dir "$WORK/gate_tcg_fixed"

if pgrep -f qemu-system-x86_64 >/dev/null 2>&1; then
  echo "FAIL: leaked qemu-system-x86_64 process detected!"
  pgrep -af qemu-system-x86_64
  exit 1
fi
LEAKED_TMP="$(find /tmp -maxdepth 1 -name 'nemesis-*' 2>/dev/null | wc -l)"
if [ "$LEAKED_TMP" -ne 0 ]; then
  echo "FAIL: leaked /tmp/nemesis-* directories detected:"
  find /tmp -maxdepth 1 -name 'nemesis-*'
  exit 1
fi

echo "=== ALL 6 WEEK-3 VERIFICATION GATES PASSED (0 LEAKED QEMU / 0 LEAKED /tmp/nemesis-*) ==="
