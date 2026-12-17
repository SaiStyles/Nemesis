#!/usr/bin/env bash
# Week-3 End-to-End Institutional Verification Gate
# Verifies all 6 Week-3 engineering pillars + Week-3 audit regression gates
# + zero leaked QEMU processes or nemesis-* temp dirs.
# Set NEMESIS_SKIP_PACK_REPLAYS=1 only if skipping external pack builds (valkey/tantivy/turso).
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

NEMESIS="$ROOT/target/release/nemesis"
TMP_BASE="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMP_BASE/verify-w3-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "=== Gate 1/6: Workspace clippy (-D warnings), unit tests, and release build ==="
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nemesis

echo "=== Gate 2/6: Reproducible guest double-build, DuckDB 4KiB replay (KVM+TCG), SQLite 0-FP & live EIO, kv-naive --no-writeback ==="
./scripts/build-guest.sh >/dev/null
SHA_A="$(sha256sum .nemesis-cache/guest/initramfs.cpio .nemesis-cache/guest/base-ext4-32m.img .nemesis-cache/guest/tools-duckdb.img)"
sleep 1
./scripts/build-guest.sh >/dev/null
SHA_B="$(sha256sum .nemesis-cache/guest/initramfs.cpio .nemesis-cache/guest/base-ext4-32m.img .nemesis-cache/guest/tools-duckdb.img)"
if [ "$SHA_A" != "$SHA_B" ]; then
  echo "FAIL: guest assets are not byte-reproducible!"
  exit 1
fi
echo "[OK] Guest assets byte-reproducible across consecutive builds."

"$NEMESIS" replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk
"$NEMESIS" replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed
"$NEMESIS" replay docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed --exact-disk --accel tcg

"$NEMESIS" sweep --target sqlite-wal-full --bootstrap-durable --ops 10 --checkpoint-every 3 \
  --torn-4k --nested-crash --branches-per-barrier 3 --jobs 6 --out-dir "$WORK/sqlite_neg"

# Live NBD EIO 0-FP checks (ext4 s_error_count delta handling)
"$NEMESIS" run --target sqlite-wal-full --bootstrap-durable --ops 6 --fail-write-at 4 --io-error eio --seed 42
"$NEMESIS" run --target sqlite-wal-full --bootstrap-durable --ops 6 --fail-write-at 12 --io-error eio --seed 42
echo "[OK] Live NBD EIO injection passed 0-FP on sqlite-wal-full."

# Zero-flush --no-writeback targets must evaluate the post-workload cut (never silent 0/0 PASS)
set +e
"$NEMESIS" sweep --target kv-naive --ops 4 --no-writeback --branches-per-barrier 1 --stop-on-fail --out-dir "$WORK/kv_nowb_sweep"
KV_SWEEP_RC=$?
"$NEMESIS" search --target kv-naive --ops 4 --no-writeback --budget 4 --stop-on-fail --out-dir "$WORK/kv_nowb_search"
KV_SEARCH_RC=$?
set -e
if [ "$KV_SWEEP_RC" -ne 2 ] || [ "$KV_SEARCH_RC" -ne 2 ]; then
  echo "FAIL: kv-naive --no-writeback expected exit 2 for sweep ($KV_SWEEP_RC) and search ($KV_SEARCH_RC)"
  exit 1
fi
echo "[OK] kv-naive --no-writeback caught deterministically in both sweep and search."

echo "=== Gate 3/6: Cross-umask nemesis pack determinism, Week-3 reproducers & tools_sha256 validation ==="
(umask 0002 && "$NEMESIS" pack examples/ai-pr-ledger-gate/pack --out "$WORK/pack_a.img" --size-mb 8)
sleep 1
(umask 0022 && "$NEMESIS" pack examples/ai-pr-ledger-gate/pack --out "$WORK/pack_b.img" --size-mb 8)
PA="$(sha256sum "$WORK/pack_a.img" | awk '{print $1}')"
PB="$(sha256sum "$WORK/pack_b.img" | awk '{print $1}')"
if [ "$PA" != "$PB" ]; then
  echo "FAIL: nemesis pack is not byte-reproducible across umasks ($PA != $PB)"
  exit 1
fi
echo "[OK] nemesis pack byte-reproducible across umasks & timestamps (sha256=$PA)."

if [ "${NEMESIS_SKIP_PACK_REPLAYS:-0}" = "1" ]; then
  echo "[SKIP] Pack reproducer replays skipped via NEMESIS_SKIP_PACK_REPLAYS=1"
else
  for p in valkey tantivy turso; do
    if [ ! -f ".nemesis-cache/packs/$p.img" ]; then
      echo "Building missing pinned pack: $p..."
      ./scripts/build-packs.sh "$p"
    fi
  done
  "$NEMESIS" replay docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed --exact-disk
  "$NEMESIS" replay docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed --exact-disk
  "$NEMESIS" replay docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed
  "$NEMESIS" replay docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed --exact-disk
  "$NEMESIS" replay docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed

  # Verify strict tools_sha256 tamper rejection (pure POSIX sed, no python3 dependency)
  cp docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed "$WORK/tampered.seed"
  cp docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed.cow.json "$WORK/turso-0.8.4-mvcc-truncate-ckpt-7480.seed.cow.json"
  sed -i 's/"tools_sha256": "[0-9a-f]*"/"tools_sha256": "0000000000000000000000000000000000000000000000000000000000000000"/' "$WORK/tampered.seed"
  set +e
  "$NEMESIS" replay "$WORK/tampered.seed" --exact-disk >/dev/null 2>&1
  TAMPER_RC=$?
  set -e
  if [ "$TAMPER_RC" -eq 0 ]; then
    echo "FAIL: tampered tools_sha256 was not rejected!"
    exit 1
  fi
  echo "[OK] Tampered tools_sha256 strictly rejected (exit=$TAMPER_RC)."
fi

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

echo "=== Gate 6/6: AI-PR Payment Ledger Gate (TCG + regression rebinding) + 0-leak check ==="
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

# Verify nemesis gate regression rebinding against PR pack (buggy must fail with exit 2; fixed must pass with exit 0)
cat > "$WORK/gate-reg-buggy.toml" <<EOF
regressions = ["$WORK/gate_tcg_buggy/bug.seed"]

[target]
name = "ledger-reg-buggy"
pack_dir = "$ROOT/examples/ai-pr-ledger-gate/pack"
adapter = "bin/nemesis-adapter"
config_json = '{"synchronous":"OFF"}'
mix_deletes = false
memory_mb = 256
size_mb = 8

[workload]
ops = 4
value_bytes = 256
workload_seed = 1
trigger_writeback = true

[sweep]
base_seed = 4000
branches_per_barrier = 1
torn_4k = true
nested_crash = false
EOF

cat > "$WORK/gate-reg-fixed.toml" <<EOF
regressions = ["$WORK/gate_tcg_buggy/bug.seed"]

[target]
name = "ledger-reg-fixed"
pack_dir = "$ROOT/examples/ai-pr-ledger-gate/pack"
adapter = "bin/nemesis-adapter"
config_json = '{"synchronous":"FULL"}'
mix_deletes = false
memory_mb = 256
size_mb = 8

[workload]
ops = 4
value_bytes = 256
workload_seed = 1
trigger_writeback = true

[sweep]
base_seed = 4000
branches_per_barrier = 1
torn_4k = true
nested_crash = false
EOF

set +e
"$NEMESIS" gate "$WORK/gate-reg-buggy.toml" --accel kvm --out-dir "$WORK/gate_reg_buggy_out"
REG_BUG_RC=$?
set -e
if [ "$REG_BUG_RC" -ne 2 ]; then
  echo "FAIL: gate regression check on buggy PR expected exit 2, got $REG_BUG_RC"
  exit 1
fi
"$NEMESIS" gate "$WORK/gate-reg-fixed.toml" --accel kvm --out-dir "$WORK/gate_reg_fixed_out"
echo "[OK] nemesis gate regression rebinding verified (buggy=exit 2, fixed=exit 0)."

if pgrep -u "$UID" -f 'qemu-system-x86_64.*nemesis-' >/dev/null 2>&1; then
  echo "FAIL: leaked qemu-system-x86_64 process detected!"
  pgrep -u "$UID" -af 'qemu-system-x86_64.*nemesis-'
  exit 1
fi
LEAKED_TMP="$(find "$TMP_BASE" -maxdepth 1 -name 'nemesis-*' 2>/dev/null | wc -l)"
if [ "$LEAKED_TMP" -ne 0 ]; then
  echo "FAIL: leaked $TMP_BASE/nemesis-* directories detected:"
  find "$TMP_BASE" -maxdepth 1 -name 'nemesis-*'
  exit 1
fi

echo "=== ALL 6 WEEK-3 VERIFICATION GATES PASSED (0 LEAKED QEMU / 0 LEAKED $TMP_BASE/nemesis-*) ==="
