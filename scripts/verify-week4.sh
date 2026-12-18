#!/usr/bin/env bash
# Week-4 End-to-End Institutional Verification Gate
# Verifies:
#   1. Locked clippy (-D warnings) across workspace + adapters + ledger-api, all unit tests, release build
#   2. Turso v0.8.4 fsyncgate (0-FP control + live KVM + --exact-disk KVM + TCG) + all committed reproducers
#      + offline --check-history on Valkey native-CAS cluster seed + `nemesis inspect` on all 3 seed kinds
#      + PG18 io_uring & Qdrant on_disk_vectors/io_uring recovery smoke checks
#   3. DX trio: nemesis doctor --binary (ELF64 static-musl pre-flight) + nemesis init --http
#   4. Zero-Adapter HTTP Service Merge Gate (unmodified Rust+redb ledger-api: all 5 unit-test 4/4 PASS,
#      nemesis gate PASS on fixed, EXIT 2 on double-charge/mem-idemp/split-tx/sync-off with <5 KB seeds,
#      TCG gate smoke, HTTP regressions rebinding, tools_sha256 tamper rejection, seed replays)
#   5. Live 3-node rootless KVM clusters:
#      - etcd v3.7.5 (`--preset split-brain --run-pack-verify`, bbolt meta FNV-1a64)
#      - NATS v2.15.4 R=3 (`--preset split-brain --run-pack-verify`, JetStream store scan)
#      - Valkey 9.2.2 Sentinel+WAITAOF (`--cas-pct 20 --preset none --run-pack-verify`, native WATCH/MULTI/EXEC + valkey-check-aof)
#      - Cluster tools_sha256 tamper rejection
#   6. Pack byte-reproducibility on Week-4 pack + 0 leaked QEMU processes / 0 leaked /tmp/nemesis-*
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

NEMESIS="$ROOT/target/release/nemesis"
TMP_BASE="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMP_BASE/verify-w4-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "=== Gate 1/6: Locked clippy (-D warnings) across workspace/adapters/demo, unit tests & release build ==="
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/rust-adapters/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path examples/ai-pr-ledger-gate/http-ledger/ledger-api/Cargo.toml --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bin nemesis

echo "=== Gate 2/6: Turso fsyncgate + all committed reproducers + PG18/Qdrant smoke + inspect (all 3 kinds) ==="
for p in valkey tantivy turso pg18 qdrant etcd-cluster nats-cluster valkey-cluster; do
  if [ ! -f ".nemesis-cache/packs/$p.img" ]; then
    echo "Building missing pinned pack: $p..."
    ./scripts/build-packs.sh "$p"
  fi
done

# Turso fsyncgate negative control (retry_checkpoint_on_err=true, no EIO -> 0 FP PASS)
"$NEMESIS" run \
  --target pack --tools-img .nemesis-cache/packs/turso.img \
  --pack-name turso-fsyncgate-control \
  --pack-config '{"journal_mode":"WAL","synchronous":"FULL","checkpoint_every":2,"checkpoint_mode":"TRUNCATE","retry_checkpoint_on_err":true}' \
  --ops 4 --crash-after 4 --value-bytes 4096 --memory-mb 384 --policy drop-all

# Turso fsyncgate reproducer (live KVM + exact-disk KVM + exact-disk TCG)
"$NEMESIS" replay docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed
"$NEMESIS" replay --exact-disk docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed
"$NEMESIS" replay --exact-disk --accel tcg docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed

# Prior single-node committed reproducers (zero regressions)
"$NEMESIS" replay --exact-disk docs/reproducers/duckdb-v2.0.1-block0-inplace-corruption.seed
"$NEMESIS" replay --exact-disk docs/reproducers/valkey-9.2.2-aof-zero-pad-1148.seed
"$NEMESIS" replay --exact-disk docs/reproducers/tantivy-0.27.0-save-metas-lost-commit-3276.seed
"$NEMESIS" replay --exact-disk docs/reproducers/turso-0.8.4-mvcc-truncate-ckpt-7480.seed

# PG18 io_uring (SeqScan + B-tree IndexScan + PG_LOG check) & Qdrant (on_disk_vectors + io_uring + search + scroll)
"$NEMESIS" run \
  --target pack --tools-img .nemesis-cache/packs/pg18.img \
  --pack-name pg18-iouring-w4 \
  --pack-config '{"io_method":"io_uring","checkpoint_every":2,"bootstrap_durable":true}' \
  --ops 4 --crash-after 4 --value-bytes 512 --memory-mb 384 --policy drop-all
"$NEMESIS" run \
  --target pack --tools-img .nemesis-cache/packs/qdrant.img \
  --pack-name qdrant-vec-w4 \
  --pack-config '{"on_disk_payload":true,"on_disk_vectors":true,"io_uring":true}' \
  --ops 6 --crash-after 6 --value-bytes 256 --memory-mb 384 --policy drop-all

# Offline zero-VM Porcupine history replay on Valkey 9.2.2 native-CAS split-brain cluster seed (<10ms)
LUA_ERRS="$(grep -ci 'eval\|lua' docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.history.jsonl || true)"
if [ "$LUA_ERRS" -ne 0 ]; then
  echo "FAIL: Valkey split-brain history contains $LUA_ERRS Lua/EVAL errors"
  exit 1
fi
set +e
"$NEMESIS" replay --check-history docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed
HIST_RC=$?
set -e
if [ "$HIST_RC" -ne 2 ]; then
  echo "FAIL: expected exit 2 from --check-history on split-brain cluster seed, got $HIST_RC"
  exit 1
fi

# Verify `nemesis inspect` on BugSeed and ClusterSeed (HttpServiceSeed verified in Gate 4)
"$NEMESIS" inspect docs/reproducers/turso-0.8.4-checkpoint-fsyncgate-eio.seed >/dev/null
"$NEMESIS" inspect docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed >/dev/null
echo "[OK] All single-node, PG18/Qdrant, and cluster reproducers + inspect verified."

echo "=== Gate 3/6: DX Trio (nemesis doctor ELF64 pre-flight + nemesis init --http) ==="
LEDGER_BIN="examples/ai-pr-ledger-gate/http-ledger/ledger-api/target/x86_64-unknown-linux-musl/release/ledger-api"
if [ ! -x "$LEDGER_BIN" ]; then
  echo "Building unmodified static musl ledger-api..."
  cargo build --locked --manifest-path examples/ai-pr-ledger-gate/http-ledger/ledger-api/Cargo.toml \
    --release --target x86_64-unknown-linux-musl
fi
"$NEMESIS" doctor --binary "$LEDGER_BIN"
mkdir -p "$WORK/init-test"
(cd "$WORK/init-test" && "$NEMESIS" init --http --name demo-api --binary ./demo-api --port 8080)
test -f "$WORK/init-test/nemesis.toml"
test -f "$WORK/init-test/.github/workflows/nemesis-gate.yml"
echo "[OK] nemesis doctor and nemesis init --http verified."

echo "=== Gate 4/6: Zero-Adapter HTTP Service AI-PR Merge Gate (all 5 modes + TCG + regressions + tamper + inspect) ==="
(cd examples/ai-pr-ledger-gate/http-ledger && ./test-unit.sh)

# Fixed mode MUST pass with 0 FP and produce a valid Markdown PR summary
"$NEMESIS" gate examples/ai-pr-ledger-gate/http-ledger/nemesis-fixed.toml \
  --accel kvm --jobs 2 --out-dir "$WORK/http-fixed" --markdown "$WORK/summary-fixed.md"
test -s "$WORK/summary-fixed.md"

# All 4 AI-PR bugs MUST fail with exit 2 and emit <5 KB reproducible seeds
for mode in double-charge mem-idemp conservation lost-transfer; do
  set +e
  "$NEMESIS" gate "examples/ai-pr-ledger-gate/http-ledger/nemesis-pr-${mode}.toml" \
    --accel kvm --jobs 2 --out-dir "$WORK/http-${mode}" --markdown "$WORK/summary-${mode}.md"
  G_RC=$?
  set -e
  if [ "$G_RC" -ne 2 ]; then
    echo "FAIL: HTTP gate mode=$mode expected exit 2, got $G_RC"
    exit 1
  fi
  test -f "$WORK/http-${mode}/bug.seed"
  SEED_SZ="$(wc -c < "$WORK/http-${mode}/bug.seed")"
  if [ "$SEED_SZ" -ge 5120 ]; then
    echo "FAIL: bug.seed for $mode exceeds 5 KB ($SEED_SZ bytes)"
    exit 1
  fi
  test -s "$WORK/summary-${mode}.md"
done

# Inspect HttpServiceSeed (3rd seed kind!)
"$NEMESIS" inspect "$WORK/http-conservation/bug.seed" >/dev/null

# Verify 1-command replay on both network-race (live) and disk-crash (--exact-disk) HTTP seeds
"$NEMESIS" replay "$WORK/http-double-charge/bug.seed"
"$NEMESIS" replay --exact-disk "$WORK/http-conservation/bug.seed"
"$NEMESIS" replay --exact-disk "$WORK/http-mem-idemp/bug.seed"
"$NEMESIS" replay --exact-disk "$WORK/http-lost-transfer/bug.seed"

# Verify strict tools_sha256 tamper rejection on HttpServiceSeed
cp "$WORK/http-conservation/bug.seed" "$WORK/http-tampered.seed"
cp "$WORK/http-conservation/bug.seed.cow.json" "$WORK/bug.seed.cow.json"
sed -i 's/"tools_sha256": "[0-9a-f]*"/"tools_sha256": "0000000000000000000000000000000000000000000000000000000000000000"/' "$WORK/http-tampered.seed"
set +e
"$NEMESIS" replay --exact-disk "$WORK/http-tampered.seed" >/dev/null 2>&1
HTTP_TAMPER_RC=$?
set -e
if [ "$HTTP_TAMPER_RC" -eq 0 ]; then
  echo "FAIL: tampered HttpServiceSeed tools_sha256 was not rejected!"
  exit 1
fi

# Verify [service] HTTP regressions rebinding (buggy PR fails exit 2 with Markdown; fixed PR passes exit 0)
mkdir -p "$WORK/http-reg"
cp "$LEDGER_BIN" "$WORK/http-reg/ledger-api"
cp "$WORK/http-lost-transfer/bug.seed" "$WORK/http-reg/lost.seed"
cp "$WORK/http-lost-transfer/bug.seed.cow.json" "$WORK/http-reg/bug.seed.cow.json"
cat > "$WORK/http-reg/reg-buggy.toml" <<'EOF'
regressions = ["lost.seed"]

[service]
name = "payment-ledger-reg-buggy"
binary = "ledger-api"
args = ["--addr", "0.0.0.0:8080", "--db", "/mnt/data/ledger.redb", "--bug", "sync-off"]
port = 8080
health = "GET /healthz"
memory_mb = 256

[workload]
ops = 4
accounts = ["acct_alice", "acct_bob"]
initial_balance = 10000

[workload.http]
seed = "POST /v1/accounts"
transfer = "POST /v1/transfers"
transfer_body = '{"from":"{{from}}","to":"{{to}}","amount":{{amount}}}'
idempotency_header = "Idempotency-Key"
balances = "GET /v1/accounts"
transfer_lookup = "GET /v1/transfers/{{idempotency_key}}"

[faults]
power_cut = true
network_chaos = false
torn_4k = true
branches_per_barrier = 1
EOF

cat > "$WORK/http-reg/reg-fixed.toml" <<'EOF'
regressions = ["lost.seed"]

[service]
name = "payment-ledger-reg-fixed"
binary = "ledger-api"
args = ["--addr", "0.0.0.0:8080", "--db", "/mnt/data/ledger.redb", "--bug", "none"]
port = 8080
health = "GET /healthz"
memory_mb = 256

[workload]
ops = 4
accounts = ["acct_alice", "acct_bob"]
initial_balance = 10000

[workload.http]
seed = "POST /v1/accounts"
transfer = "POST /v1/transfers"
transfer_body = '{"from":"{{from}}","to":"{{to}}","amount":{{amount}}}'
idempotency_header = "Idempotency-Key"
balances = "GET /v1/accounts"
transfer_lookup = "GET /v1/transfers/{{idempotency_key}}"

[faults]
power_cut = true
network_chaos = false
torn_4k = true
branches_per_barrier = 1
EOF

set +e
"$NEMESIS" gate "$WORK/http-reg/reg-buggy.toml" --accel kvm --jobs 1 --out-dir "$WORK/http-reg/out-buggy" --markdown "$WORK/http-reg/buggy.md"
HREG_BUG_RC=$?
set -e
if [ "$HREG_BUG_RC" -ne 2 ]; then
  echo "FAIL: HTTP regression check on buggy PR expected exit 2, got $HREG_BUG_RC"
  exit 1
fi
test -s "$WORK/http-reg/buggy.md"
"$NEMESIS" gate "$WORK/http-reg/reg-fixed.toml" --accel kvm --jobs 1 --out-dir "$WORK/http-reg/out-fixed"

# Verify [service] HTTP gate under --accel tcg (GitHub Actions free-CI compatibility!)
cat > "$WORK/http-reg/tcg-buggy.toml" <<'EOF'
[service]
name = "payment-ledger-tcg-sync-off"
binary = "ledger-api"
args = ["--addr", "0.0.0.0:8080", "--db", "/mnt/data/ledger.redb", "--bug", "sync-off"]
port = 8080
health = "GET /healthz"
memory_mb = 256

[workload]
ops = 2
accounts = ["acct_alice", "acct_bob"]
initial_balance = 10000

[workload.http]
seed = "POST /v1/accounts"
transfer = "POST /v1/transfers"
transfer_body = '{"from":"{{from}}","to":"{{to}}","amount":{{amount}}}'
idempotency_header = "Idempotency-Key"
balances = "GET /v1/accounts"
transfer_lookup = "GET /v1/transfers/{{idempotency_key}}"

[faults]
power_cut = true
network_chaos = false
torn_4k = false
branches_per_barrier = 1
EOF

set +e
"$NEMESIS" gate "$WORK/http-reg/tcg-buggy.toml" --accel tcg --jobs 1 --out-dir "$WORK/http-reg/out-tcg"
HTCG_RC=$?
set -e
if [ "$HTCG_RC" -ne 2 ]; then
  echo "FAIL: HTTP gate under --accel tcg expected exit 2 on sync-off, got $HTCG_RC"
  exit 1
fi
echo "[OK] All 5 HTTP Payment Ledger modes, replays, tamper check, regressions & TCG gate verified."

echo "=== Gate 5/6: Live 3-Node KVM Clusters (etcd/NATS split-brain + Valkey native-CAS + tamper check) ==="
"$NEMESIS" cluster \
  --tools-img .nemesis-cache/packs/etcd-cluster.img \
  --data-disk-img .nemesis-cache/guest/base-ext4-256m.img \
  --name etcd-v3.7.5-w4-sb \
  --server-memory-mb 256 --settle-ms 2800 \
  --ops 24 --clients 3 --keys 2 --write-pct 45 --cas-pct 20 \
  --preset split-brain --run-pack-verify

"$NEMESIS" cluster \
  --tools-img .nemesis-cache/packs/nats-cluster.img \
  --name nats-v2.15.4-w4-sb \
  --server-memory-mb 192 --settle-ms 2500 \
  --ops 24 --clients 3 --keys 2 --write-pct 45 --cas-pct 20 \
  --preset split-brain --run-pack-verify

"$NEMESIS" cluster \
  --tools-img .nemesis-cache/packs/valkey-cluster.img \
  --name valkey-9.2.2-w4-cas \
  --server-memory-mb 192 --settle-ms 2500 \
  --ops 24 --clients 3 --keys 2 --write-pct 45 --cas-pct 20 \
  --preset none --run-pack-verify

# Verify strict tools_sha256 tamper rejection on ClusterSeed
cp docs/reproducers/valkey-9.2.2-sentinel-split-brain-stale-read.seed "$WORK/cluster-tampered.seed"
sed -i 's/"tools_sha256": "[0-9a-f]*"/"tools_sha256": "0000000000000000000000000000000000000000000000000000000000000000"/' "$WORK/cluster-tampered.seed"
set +e
"$NEMESIS" replay "$WORK/cluster-tampered.seed" >/dev/null 2>&1
CL_TAMPER_RC=$?
set -e
if [ "$CL_TAMPER_RC" -eq 0 ]; then
  echo "FAIL: tampered ClusterSeed tools_sha256 was not rejected!"
  exit 1
fi
echo "[OK] All three 3-node live KVM clusters + tamper rejection verified."

echo "=== Gate 6/6: Week-4 pack byte-reproducibility + 0 leaked QEMU / tmp check ==="
./scripts/build-packs.sh valkey-cluster >/dev/null
P1="$(sha256sum .nemesis-cache/packs/valkey-cluster.img | awk '{print $1}')"
sleep 1
./scripts/build-packs.sh valkey-cluster >/dev/null
P2="$(sha256sum .nemesis-cache/packs/valkey-cluster.img | awk '{print $1}')"
if [ "$P1" != "$P2" ]; then
  echo "FAIL: valkey-cluster.img is not byte-reproducible ($P1 != $P2)"
  exit 1
fi
echo "[OK] valkey-cluster.img byte-reproducible across builds (sha256=$P1)."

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

echo "=== ALL 6 WEEK-4 VERIFICATION GATES PASSED (0 LEAKED QEMU / 0 LEAKED $TMP_BASE/nemesis-*) ==="
