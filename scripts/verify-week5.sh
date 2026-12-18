#!/usr/bin/env bash
# Week-5 End-to-End Institutional Verification Gate (Cold-Cache & Cross-Distro Safe)
# Verifies:
#   1. Locked clippy (-D warnings) across workspace + rust-adapters + tantivy/turso adapters + ledger-api,
#      unit tests, release nemesis build, fresh rebuild of all 5 Week-5 packs (+ pinned Go), and go vet
#   2. True guest-side -ENOSPC (FillDisk / ReleaseDisk) 0-FP control on sqlite-wal-full
#   3. 1:1 0-FP negative controls across all 5 Week-5 targets (Qdrant v1.20.4, Prometheus TSDB v3.17.0,
#      Garage v2.6.0, Meilisearch v1.60.2, Weaviate v1.41.3)
#   4. 1-command replay of all 5 Week-5 zero-day seeds (live KVM for Garage/Meilisearch/Weaviate when
#      /dev/kvm is RW, --exact-disk KVM/auto for all 5, --exact-disk --accel tcg smoke, `nemesis inspect`
#      on all 5, strict <5 KB seed check, and explicit tools_sha256 tamper error verification)
#   5. Cross-umask (022 vs 077) pack byte-reproducibility on Week-5 packs + POSIX 0-leaked QEMU/tmp check
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export GOMAXPROCS="${GOMAXPROCS:-2}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT/.nemesis-cache}"
NEMESIS="$ROOT/target/release/nemesis"
TMP_BASE="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMP_BASE/verify-w5-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

HAS_KVM=0
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  HAS_KVM=1
fi

echo "=== Gate 1/5: Locked clippy (-D warnings), unit tests, release build, fresh Week-5 packs & go vet ==="
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/rust-adapters/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/tantivy-adapter/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/turso-adapter/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path examples/ai-pr-ledger-gate/http-ledger/ledger-api/Cargo.toml --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bin nemesis

# Always rebuild all 5 Week-5 packs cleanly (also installs/verifies pinned Go before `go vet`).
NEMESIS_CACHE_DIR="$CACHE_DIR" ./scripts/build-packs.sh qdrant prometheus-tsdb garage meilisearch weaviate
(
  cd "$ROOT/targets/prometheus-tsdb-adapter"
  PATH="$CACHE_DIR/go/bin:$PATH" \
  GOPATH="$CACHE_DIR/gopath" \
  GOCACHE="$CACHE_DIR/gocache" \
  GOTOOLCHAIN=local \
  GOFLAGS="-mod=readonly" \
    go vet ./...
)

echo "=== Gate 2/5: Protocol v7 FillDisk/ReleaseDisk true -ENOSPC 0-FP control (SQLite 3.54.1) ==="
"$NEMESIS" --cache-dir "$CACHE_DIR" run \
  --target sqlite-wal-full \
  --bootstrap-durable \
  --ops 6 --crash-after 6 --value-bytes 512 --policy drop-all \
  --fill-disk-after-op 2 --fill-disk-leave-bytes 4096 --release-disk-before-crash

echo "=== Gate 3/5: 1:1 0-FP Negative Controls across all 5 Week-5 Targets ==="
# 3a. Qdrant v1.20.4 negative control (exact 1:1 config, 32 KiB value_bytes & KeepAllUnflushed matching bug seed, ZERO EIO)
"$NEMESIS" --cache-dir "$CACHE_DIR" run --target pack --tools-img "$CACHE_DIR/packs/qdrant.img" \
  --pack-name qdrant-w5-ctrl \
  --pack-config '{"wal_capacity_mb":1,"indexing_threshold":100000,"flush_interval_sec":5,"on_disk_payload":true,"payload_index":true,"retry_on_err":true}' \
  --memory-mb 384 --ops 4 --value-bytes 32768 --crash-after 4 --policy keep-all --seed 42

# 3b. Prometheus TSDB v3.17.0 negative control (ZERO EIO, Head.Truncate + clean db.Close)
"$NEMESIS" --cache-dir "$CACHE_DIR" run --target pack --tools-img "$CACHE_DIR/packs/prometheus-tsdb.img" \
  --pack-name prom-w5-ctrl \
  --pack-config '{"wal_segment_size":32768,"checkpoint_after_op":5,"checkpoint_mint":100,"close_after_checkpoint":true}' \
  --memory-mb 256 --ops 5 --value-bytes 40960 --crash-after 5 --policy keep-all --seed 42

# 3c. Garage v2.6.0 negative control (ZERO ENOSPC, layout v2 tags, metadata_fsync=true, data_fsync=true)
"$NEMESIS" --cache-dir "$CACHE_DIR" run --target pack --tools-img "$CACHE_DIR/packs/garage.img" \
  --pack-name garage-w5-ctrl \
  --pack-config '{"db_engine":"lmdb","metadata_fsync":true,"data_fsync":true,"layout_update_at_op":5,"layout_v2_tag_bytes":5000,"sync_after_bootstrap":true,"graceful_close_after_op":5}' \
  --memory-mb 256 --ops 5 --value-bytes 256 --crash-after 5 --policy keep-all --seed 42

# 3d. Meilisearch v1.60.2 negative control (ZERO EIO, compaction + op #4 + clean shutdown)
"$NEMESIS" --cache-dir "$CACHE_DIR" run --target pack --tools-img "$CACHE_DIR/packs/meilisearch.img" \
  --pack-name meili-w5-ctrl \
  --pack-config '{"compact_after_op":3,"compact_tasks_after_op":0,"graceful_close_after_op":4,"sync_before_compact":true,"continue_after_compact_err":true,"sync_on_graceful_close":true}' \
  --memory-mb 384 --ops 4 --value-bytes 256 --crash-after 4 --policy keep-all --seed 42

# 3e. Weaviate v1.41.3 negative control (ZERO EIO, Raft snapshot + clean shutdown)
"$NEMESIS" --cache-dir "$CACHE_DIR" run --target pack --tools-img "$CACHE_DIR/packs/weaviate.img" \
  --pack-name weaviate-w5-ctrl \
  --pack-config '{"snapshot_interval_sec":2,"snapshot_threshold":4,"trailing_logs":1,"wait_snapshot_after_op":0,"wait_snapshot_ms":0,"sleep_before_op":5,"sleep_before_op_ms":3000,"graceful_close_after_op":5,"sync_on_graceful_close":true}' \
  --memory-mb 512 --ops 5 --value-bytes 256 --crash-after 5 --policy keep-all --seed 42

echo "=== Gate 4/5: All 5 Week-5 Zero-Day Seed Replays, <5 KB Check, Inspect & Tamper Rejection ==="
W5_SEEDS=(
  docs/reproducers/qdrant-1.20.4-wal-flush-offset-eio.seed
  docs/reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed
  docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed
  docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed
  docs/reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed
)
for s in "${W5_SEEDS[@]}"; do
  SZ="$(wc -c < "$s")"
  if [ "$SZ" -ge 5120 ]; then
    echo "FAIL: $s exceeds 5 KB ($SZ bytes)"
    exit 1
  fi
  "$NEMESIS" --cache-dir "$CACHE_DIR" inspect "$s" >/dev/null
  if [[ "$HAS_KVM" -eq 1 ]]; then
    "$NEMESIS" --cache-dir "$CACHE_DIR" replay --exact-disk "$s"
  else
    "$NEMESIS" --cache-dir "$CACHE_DIR" replay --exact-disk --accel tcg "$s"
  fi
done

if [[ "$HAS_KVM" -eq 1 ]]; then
  # Live end-to-end KVM replays on the 3 100%-live-deterministic Week-5 zero-days
  "$NEMESIS" --cache-dir "$CACHE_DIR" replay docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed
  "$NEMESIS" --cache-dir "$CACHE_DIR" replay docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed
  "$NEMESIS" --cache-dir "$CACHE_DIR" replay docs/reproducers/weaviate-1.41.3-raft-snapshot-defer-close-eio.seed

  # Explicit TCG exact-disk determinism smoke on KVM hosts (GitHub Actions free-CI compatibility)
  "$NEMESIS" --cache-dir "$CACHE_DIR" replay --exact-disk --accel tcg docs/reproducers/prometheus-3.17.0-tsdb-checkpoint-fsync-eio.seed
  "$NEMESIS" --cache-dir "$CACHE_DIR" replay --exact-disk --accel tcg docs/reproducers/meilisearch-1.60.2-compact-persist-before-fsync-eio.seed
fi

# Strict tools_sha256 tamper rejection (asserting both mutation and explicit SHA-256 mismatch error!)
cp docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed "$WORK/tampered.seed"
cp docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed.cow.json "$WORK/garage-2.6.0-persister-otrunc-enospc.seed.cow.json"
sed -i 's/"tools_sha256": "[0-9a-f]*"/"tools_sha256": "0000000000000000000000000000000000000000000000000000000000000000"/' "$WORK/tampered.seed"
if cmp -s docs/reproducers/garage-2.6.0-persister-otrunc-enospc.seed "$WORK/tampered.seed"; then
  echo "FAIL: tamper test sed did not modify tools_sha256!"
  exit 1
fi
set +e
TAMPER_OUT="$("$NEMESIS" --cache-dir "$CACHE_DIR" replay --exact-disk "$WORK/tampered.seed" 2>&1)"
TAMPER_RC=$?
set -e
if [ "$TAMPER_RC" -eq 0 ] || ! printf '%s' "$TAMPER_OUT" | grep -qi 'SHA-256 mismatch'; then
  echo "FAIL: tampered Week-5 seed did not fail with SHA-256 mismatch (rc=$TAMPER_RC): $TAMPER_OUT"
  exit 1
fi
echo "[OK] All 5 Week-5 zero-day seeds, live/exact-disk/TCG replays, inspect & tamper rejection verified."

echo "=== Gate 5/5: Cross-umask (022 vs 077) pack byte-reproducibility + POSIX 0-leaked QEMU / tmp check ==="
for pkg in prometheus-tsdb garage; do
  (umask 022 && NEMESIS_CACHE_DIR="$CACHE_DIR" ./scripts/build-packs.sh "$pkg" >/dev/null)
  P1="$(sha256sum "$CACHE_DIR/packs/$pkg.img" | awk '{print $1}')"
  sleep 1
  (umask 077 && NEMESIS_CACHE_DIR="$CACHE_DIR" ./scripts/build-packs.sh "$pkg" >/dev/null)
  P2="$(sha256sum "$CACHE_DIR/packs/$pkg.img" | awk '{print $1}')"
  if [ "$P1" != "$P2" ]; then
    echo "FAIL: $pkg.img is not byte-reproducible across umasks 022 vs 077 ($P1 != $P2)"
    exit 1
  fi
  echo "[OK] $pkg.img byte-reproducible across umasks 022 & 077 (sha256=$P1)."
done

MY_UID="$(id -u)"
LEAKED_QEMU="$(ps -eo uid=,args= | awk -v u="$MY_UID" '$1 == u && $0 ~ /[q]emu-system-x86_64.*nemesis-/' || true)"
if [[ -n "$LEAKED_QEMU" ]]; then
  echo "FAIL: leaked qemu-system-x86_64 process detected:"
  echo "$LEAKED_QEMU"
  exit 1
fi
LEAKED_TMP="$(find "$TMP_BASE" -maxdepth 1 -user "$MY_UID" -name 'nemesis-*' 2>/dev/null | wc -l)"
if [ "$LEAKED_TMP" -ne 0 ]; then
  echo "FAIL: leaked $TMP_BASE/nemesis-* directories detected:"
  find "$TMP_BASE" -maxdepth 1 -user "$MY_UID" -name 'nemesis-*'
  exit 1
fi

echo "=== ALL 5 WEEK-5 VERIFICATION GATES PASSED (0 LEAKED QEMU / 0 LEAKED $TMP_BASE/nemesis-*) ==="
