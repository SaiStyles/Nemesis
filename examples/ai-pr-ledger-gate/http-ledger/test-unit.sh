#!/usr/bin/env bash
# Sunny-day unit test suite for `ledger-api`.
# Proves ALL 4 buggy AI-generated PR modes pass standard happy-path & graceful-restart tests 100%!
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$DIR/ledger-api/target/x86_64-unknown-linux-musl/release/ledger-api"
WORK="$(mktemp -d /tmp/ledger-unit-XXXXXX)"
PID=""
cleanup() {
  if [ -n "$PID" ]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

for mode in none double-charge mem-idemp split-tx sync-off; do
  DB="$WORK/$mode.redb"
  PORT=18901
  "$BIN" --addr "127.0.0.1:$PORT" --db "$DB" --bug "$mode" >/dev/null 2>&1 &
  PID=$!
  for _ in $(seq 1 40); do
    curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null && break
    sleep 0.05
  done
  curl -sf -X POST "http://127.0.0.1:$PORT/v1/accounts" -d '{"id":"alice","balance":1000}' >/dev/null
  curl -sf -X POST "http://127.0.0.1:$PORT/v1/accounts" -d '{"id":"bob","balance":1000}' >/dev/null
  curl -sf -X POST "http://127.0.0.1:$PORT/v1/transfers" -H "Idempotency-Key: k1" -d '{"from":"alice","to":"bob","amount":250}' >/dev/null
  # Test 2: Sequential duplicate Idempotency-Key retry (realistic unit test — passes even TOCTOU & RAM cache!)
  curl -sf -X POST "http://127.0.0.1:$PORT/v1/transfers" -H "Idempotency-Key: k1" -d '{"from":"alice","to":"bob","amount":250}' >/dev/null
  BALS="$(curl -sf "http://127.0.0.1:$PORT/v1/accounts")"
  echo "$BALS" | grep -q '"alice":750'
  echo "$BALS" | grep -q '"bob":1250'
  curl -sf -X POST "http://127.0.0.1:$PORT/shutdown" >/dev/null
  wait "$PID" 2>/dev/null || true; PID=""

  # Graceful restart preserves page cache & cleanly closed DB -> even sync-off passes!
  "$BIN" --addr "127.0.0.1:$PORT" --db "$DB" --bug "$mode" >/dev/null 2>&1 &
  PID=$!
  for _ in $(seq 1 40); do
    curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null && break
    sleep 0.05
  done
  BALS2="$(curl -sf "http://127.0.0.1:$PORT/v1/accounts")"
  echo "$BALS2" | grep -q '"alice":750'
  echo "$BALS2" | grep -q '"bob":1250'
  curl -sf -X POST "http://127.0.0.1:$PORT/shutdown" >/dev/null
  wait "$PID" 2>/dev/null || true; PID=""
  echo "  [UNIT PASS] --bug $mode (happy-path + sequential dup retry + graceful restart: 4/4 passed)"
done
echo "ALL 5 MODES PASSED SUNNY-DAY UNIT TESTS (4/4 each — proving unit tests are blind to all 4 bugs!)"
