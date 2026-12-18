#!/usr/bin/env bash
# Sunny-day unit test suite proving ALL THREE variants (fixed, sync-off, mem-idemp)
# pass standard HTTP + duplicate-retry unit tests 100%, while Nemesis catches both bugs!
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/py-unit-XXXXXX")"
CUR_PID=""
cleanup() {
  if [[ -n "$CUR_PID" ]]; then
    kill "$CUR_PID" 2>/dev/null || true
    wait "$CUR_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

run_unit_suite() {
  local script="$1"
  local label="$2"
  local port="$3"
  local db="$TMP/${label}.db"

  DB_PATH="$db" PORT="$port" python3 "$DIR/$script" &
  CUR_PID=$!

  python3 - "$port" "$label" <<'PY'
import json, sys, time, urllib.request

port = int(sys.argv[1])
label = sys.argv[2]
base = f"http://127.0.0.1:{port}"

for _ in range(50):
    try:
        with urllib.request.urlopen(f"{base}/healthz", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.05)
else:
    raise SystemExit(f"{label}: server did not become healthy")

# 1. Send 3 distinct webhooks
for i in range(1, 4):
    payload = json.dumps({"event_id": f"evt_{i}", "seq": i}).encode()
    req = urllib.request.Request(
        f"{base}/v1/webhooks",
        data=payload,
        headers={"Content-Type": "application/json", "Idempotency-Key": f"evt_{i}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=2) as r:
        assert r.status == 200

# 2. Retry evt_2 twice (sunny-day in-process deduplication check!)
for _ in range(2):
    payload = json.dumps({"event_id": "evt_2", "seq": 2}).encode()
    req = urllib.request.Request(
        f"{base}/v1/webhooks",
        data=payload,
        headers={"Content-Type": "application/json", "Idempotency-Key": "evt_2"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=2) as r:
        assert r.status == 200

# 3. Verify exactly 3 unique events exist
with urllib.request.urlopen(f"{base}/v1/events", timeout=2) as r:
    items = json.loads(r.read().decode())
assert len(items) == 3, f"{label}: expected 3 items, got {items}"
assert [x["event_id"] for x in items] == ["evt_1", "evt_2", "evt_3"]
print(f"[UNIT PASS] {label}: 3/3 writes + in-process duplicate retry deduplicated cleanly")
PY

  kill "$CUR_PID" 2>/dev/null || true
  wait "$CUR_PID" 2>/dev/null || true
  CUR_PID=""
}

run_unit_suite "app.py" "fixed" 18081
run_unit_suite "app_buggy_sync_off.py" "buggy-sync-off" 18082
run_unit_suite "app_buggy_mem_idemp.py" "buggy-mem-idemp" 18083
