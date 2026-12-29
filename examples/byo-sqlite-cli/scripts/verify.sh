#!/bin/sh
set -eu
APP="/mnt/tools/bin/app"
DB="${NEMESIS_DATA:-/mnt/data}/ledger.db"

# 1. Verify SQLite B-tree integrity if the DB file exists.
if [ -f "$DB" ]; then
  ic="$(/usr/bin/sqlite3 "$DB" "PRAGMA integrity_check;")"
  if [ "$ic" != "ok" ]; then
    echo "SQLite integrity_check failed: $ic" >&2
    exit 1
  fi
fi

# 2. Verify every acknowledged receipt from $NEMESIS_RECEIPT survived crash recovery intact
#    (and automatically rejects Nemesis's blank-disk phantom receipt canary!).
while IFS=' ' read -r rid expected || [ -n "${rid:-}" ]; do
  [ -z "$rid" ] && continue
  actual="$("$APP" get "$rid")" || {
    echo "MISSING committed receipt: ${rid}" >&2
    exit 1
  }
  if [ "$actual" != "$expected" ]; then
    echo "MISMATCH for ${rid}: expected '${expected}', got '${actual}'" >&2
    exit 1
  fi
done < "$NEMESIS_RECEIPT"
