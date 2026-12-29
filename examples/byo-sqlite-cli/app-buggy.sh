#!/bin/sh
# Buggy SQLite CLI target: initializes schema durably, then turns off fsync (`PRAGMA synchronous=OFF`)
# on writes — passes normal unit tests, loses acknowledged rows on power cut!
set -eu

DB="${NEMESIS_DATA:-/mnt/data}/ledger.db"
SQLITE="/usr/bin/sqlite3"

validate_tok() {
  case "$1" in
    ""|*[!A-Za-z0-9_.-]*)
      echo "invalid token: $1" >&2
      exit 2
      ;;
  esac
}

cmd="${1:-}"
case "$cmd" in
  init)
    mkdir -p "$(dirname "$DB")"
    "$SQLITE" "$DB" "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, val TEXT NOT NULL);" >/dev/null
    ;;
  put)
    validate_tok "${2:-}"
    validate_tok "${3:-}"
    "$SQLITE" "$DB" "PRAGMA synchronous=OFF; INSERT OR REPLACE INTO items (id, val) VALUES ('${2}', '${3}');" >/dev/null
    ;;
  get)
    validate_tok "${2:-}"
    [ -f "$DB" ] || exit 1
    out="$("$SQLITE" "$DB" "SELECT val FROM items WHERE id = '${2}';")"
    [ -n "$out" ] || exit 1
    printf '%s\n' "$out"
    ;;
  *)
    echo "usage: app <init|put <id> <val>|get <id>>" >&2
    exit 2
    ;;
esac
