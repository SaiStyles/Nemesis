# Oneshot SQLite CLI Crash-Consistency Example (`[service] oneshot = true` + `[workload.byo]`)

Demonstrates crash-testing a non-HTTP CLI / embedded SQLite tool with zero build step and zero Docker. The guest microVM already bundles `/usr/bin/sqlite3`, so both scripts run directly out of the box.

## Files
- `app-buggy.sh` — creates the table durably, then turns `PRAGMA synchronous=OFF` on `put`. Passes normal tests; loses acknowledged rows on power cut.
- `app-fixed.sh` — keeps `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL` on every `put`.
- `scripts/workload.sh` — inserts 4 rows and emits `NEMESIS_MARKER` + `NEMESIS_RECEIPT` lines.
- `scripts/verify.sh` — checks `PRAGMA integrity_check` and reads back every committed receipt from `$NEMESIS_RECEIPT`.

## Run It (from repo root)
```bash
# 1. Catch the missing-fsync bug (exits 2, writes <5 KB bug.seed + exact-disk patch)
nemesis gate examples/byo-sqlite-cli/nemesis-buggy.toml --out-dir /var/tmp/sqlite-cli-out --accel auto

# 2. Inspect clean-vs-crashed disk diff
nemesis diff /var/tmp/sqlite-cli-out/bug.seed

# 3. Deterministic <1s replay
nemesis replay /var/tmp/sqlite-cli-out/bug.seed --exact-disk

# 4. Prove the fix across the full anchored causal window (exits 0)
nemesis verify-fix /var/tmp/sqlite-cli-out/bug.seed \
  --config examples/byo-sqlite-cli/nemesis-buggy.toml \
  --binary examples/byo-sqlite-cli/app-fixed.sh

# 5. Confirm full fixed gate passes with 0 false positives (exits 0)
nemesis gate examples/byo-sqlite-cli/nemesis-fixed.toml --accel auto
```
