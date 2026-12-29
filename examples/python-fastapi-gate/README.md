# Python 3.12 + SQLite WAL Webhook PR Gate (Zero SDKs, Zero Docker Inside Nemesis)

Demonstrates Nemesis's 5-minute AI-Agent PR Merge Gate on an unmodified Python 3.12 container (`python:3.12-alpine`) implementing an idempotent webhook endpoint (`POST /v1/webhooks`, `GET /v1/events`, `GET /healthz`). To keep the example 100% self-contained and offline-buildable with zero `pip` installs, `app.py` uses Python 3.12's stdlib `ThreadingHTTPServer` + `sqlite3` while modeling the exact FastAPI/Python webhook persistence pattern.

## Variants
- `app.py` (Fixed): `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRIMARY KEY (event_id)` + `INSERT OR IGNORE`. Passes all power-cut, 4 KiB torn-write, `-ENOSPC`, network blackhole, and post-crash retry checks with **0 false positives**.
- `app_buggy_sync_off.py` (AI PR #1): Sets `PRAGMA synchronous=OFF`. Passes `test-unit.sh` 100%, caught by Nemesis as `LostAcknowledgedWrite` with a `<5 KB` `bug.seed`.
- `app_buggy_mem_idemp.py` (AI PR #2): Tracks idempotency keys in a Python `set()` without a SQLite `UNIQUE` constraint. Passes `test-unit.sh` (including retry dedup!), caught by Nemesis as `IdempotencyViolation` on post-crash webhook redelivery.
- `nemesis-buggy-tmp-mount.toml`: Points `DB_PATH=/tmp/events.db` (ephemeral tmpfs). Caught immediately by Nemesis's **Zero-Write Blindspot Guard** (`MisconfiguredDataMount`).

## Run With Docker (from `examples/python-fastapi-gate/`)
```bash
docker build --platform linux/amd64 -t py-webhook:fixed .
docker save py-webhook:fixed | nemesis --cache-dir ../../.nemesis-cache oci-import --name python-webhook-fixed
nemesis --cache-dir ../../.nemesis-cache gate nemesis-fixed.toml --accel auto
```

## Run 100% Rootless Without Docker (from `examples/python-fastapi-gate/`)
```bash
../../scripts/fetch-oci-tar.py pull --repo library/python --reference 3.12-alpine --out ../../.nemesis-cache/dl/python-3.12-alpine.oci.tar
../../scripts/fetch-oci-tar.py overlay-app --base ../../.nemesis-cache/dl/python-3.12-alpine.oci.tar \
  --file app.py:/app/app.py --workdir /app --volume /app/data --port 8080 \
  --cmd '["python3", "/app/app.py"]' --out ../../.nemesis-cache/dl/python-webhook-fixed.oci.tar
nemesis --cache-dir ../../.nemesis-cache oci-import ../../.nemesis-cache/dl/python-webhook-fixed.oci.tar --name python-webhook-fixed
nemesis --cache-dir ../../.nemesis-cache gate nemesis-fixed.toml --accel auto
```
