# Node.js 22 + Official Postgres 18 Multi-Container Pod Gate

Demonstrates Nemesis running a **multi-container microVM Pod** (100% rootless, zero Docker daemon, zero `sudo`) containing:
- Official upstream `postgres:18-alpine` sidecar (`PGDATA=/var/lib/postgresql/18/docker` auto-bound to NBD ext4, readiness probed inside the container namespace via `pg_isready`)
- Official upstream `node:22-alpine` HTTP webhook service talking to `postgres:5432` over pod localhost (`/etc/hosts`)

## Variants
- `server.mjs` (Fixed): `PRIMARY KEY (event_id)` + `INSERT ... ON CONFLICT (event_id) DO NOTHING`. Passes KVM (`~11s`) and non-KVM `--accel tcg-fast` (`~47s`) with **0 false positives**.
- `server_buggy_mem_idemp.mjs` (Buggy AI PR): In-memory `new Set()` idempotency without a Postgres `UNIQUE` constraint. Caught in `~3.3s` (`IdempotencyViolation`) with a `<5 KB` `bug.seed`, and patch-verified in one command:
  ```bash
  nemesis replay bug.seed --image oci:node-pg-fixed   # exit 0: [FIX VERIFIED]
  ```
