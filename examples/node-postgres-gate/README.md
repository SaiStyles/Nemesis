# Node.js 22 + Official Postgres 18 Multi-Container Pod Gate

Demonstrates Nemesis running a **multi-container microVM Pod** (100% rootless, zero Docker daemon, zero `sudo`) containing:
- Official upstream `postgres:18-alpine` sidecar (`PGDATA=/var/lib/postgresql/18/docker` auto-bound to NBD ext4, readiness probed inside the container namespace via `pg_isready`)
- Official upstream `node:22-alpine` HTTP webhook service talking to `postgres:5432` over pod localhost (`/etc/hosts`)

## Variants
- `server.mjs` (Fixed): `PRIMARY KEY (event_id)` + `INSERT ... ON CONFLICT (event_id) DO NOTHING`. Passes KVM (`~11s`) and non-KVM `--accel tcg-fast` (`~47s`) with **0 false positives**.
- `server_buggy_mem_idemp.mjs` (Buggy AI PR): In-memory `new Set()` idempotency without a Postgres `UNIQUE` constraint. Caught in `~3.3s` (`IdempotencyViolation`) with a `<5 KB` `bug.seed`, and patch-verified in one command:
  ```bash
  nemesis verify-fix bug.seed --config nemesis-buggy-mem-idemp.toml --image oci:node-pg-fixed   # exit 0: [FIX VERIFIED]
  ```

## Run 100% Rootless Without Docker (from `examples/node-postgres-gate/`)
```bash
../../scripts/fetch-oci-tar.py pull --repo library/node --reference 22-alpine --out ../../.nemesis-cache/dl/node-22-alpine.oci.tar
../../scripts/fetch-oci-tar.py pull --repo library/postgres --reference 18-alpine --out ../../.nemesis-cache/dl/postgres-18-alpine.oci.tar
../../scripts/fetch-oci-tar.py overlay-app --base ../../.nemesis-cache/dl/node-22-alpine.oci.tar \
  --file server.mjs:/app/server.mjs --workdir /app --port 8080 \
  --cmd '["node", "/app/server.mjs"]' --out ../../.nemesis-cache/dl/node-pg-fixed.oci.tar
../../scripts/fetch-oci-tar.py overlay-app --base ../../.nemesis-cache/dl/node-22-alpine.oci.tar \
  --file server_buggy_mem_idemp.mjs:/app/server.mjs --workdir /app --port 8080 \
  --cmd '["node", "/app/server.mjs"]' --out ../../.nemesis-cache/dl/node-pg-buggy.oci.tar

nemesis --cache-dir ../../.nemesis-cache oci-import ../../.nemesis-cache/dl/postgres-18-alpine.oci.tar --name postgres18
nemesis --cache-dir ../../.nemesis-cache oci-import ../../.nemesis-cache/dl/node-pg-fixed.oci.tar --name node-pg-fixed
nemesis --cache-dir ../../.nemesis-cache oci-import ../../.nemesis-cache/dl/node-pg-buggy.oci.tar --name node-pg-buggy

nemesis --cache-dir ../../.nemesis-cache gate nemesis-fixed.toml --accel auto
nemesis --cache-dir ../../.nemesis-cache gate nemesis-buggy.toml --accel auto
```
