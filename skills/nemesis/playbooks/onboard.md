# Playbook: Onboard Any Stateful Repo (`onboard.md`)

**Goal:** Go from an unfamiliar stateful repo to a working, canary-verified `nemesis.toml` + `.nemesis/scripts/{workload,verify}.sh` in `<5 min`, with zero target-repo clutter.

## Step 1 — Run the Static Scanner (Do NOT Grep the Whole Repo First)

```bash
# If guest/OCI cache lives in another workspace, export NEMESIS_CACHE_DIR=/path/to/.nemesis-cache first.
nemesis doctor
nemesis scan . --json          # or: nemesis scan --dir . --json
```

Read the `<2 KB` JSON manifest:
- `containers`: existing `Dockerfile*`, `expose` ports, `volumes`, `cmd`.
- `compose_services`: backing DBs/queues (e.g., Postgres, Redis) that belong in `[[service.sidecars]]`.
- `entrypoints` / `migrations` / `api_files` / `storage_signals` / `sync_sites`: start with these files first; follow imports deeper into the repo whenever the `<= 2 KB` scan omits custom startup, config, or persistence modules.
- `external_hints`: env var *names* (never values) indicating payment/LLM/webhook APIs that should be modeled with `[[service.mocks]]`.

## Step 2 — Choose Execution Topology

| Target Kind | `[service]` Config | Notes |
|---|---|---|
| Existing `Dockerfile` / dynamic runtime (Python, Node, JVM, Ruby, multi-file) | `image = ".nemesis-app.tar"` (or `"docker://<ref>"`) + `data_mounts = ["..."]` | Build with `docker build --platform linux/amd64 -t <tag>:nemesis . && docker save <tag>:nemesis -o .nemesis-app.tar`, pipe into `nemesis oci-import - --name <tag>` (`image = "oci:<tag>"`), or pull any public `linux/amd64` image rootlessly via `nemesis oci-import --pull <ref>` / `image = "docker://<ref>"`. |
| Static Linux `x86_64` musl/CGO=0 single binary | `binary = "./path/to/bin"` + `args = [...]` | Verify static ELF via `nemesis doctor --binary ./path/to/bin` (zero glibc `PT_INTERP`). For Rust crates with C deps (`ring`, `zstd-sys`) on glibc hosts, pass `CC_x86_64_unknown_linux_musl=gcc`. |
| Multi-binary static pack (e.g., daemon + CLI client) | `pack_dir = ".nemesis-pack"` + `program = "bin/<daemon>"` | Stage static binaries under `.nemesis-pack/bin/`; guest mounts them at `/mnt/tools/bin/<name>`. |
| Non-HTTP daemon (Unix socket / gRPC / queue) | Omit `port` and `health`; set `ready_cmd` to probe the socket/CLI | Put ephemeral sockets & PID files in `/tmp` (writable RAM tmpfs, never `/mnt/data` or non-existent subdirs) and keep durable state under `/mnt/data`. |
| Non-HTTP CLI, embedded DB, queue worker, batch job | Add `oneshot = true`, omit `port` and `health` | For OCI containers, Nemesis runs PID-1 `idle_init` so `workload_cmd` / `verify_cmd` exec into the live container namespace with `$NEMESIS_DATA=/mnt/data`. |
| App needs Postgres/Redis/etc. | Add `[[service.sidecars]]` + `setup_cmd` (migrations) | Sidecars share localhost inside the microVM pod; `setup_cmd` runs once before the post-setup snapshot. |

> **Guest Environment & Toolset:** Always use **`[service]` + `[workload.byo]`** for any app, daemon, container, or CLI (`[target]` is only for legacy built-in KV packs). Inside the default guest VM (`exec_in = "guest"`), `HOME=/` (set `HOME=/tmp` or an explicit data-dir env var if your app ignores `/`), `/tmp` is writable RAM tmpfs, `/mnt/data` is the crash-tested `ext4`/`XFS` disk, and `/mnt/tools` is read-only packed binaries/scripts. Built-in guest utilities: **`nemesis-http`** (curl-compatible HTTP/1.1 client supporting `-X`, `-H`, `-d`, `--data-binary @file`, `-T`, `-o`, `-f`, `-sS`, `-w '%{http_code}'`), POSIX `/bin/sh`, BusyBox (`wget`, `nc`, `awk`, `grep`, `sed`, `cmp`, `sha256sum`, `dd`), and `sqlite3` (note: `curl` is NOT installed in the minimal guest — use `nemesis-http`!).

## Step 3 — Scaffold & Write `[workload.byo]` Scripts

Start from `nemesis init --name <target>` (or `--container` / `--binary ./app`), then write `.nemesis/scripts/workload.sh` and `.nemesis/scripts/verify.sh` (chmod `+x`). Keep scripts POSIX `/bin/sh` or statically available inside the chosen `exec_in` (`"auto"`, `"guest"`, or `"<container>"`).

### Workload Protocol (`workload_cmd` stdout)

```sh
#!/bin/sh
set -eu
# For HTTP targets: http://${NEMESIS_TARGET_HOST}:${NEMESIS_TARGET_PORT}
# For oneshot targets: store state under "${NEMESIS_DATA}"
# For mocks: use "${NEMESIS_MOCK_<NAME>_URL}"
for i in 1 2 3 4; do
  # Use NEMESIS_MARKER_SYNC for fast embedded/local DBs so host NBD stamps before the write.
  printf 'NEMESIS_MARKER_SYNC op_%s\n' "$i"
  read -r _ack  # host writes "OK\n" to stdin once NBD barrier marker is armed

  # Perform one durable write / mutation that MUST survive a sudden power cut:
  # ... e.g. nemesis-http -fsS -X PUT "http://${NEMESIS_TARGET_HOST}:${NEMESIS_TARGET_PORT}/k$i" -d "v$i"
  #     OR /mnt/tools/bin/app put "$NEMESIS_DATA/db" "k$i" "v$i" ...

  # Emit receipt ONLY AFTER the target acknowledges the write as committed:
  printf 'NEMESIS_RECEIPT k%s v%s\n' "$i" "$i"
done
```

- Emit `NEMESIS_AMBIGUOUS <id> <payload>` instead of `NEMESIS_RECEIPT` if a request timed out or returned a network drop where commit status is genuinely unknown.
- Keep `workload_cmd` deterministic (fixed IDs/payloads, no wall-clock randomness) and write real state (at least `min_nbd_writes >= 1`; `nemesis init` starts at `min_receipts = 1`, raise to `>= 3` once multi-op writes are wired).
- For external APIs/LLMs, add `[[service.mocks]]` (see `_shared/mocks/{stripe,openai-sse,anthropic-sse}.toml` or `preset = "stripe" | "openai-sse" | "anthropic-sse"`) and emit committed DB-side effect IDs from `verify_cmd` into `$NEMESIS_EFFECTS_OUT` as `{"committed_effects":[{"mock":"<name>","effect_id":"<id>"}]}` (missing output fails closed as `EFFECTS_OUT_MISSING`).

### Verifier Contract (`verify_cmd`)

`verify_cmd` runs inside a **fresh recovery VM** after crash (and during anti-tautology canaries) with `$NEMESIS_RECEIPT` (`0o444` RAM tmpfs file) containing every `id payload` committed before the crash cut:

- **0-receipt early barriers:** Nemesis also cuts at barriers *before* op #1's receipt is emitted (`$NEMESIS_RECEIPT` is empty, `0` lines). Still open/read `$NEMESIS_RECEIPT` and exit `0` if the service/DB boots cleanly without corruption — never hard-fail on an empty receipt list!
- **In-flight overwrites (`k1: v1 -> v2`):** If your workload overwrites an existing key, a crash between durable `rename` and emitting the `v2` receipt leaves valid complete `v2` on disk while `$NEMESIS_RECEIPT` still holds `v1` (and `$NEMESIS_AMBIGUOUS` holds in-flight ops). For overwrite keys, accept either the committed value or the complete in-flight target value (never partial/corrupted bytes).

```sh
#!/bin/sh
set -eu
# MUST open and read $NEMESIS_RECEIPT (enforced via kernel inotify IN_OPEN).
# MUST fail (exit 1..125) if ANY receipt ID is missing or its payload does not match.
# NEVER hardcode "count > 0" — the Zero-Boot Phantom Canary appends a fake receipt ID!
while IFS=' ' read -r rid expected; do
  [ -z "$rid" ] && continue
  actual="$(query_target "$rid")" || exit 1
  if [ "$actual" != "$expected" ]; then
    printf 'MISMATCH %s: expected=%s actual=%s\n' "$rid" "$expected" "$actual" >&2
    exit 1
  fi
done < "$NEMESIS_RECEIPT"
```

## Step 4 — Clear the 4-Part Anti-Tautology Canary

Create an ephemeral run directory and run the gate:

```bash
RUN_DIR=".nemesis-cache/runs/$(git rev-parse --short HEAD)-onboard"
mkdir -p "$RUN_DIR"
nemesis gate nemesis.toml --accel auto --out-dir "$RUN_DIR" --check-out "$RUN_DIR/check.md"
```

Interpret exit codes:
- `exit 3` with `PRE_CRASH_VERIFY_FAILED`: `verify_cmd` exited non-zero even on intact pre-crash state (update the starter `nemesis init` `workload.sh` / `verify.sh` routes to match your app's actual endpoints or storage commands).
- `exit 3` with `RECEIPT_NOT_READ`: `verify_cmd` never opened `$NEMESIS_RECEIPT`.
- `exit 3` with `TAUTOLOGICAL_VERIFY_CMD`: `verify_cmd` exited `0` either on the **Blank-Disk Canary** (post-setup schema, zero workload writes) or on the **CSPRNG Phantom-Receipt Canary** (which replaces one real receipt at a random position with an unguessable phantom ID). Tighten `verify_cmd` to check every exact receipt ID and payload.
- `exit 3` with `MOCK_UNUSED` / `MOCK_FAULT_NEVER_FIRED` / `EFFECTS_OUT_MISSING`: app did not point to `$NEMESIS_MOCK_<NAME>_URL`, rule matcher never matched, or `verify_cmd` did not write `$NEMESIS_EFFECTS_OUT`.
- `exit 0` (`pass`) or `exit 2` (`fail: violation: ...` — congrats, you already found a real bug!): onboarding is complete! Proceed to `playbooks/hunt.md` or `playbooks/repair.md`.
