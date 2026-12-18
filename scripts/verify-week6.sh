#!/usr/bin/env bash
# Week-6 End-to-End Institutional Verification Gate ("5-Minute Python/Node AI-PR Gate")
# Verifies:
#   1. Locked clippy (-D warnings) across workspace + all adapters + ledger-api, workspace tests,
#      release build, GitHub Actions YAML parsing (ci.yml, release.yml, nemesis-action/action.yml),
#      and `nemesis doctor` (incl. pinned mkfs.erofs + base-ext4-256m.img)
#   2. Rootless OCI fetch (SHA-256 pinned mirror.gcr.io images), `nemesis oci-import` file + stdin
#      streaming, cross-umask (022 vs 077) EROFS byte-reproducibility, and smart `nemesis init`
#   3. Real Python 3.12 + SQLite WAL OCI container gate:
#      - sunny-day test-unit.sh (all 3 variants PASS)
#      - fixed + ENOSPC + torn_4k + sqlite_integrity_check -> EXIT 0 (0 FP)
#      - buggy sync-off -> EXIT 2, <5 KB seed, OPENAI_API_KEY redacted to <REDACTED>, AI-agent
#        repair markdown (`nemesis_agent_context_v1`), `--exact-disk` replay, `--image` verify-fix -> EXIT 0
#      - buggy mem-idemp -> EXIT 2, <5 KB seed, `--exact-disk` replay, `--image` verify-fix -> EXIT 0
#      - Zero-Write Blindspot Guard (`/tmp/events.db`) -> EXIT 2 (`MisconfiguredDataMount`)
#   4. Real Node.js 22 + Official Postgres 18 Multi-Container Pod gate:
#      - KVM fixed -> EXIT 0 (0 FP across PG18 initdb, NBD power-cut & WAL recovery)
#      - KVM buggy -> EXIT 2, <5 KB seed, live `nemesis replay`, `--image` verify-fix -> EXIT 0
#      - Non-KVM `--accel tcg-fast` fixed -> EXIT 0 (free-CI multi-container compatibility)
#   5. Guest double-build bit-reproducibility check + POSIX 0-leaked QEMU / tmp check
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export GOMAXPROCS="${GOMAXPROCS:-2}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT/.nemesis-cache}"
NEMESIS="$ROOT/target/release/nemesis"
TMP_BASE="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMP_BASE/verify-w6-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

HAS_KVM=0
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  HAS_KVM=1
fi

# Pinned linux/amd64 upstream manifest digests (mirror.gcr.io)
PY312_DIGEST="sha256:8c37df459620ab644e3142a181e01740087b8ad1b0fe52b82529949098fb8e10"
NODE22_DIGEST="sha256:b68355f52e69a1401b0dfa53f8655f4fe906cf92729e6a5a4b25966de109c975"
PG18_DIGEST="sha256:e36f9d7e8a6e720033ec2c0e2592d0bcbdd805a9dc76f03345ff107388c4af79"

echo "=== Gate 1/5: Locked clippy (-D warnings), tests, release build, YAML checks & nemesis doctor ==="
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/rust-adapters/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/tantivy-adapter/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path targets/turso-adapter/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path examples/ai-pr-ledger-gate/http-ledger/ledger-api/Cargo.toml --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bin nemesis
cargo build --locked --release --target x86_64-unknown-linux-musl --bin nemesis
if readelf -l "$ROOT/target/x86_64-unknown-linux-musl/release/nemesis" | grep -q 'INTERP'; then
  echo "FAIL: pure-Rust musl nemesis CLI unexpectedly has PT_INTERP!"
  exit 1
fi

"$NEMESIS" --cache-dir "$CACHE_DIR" doctor --binary "$ROOT/target/x86_64-unknown-linux-musl/release/nemesis"

echo "=== Gate 2/5: Pinned OCI pull, oci-import (file + stdin + umask reproducibility) & smart nemesis init ==="
mkdir -p "$CACHE_DIR/dl"
./scripts/fetch-oci-tar.py pull --repo library/python --reference 3.12-alpine \
  --pin-digest "$PY312_DIGEST" --out "$CACHE_DIR/dl/python-3.12-alpine.oci.tar"
./scripts/fetch-oci-tar.py pull --repo library/node --reference 22-alpine \
  --pin-digest "$NODE22_DIGEST" --out "$CACHE_DIR/dl/node-22-alpine.oci.tar"
./scripts/fetch-oci-tar.py pull --repo library/postgres --reference 18-alpine \
  --pin-digest "$PG18_DIGEST" --out "$CACHE_DIR/dl/postgres-18-alpine.oci.tar"

./scripts/fetch-oci-tar.py overlay-app \
  --base "$CACHE_DIR/dl/python-3.12-alpine.oci.tar" \
  --file examples/python-fastapi-gate/app.py:/app/app.py \
  --workdir /app --volume /app/data --port 8080 \
  --cmd '["python3", "/app/app.py"]' \
  --out "$CACHE_DIR/dl/python-webhook-fixed.oci.tar"
./scripts/fetch-oci-tar.py overlay-app \
  --base "$CACHE_DIR/dl/python-3.12-alpine.oci.tar" \
  --file examples/python-fastapi-gate/app_buggy_sync_off.py:/app/app.py \
  --workdir /app --volume /app/data --port 8080 \
  --cmd '["python3", "/app/app.py"]' \
  --out "$CACHE_DIR/dl/python-webhook-sync-off.oci.tar"
./scripts/fetch-oci-tar.py overlay-app \
  --base "$CACHE_DIR/dl/python-3.12-alpine.oci.tar" \
  --file examples/python-fastapi-gate/app_buggy_mem_idemp.py:/app/app.py \
  --workdir /app --volume /app/data --port 8080 \
  --cmd '["python3", "/app/app.py"]' \
  --out "$CACHE_DIR/dl/python-webhook-mem-idemp.oci.tar"
./scripts/fetch-oci-tar.py overlay-app \
  --base "$CACHE_DIR/dl/node-22-alpine.oci.tar" \
  --file examples/node-postgres-gate/server.mjs:/app/server.mjs \
  --workdir /app --port 8080 \
  --cmd '["node", "/app/server.mjs"]' \
  --out "$CACHE_DIR/dl/node-pg-fixed.oci.tar"
./scripts/fetch-oci-tar.py overlay-app \
  --base "$CACHE_DIR/dl/node-22-alpine.oci.tar" \
  --file examples/node-postgres-gate/server_buggy_mem_idemp.mjs:/app/server.mjs \
  --workdir /app --port 8080 \
  --cmd '["node", "/app/server.mjs"]' \
  --out "$CACHE_DIR/dl/node-pg-buggy.oci.tar"

# Cross-umask (022 vs 077) + file vs stdin EROFS byte-reproducibility check
mkdir -p "$WORK/cache-022" "$WORK/cache-077"
ln -s "$CACHE_DIR/host-tools" "$WORK/cache-022/host-tools"
ln -s "$CACHE_DIR/host-tools" "$WORK/cache-077/host-tools"
E1="$(umask 022 && "$NEMESIS" --cache-dir "$WORK/cache-022" oci-import "$CACHE_DIR/dl/python-webhook-fixed.oci.tar" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["erofs_sha256"])')"
E2="$(umask 077 && cat "$CACHE_DIR/dl/python-webhook-fixed.oci.tar" | "$NEMESIS" --cache-dir "$WORK/cache-077" oci-import --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["erofs_sha256"])')"
if [ "$E1" != "$E2" ]; then
  echo "FAIL: OCI EROFS not byte-reproducible across file/umask022 vs stdin/umask077 ($E1 != $E2)"
  exit 1
fi
echo "[OK] OCI EROFS byte-reproducible across file/umask022 & stdin/umask077 (sha256=$E1)."

# Import all 6 OCI images into main cache
"$NEMESIS" --cache-dir "$CACHE_DIR" oci-import "$CACHE_DIR/dl/python-webhook-fixed.oci.tar" --name python-webhook-fixed
cat "$CACHE_DIR/dl/python-webhook-sync-off.oci.tar" | "$NEMESIS" --cache-dir "$CACHE_DIR" oci-import --name python-webhook-sync-off
"$NEMESIS" --cache-dir "$CACHE_DIR" oci-import "$CACHE_DIR/dl/python-webhook-mem-idemp.oci.tar" --name python-webhook-mem-idemp
"$NEMESIS" --cache-dir "$CACHE_DIR" oci-import "$CACHE_DIR/dl/node-pg-fixed.oci.tar" --name node-pg-fixed
"$NEMESIS" --cache-dir "$CACHE_DIR" oci-import "$CACHE_DIR/dl/node-pg-buggy.oci.tar" --name node-pg-buggy
"$NEMESIS" --cache-dir "$CACHE_DIR" oci-import "$CACHE_DIR/dl/postgres-18-alpine.oci.tar" --name postgres18

# Smart `nemesis init` auto-detection + action.yml input schema cross-validation (Python, Node, Dockerfile, Rust)
mkdir -p "$WORK/init-py" "$WORK/init-node" "$WORK/init-df" "$WORK/init-rust"
touch "$WORK/init-py/requirements.txt" "$WORK/init-node/package.json" "$WORK/init-df/Dockerfile" "$WORK/init-rust/Cargo.toml"
"$NEMESIS" init --dir "$WORK/init-py" --name py-app >/dev/null
"$NEMESIS" init --dir "$WORK/init-node" --name node-app >/dev/null
"$NEMESIS" init --dir "$WORK/init-df" --name df-app >/dev/null
"$NEMESIS" init --dir "$WORK/init-rust" --name rs-app >/dev/null
grep -q 'FROM python:3.12-slim' "$WORK/init-py/.nemesis/Dockerfile"
grep -q 'FROM node:22-alpine' "$WORK/init-node/.nemesis/Dockerfile"
grep -q ' -f .nemesis/Dockerfile' "$WORK/init-py/nemesis.toml"
grep -q '\.nemesis-app\.tar' "$WORK/init-py/.dockerignore"
test ! -f "$WORK/init-df/.nemesis/Dockerfile"
grep -q '\[workload.webhook\]' "$WORK/init-rust/nemesis.toml"

python3 - "$WORK" <<'PY'
import sys, yaml
work = sys.argv[1]
for path in [".github/workflows/ci.yml", ".github/workflows/release.yml", "nemesis-action/action.yml"]:
    with open(path, "r", encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    assert isinstance(doc, dict) and doc, f"invalid YAML: {path}"
with open("nemesis-action/action.yml", "r", encoding="utf-8") as f:
    allowed = set((yaml.safe_load(f).get("inputs") or {}).keys())
for sub in ("init-py", "init-node", "init-df", "init-rust"):
    wf_path = f"{work}/{sub}/.github/workflows/nemesis-gate.yml"
    with open(wf_path, "r", encoding="utf-8") as f:
        wf = yaml.safe_load(f)
    steps = wf["jobs"]["nemesis-gate"]["steps"]
    nem_steps = [s for s in steps if "nemesis-action" in str(s.get("uses", ""))]
    assert nem_steps, f"missing nemesis-action step in {wf_path}"
    for s in nem_steps:
        assert s["uses"].startswith("SaiStyles/Nemesis/nemesis-action@"), f"unexpected uses: {s['uses']}"
        bad = set((s.get("with") or {}).keys()) - allowed
        assert not bad, f"invalid action inputs in {wf_path}: {bad} (allowed={allowed})"
print("[OK] All 3 GitHub Actions YAML files + nemesis init <-> action.yml input schemas verified.")
PY
echo "[OK] Smart nemesis init auto-detection verified across Python/Node/Dockerfile/Rust."

echo "=== Gate 3/5: Real Python 3.12 + SQLite WAL OCI Container Gate ==="
./examples/python-fastapi-gate/test-unit.sh

GATE_ACCEL="auto"
GATE_JOBS="2"
if [[ "$HAS_KVM" -eq 0 ]]; then
  GATE_ACCEL="tcg-fast"
  GATE_JOBS="1"
fi

# 3a. Fixed + ENOSPC + torn_4k + sqlite_integrity_check -> EXIT 0 (0 FP)
"$NEMESIS" --cache-dir "$CACHE_DIR" gate examples/python-fastapi-gate/nemesis-fixed.toml \
  --accel "$GATE_ACCEL" --jobs "$GATE_JOBS" --out-dir "$WORK/py-fixed" --markdown "$WORK/py-fixed.md"
grep -q '<!-- nemesis-pr-gate:v1:python-webhook-fixed -->' "$WORK/py-fixed.md"

# 3b. Buggy sync-off -> EXIT 2, <5KB seed, secret redaction, AI-agent markdown, exact-disk & verify-fix
set +e
"$NEMESIS" --cache-dir "$CACHE_DIR" gate examples/python-fastapi-gate/nemesis-buggy-sync-off.toml \
  --accel "$GATE_ACCEL" --jobs "$GATE_JOBS" --out-dir "$WORK/py-sync-off" --markdown "$WORK/py-sync-off.md"
RC=$?
set -e
test "$RC" -eq 2
SZ="$(wc -c < "$WORK/py-sync-off/bug.seed")"
test "$SZ" -lt 5120
if grep -q 'sk-test-secret' "$WORK/py-sync-off/bug.seed"; then
  echo "FAIL: OPENAI_API_KEY leaked into bug.seed!"
  exit 1
fi
grep -q '<REDACTED>' "$WORK/py-sync-off/bug.seed"
grep -q 'nemesis_agent_context_v1' "$WORK/py-sync-off.md"
"$NEMESIS" --cache-dir "$CACHE_DIR" inspect "$WORK/py-sync-off/bug.seed" >/dev/null
"$NEMESIS" --cache-dir "$CACHE_DIR" replay "$WORK/py-sync-off/bug.seed" --exact-disk
"$NEMESIS" --cache-dir "$CACHE_DIR" replay "$WORK/py-sync-off/bug.seed" --image oci:python-webhook-fixed

# 3c. Buggy mem-idemp -> EXIT 2, <5KB seed, exact-disk & verify-fix
set +e
"$NEMESIS" --cache-dir "$CACHE_DIR" gate examples/python-fastapi-gate/nemesis-buggy-mem-idemp.toml \
  --accel "$GATE_ACCEL" --jobs "$GATE_JOBS" --out-dir "$WORK/py-mem-idemp"
RC=$?
set -e
test "$RC" -eq 2
SZ="$(wc -c < "$WORK/py-mem-idemp/bug.seed")"
test "$SZ" -lt 5120
"$NEMESIS" --cache-dir "$CACHE_DIR" replay "$WORK/py-mem-idemp/bug.seed" --exact-disk
"$NEMESIS" --cache-dir "$CACHE_DIR" replay "$WORK/py-mem-idemp/bug.seed" --image oci:python-webhook-fixed

# 3d. Zero-Write Blindspot Guard (/tmp/events.db on tmpfs -> MUST exit 3 INCONCLUSIVE with MisconfiguredDataMount)
set +e
ZW_OUT="$("$NEMESIS" --cache-dir "$CACHE_DIR" --check-out "$WORK/py-tmp/check.md" gate examples/python-fastapi-gate/nemesis-buggy-tmp-mount.toml \
  --accel "$GATE_ACCEL" --jobs 1 --out-dir "$WORK/py-tmp" 2>&1)"
ZW_RC=$?
set -e
test "$ZW_RC" -eq 3
printf '%s' "$ZW_OUT" | grep -q 'MisconfiguredDataMount'
head -n1 "$WORK/py-tmp/check.md" | grep -q '^fail: inconclusive: '
echo "[OK] Gate 3/5 Python 3.12 + SQLite WAL OCI container gate verified."

echo "=== Gate 4/5: Real Node.js 22 + Official Postgres 18 Multi-Container Pod Gate ==="
# 4a. Fixed Node 22 + Postgres 18 Pod (KVM or auto) -> EXIT 0 (0 FP)
"$NEMESIS" --cache-dir "$CACHE_DIR" gate examples/node-postgres-gate/nemesis-fixed.toml \
  --accel "$GATE_ACCEL" --jobs "$GATE_JOBS" --out-dir "$WORK/pg-fixed" --markdown "$WORK/pg-fixed.md"

# 4b. Buggy Node 22 + Postgres 18 Pod -> EXIT 2, <5KB seed, live replay & `--image` verify-fix -> EXIT 0
set +e
"$NEMESIS" --cache-dir "$CACHE_DIR" gate examples/node-postgres-gate/nemesis-buggy.toml \
  --accel "$GATE_ACCEL" --jobs "$GATE_JOBS" --out-dir "$WORK/pg-buggy" --markdown "$WORK/pg-buggy.md"
RC=$?
set -e
test "$RC" -eq 2
SZ="$(wc -c < "$WORK/pg-buggy/bug.seed")"
test "$SZ" -lt 5120
"$NEMESIS" --cache-dir "$CACHE_DIR" inspect "$WORK/pg-buggy/bug.seed" >/dev/null
"$NEMESIS" --cache-dir "$CACHE_DIR" replay "$WORK/pg-buggy/bug.seed"
"$NEMESIS" --cache-dir "$CACHE_DIR" replay "$WORK/pg-buggy/bug.seed" --image oci:node-pg-fixed

# 4c. Explicit non-KVM `--accel tcg-fast` multi-container Node 22 + PG18 smoke when on a KVM host
if [[ "$HAS_KVM" -eq 1 ]]; then
  "$NEMESIS" --cache-dir "$CACHE_DIR" gate examples/node-postgres-gate/nemesis-fixed.toml \
    --accel tcg-fast --jobs 1 --out-dir "$WORK/pg-tcg-fast"
fi
echo "[OK] Gate 4/5 Node 22 + Postgres 18 Multi-Container Pod gate verified."

echo "=== Gate 5/5: Guest Double-Build Bit-Reproducibility + POSIX 0-Leaked QEMU / tmp Check ==="
H1_INIT="$(sha256sum "$CACHE_DIR/guest/initramfs.cpio" | awk '{print $1}')"
H1_32M="$(sha256sum "$CACHE_DIR/guest/base-ext4-32m.img" | awk '{print $1}')"
H1_256M="$(sha256sum "$CACHE_DIR/guest/base-ext4-256m.img" | awk '{print $1}')"
NEMESIS_CACHE_DIR="$CACHE_DIR" ./scripts/build-guest.sh >/dev/null
H2_INIT="$(sha256sum "$CACHE_DIR/guest/initramfs.cpio" | awk '{print $1}')"
H2_32M="$(sha256sum "$CACHE_DIR/guest/base-ext4-32m.img" | awk '{print $1}')"
H2_256M="$(sha256sum "$CACHE_DIR/guest/base-ext4-256m.img" | awk '{print $1}')"
if [ "$H1_INIT" != "$H2_INIT" ] || [ "$H1_32M" != "$H2_32M" ] || [ "$H1_256M" != "$H2_256M" ]; then
  echo "FAIL: Guest rebuild not bit-reproducible (initramfs: $H1_INIT vs $H2_INIT; 32m: $H1_32M vs $H2_32M; 256m: $H1_256M vs $H2_256M)"
  exit 1
fi
echo "[OK] Guest assets bit-identical across rebuilds (initramfs=${H2_INIT:0:12}, 32m=${H2_32M:0:12}, 256m=${H2_256M:0:12})."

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

echo "=== ALL 5 WEEK-6 VERIFICATION GATES PASSED (0 LEAKED QEMU / 0 LEAKED $TMP_BASE/nemesis-*) ==="
