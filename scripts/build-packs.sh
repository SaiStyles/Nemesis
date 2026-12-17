#!/usr/bin/env bash
# 100% Rootless, Hermetic, Byte-Reproducible, SHA-256 Pinned Target Pack Builder for Nemesis
# Builds read-only ext4 GenericPack images into `.nemesis-cache/packs/<name>.img`:
#   valkey, tantivy, turso, fjall, redb, litestream, nats
# Usage:
#   ./scripts/build-packs.sh                   # build all 7 packs
#   ./scripts/build-packs.sh valkey tantivy    # build specific packs
set -euo pipefail
umask 022
export TZ=UTC
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT_DIR/.nemesis-cache}"
DL_DIR="$CACHE_DIR/dl"
PACK_OUT="$CACHE_DIR/packs"
STAGE_ROOT="$CACHE_DIR/work-packs.$$"
trap 'rm -rf "$STAGE_ROOT"' EXIT
export PATH="$HOME/.cargo/bin:$PATH"

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
REMAPPED_FLAGS="--remap-path-prefix=$HOME=/home/build --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$ROOT_DIR=/nemesis"

VALKEY_URL="https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/valkey-9.2.2-r0.apk"
VALKEY_FILE="valkey-9.2.2-r0.apk"
VALKEY_SHA256="659c7dc6faea29e77bc14dddd6768ada0d0f16a0193207eb4c2ec58f508dcb13"

LITESTREAM_URL="https://github.com/benbjohnson/litestream/releases/download/v0.5.21/litestream-0.5.21-linux-x86_64.tar.gz"
LITESTREAM_FILE="litestream-0.5.21-linux-x86_64.tar.gz"
LITESTREAM_SHA256="c6bf22d41d4d33a1b7bdcab72babba74f412d20b3404ac4079dd32902c914cb6"

NATS_URL="https://github.com/nats-io/nats-server/releases/download/v2.15.4/nats-server-v2.15.4-linux-amd64.tar.gz"
NATS_FILE="nats-server-v2.15.4-linux-amd64.tar.gz"
NATS_SHA256="f18e89a0646174fef4eae3ba9f6e8bec96f277657f089f1c2e6b51d3f37b9d85"

mkdir -p "$DL_DIR" "$PACK_OUT"

NEMESIS_BIN="${NEMESIS_BIN:-$ROOT_DIR/target/release/nemesis}"
if [[ ! -x "$NEMESIS_BIN" ]]; then
  echo "Building release nemesis CLI..."
  cargo build --locked --manifest-path "$ROOT_DIR/Cargo.toml" --release --bin nemesis
fi

if [[ ! -f "$CACHE_DIR/host-tools/sbin/mke2fs" ]] || [[ ! -f "$CACHE_DIR/host-tools/sbin/debugfs" ]]; then
  echo "ERROR: missing pinned host-tools in $CACHE_DIR/host-tools — run ./scripts/build-guest.sh first" >&2
  exit 1
fi

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: SHA-256 mismatch for $file (expected $expected, got $actual)" >&2
    rm -f "$file"
    exit 1
  fi
}

fetch_pinned() {
  local url="$1"
  local fname="$2"
  local sha="$3"
  local dest="$DL_DIR/$fname"
  if [[ ! -f "$dest" ]]; then
    echo "  downloading $fname..."
    curl -sSfL --retry 3 "$url" -o "$dest.tmp"
    mv "$dest.tmp" "$dest"
  fi
  verify_sha256 "$dest" "$sha"
}

if [[ "$#" -eq 0 ]]; then
  TARGETS=(valkey tantivy turso fjall redb litestream nats)
else
  TARGETS=("$@")
fi

NEED_RUST_ADAPTERS=0
NEED_TANTIVY=0
NEED_TURSO=0
for t in "${TARGETS[@]}"; do
  case "$t" in
    valkey|fjall|redb|litestream|nats) NEED_RUST_ADAPTERS=1 ;;
    tantivy) NEED_TANTIVY=1 ;;
    turso) NEED_TURSO=1 ;;
    *)
      echo "ERROR: unknown pack target '$t' (supported: valkey tantivy turso fjall redb litestream nats)" >&2
      exit 1
      ;;
  esac
done

if [[ "$NEED_RUST_ADAPTERS" -eq 1 ]]; then
  echo "[build] Compiling static musl targets/rust-adapters..."
  RUSTFLAGS="$REMAPPED_FLAGS" \
    cargo build --locked --manifest-path "$ROOT_DIR/targets/rust-adapters/Cargo.toml" \
    --release --target x86_64-unknown-linux-musl
fi
if [[ "$NEED_TANTIVY" -eq 1 ]]; then
  echo "[build] Compiling static musl targets/tantivy-adapter..."
  RUSTFLAGS="$REMAPPED_FLAGS" \
    cargo build --locked --manifest-path "$ROOT_DIR/targets/tantivy-adapter/Cargo.toml" \
    --release --target x86_64-unknown-linux-musl
fi
if [[ "$NEED_TURSO" -eq 1 ]]; then
  echo "[build] Compiling static musl targets/turso-adapter..."
  RUSTFLAGS="$REMAPPED_FLAGS" \
    cargo build --locked --manifest-path "$ROOT_DIR/targets/turso-adapter/Cargo.toml" \
    --release --target x86_64-unknown-linux-musl
fi

RUST_ADAPTERS_BIN="$ROOT_DIR/targets/rust-adapters/target/x86_64-unknown-linux-musl/release"
TANTIVY_BIN="$ROOT_DIR/targets/tantivy-adapter/target/x86_64-unknown-linux-musl/release/nemesis-tantivy-adapter"
TURSO_BIN="$ROOT_DIR/targets/turso-adapter/target/x86_64-unknown-linux-musl/release/nemesis-turso-adapter"

pack_one() {
  local name="$1"
  local stage="$STAGE_ROOT/$name"
  rm -rf "$stage"
  mkdir -p "$stage/bin"

  case "$name" in
    valkey)
      fetch_pinned "$VALKEY_URL" "$VALKEY_FILE" "$VALKEY_SHA256"
      cp "$RUST_ADAPTERS_BIN/valkey-adapter" "$stage/bin/nemesis-adapter"
      tar --warning=no-unknown-keyword -ixzf "$DL_DIR/$VALKEY_FILE" -C "$stage" usr/bin/valkey-server
      mv "$stage/usr/bin/valkey-server" "$stage/bin/valkey-server"
      rm -rf "$stage/usr"
      ;;
    tantivy)
      cp "$TANTIVY_BIN" "$stage/bin/nemesis-adapter"
      ;;
    turso)
      cp "$TURSO_BIN" "$stage/bin/nemesis-adapter"
      ;;
    fjall)
      cp "$RUST_ADAPTERS_BIN/fjall-adapter" "$stage/bin/nemesis-adapter"
      ;;
    redb)
      cp "$RUST_ADAPTERS_BIN/redb-adapter" "$stage/bin/nemesis-adapter"
      ;;
    litestream)
      fetch_pinned "$LITESTREAM_URL" "$LITESTREAM_FILE" "$LITESTREAM_SHA256"
      cp "$RUST_ADAPTERS_BIN/litestream-adapter" "$stage/bin/nemesis-adapter"
      tar -xzf "$DL_DIR/$LITESTREAM_FILE" -C "$stage/bin" litestream
      ;;
    nats)
      fetch_pinned "$NATS_URL" "$NATS_FILE" "$NATS_SHA256"
      cp "$RUST_ADAPTERS_BIN/nats-adapter" "$stage/bin/nemesis-adapter"
      tar -xzf "$DL_DIR/$NATS_FILE" -C "$stage" nats-server-v2.15.4-linux-amd64/nats-server
      mv "$stage/nats-server-v2.15.4-linux-amd64/nats-server" "$stage/bin/nats-server"
      rm -rf "$stage/nats-server-v2.15.4-linux-amd64"
      ;;
  esac

  chmod 0755 "$stage/bin"/*
  "$NEMESIS_BIN" --cache-dir "$CACHE_DIR" pack "$stage" --out "$PACK_OUT/$name.img"
  rm -rf "$stage"
}

for t in "${TARGETS[@]}"; do
  pack_one "$t"
done
rm -rf "$STAGE_ROOT"

echo "=== Pack Build Complete ($PACK_OUT) ==="
(
  cd "$PACK_OUT"
  sha256sum ./*.img > manifest.sha256
  cat manifest.sha256
)
