#!/bin/sh
# Builds static Linux x86_64 `kv_buggy` and `kv_fixed` binaries for the 3-node cluster example.
set -eu
cd "$(dirname "$0")"

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "error: Nemesis microVMs require Linux x86_64 binaries (current host arch: $ARCH)" >&2
  exit 1
fi

CC_BIN=""
if command -v musl-gcc >/dev/null 2>&1; then
  CC_BIN="musl-gcc"
elif command -v gcc >/dev/null 2>&1; then
  CC_BIN="gcc"
else
  echo "error: need gcc or musl-gcc to build static Linux x86_64 cluster binaries" >&2
  exit 1
fi

build_one() {
  if ! "$CC_BIN" -O2 -static -pthread "-DFIXED_MODE=$1" -o "$2" kv_node.c; then
    echo "error: static link failed with $CC_BIN (install musl-tools or glibc-static)" >&2
    exit 1
  fi
}

build_one 0 kv_buggy
build_one 1 kv_fixed
echo "Built static x86_64 binaries: $(pwd)/kv_buggy and $(pwd)/kv_fixed"
