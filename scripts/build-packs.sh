#!/usr/bin/env bash
# 100% Rootless, Hermetic, Byte-Reproducible, SHA-256 Pinned Target Pack Builder for Nemesis
# Builds read-only ext4 GenericPack images into `.nemesis-cache/packs/<name>.img`:
#   Core 7 (default): valkey, tantivy, turso, fjall, redb, litestream, nats
#   Week-4 packs:     qdrant, pg18, etcd-cluster, nats-cluster, valkey-cluster
#   Week-5 packs:     prometheus-tsdb, garage, meilisearch, weaviate
# Usage:
#   ./scripts/build-packs.sh                       # build core 7 packs
#   ./scripts/build-packs.sh --all                 # build all 16 packs (+ base-ext4-256m.img)
#   ./scripts/build-packs.sh turso qdrant garage weaviate
set -euo pipefail
umask 022
export TZ=UTC
export LC_ALL=C
export SOURCE_DATE_EPOCH=1765929600
export CARGO_INCREMENTAL=0
unset CARGO_TARGET_DIR

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT_DIR/.nemesis-cache}"
DL_DIR="$CACHE_DIR/dl"
PACK_OUT="$CACHE_DIR/packs"
mkdir -p "$DL_DIR" "$PACK_OUT"
STAGE_ROOT="$(mktemp -d "$CACHE_DIR/work-packs.XXXXXX")"
TMP_CLEANUP=("$STAGE_ROOT")
cleanup() {
  for p in "${TMP_CLEANUP[@]}"; do
    rm -rf "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export GOMAXPROCS="${GOMAXPROCS:-2}"

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
SEP=$'\x1f'
ENCODED_REMAPPED_FLAGS="--remap-path-prefix=$HOME=/home/build${SEP}--remap-path-prefix=$RUSTUP_HOME_DIR=/rustup${SEP}--remap-path-prefix=$CARGO_HOME_DIR=/cargo${SEP}--remap-path-prefix=$ROOT_DIR=/nemesis"

ALPINE_MAIN="https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64"

VALKEY_URL="$ALPINE_MAIN/valkey-9.2.2-r0.apk"
VALKEY_FILE="valkey-9.2.2-r0.apk"
VALKEY_SHA256="659c7dc6faea29e77bc14dddd6768ada0d0f16a0193207eb4c2ec58f508dcb13"

LITESTREAM_URL="https://github.com/benbjohnson/litestream/releases/download/v0.5.21/litestream-0.5.21-linux-x86_64.tar.gz"
LITESTREAM_FILE="litestream-0.5.21-linux-x86_64.tar.gz"
LITESTREAM_SHA256="c6bf22d41d4d33a1b7bdcab72babba74f412d20b3404ac4079dd32902c914cb6"

NATS_URL="https://github.com/nats-io/nats-server/releases/download/v2.15.4/nats-server-v2.15.4-linux-amd64.tar.gz"
NATS_FILE="nats-server-v2.15.4-linux-amd64.tar.gz"
NATS_SHA256="f18e89a0646174fef4eae3ba9f6e8bec96f277657f089f1c2e6b51d3f37b9d85"

QDRANT_URL="https://github.com/qdrant/qdrant/releases/download/v1.20.4/qdrant-v1.20.4-x86_64-unknown-linux-musl.tar.gz"
QDRANT_FILE="qdrant-v1.20.4-x86_64-unknown-linux-musl.tar.gz"
QDRANT_SHA256="fedecfafd69993441912f779323b8a016145c05ec00feafc13ca71984c09fe38"

ETCD_URL="https://github.com/etcd-io/etcd/releases/download/v3.7.5/etcd-v3.7.5-linux-amd64.tar.gz"
ETCD_FILE="etcd-v3.7.5-linux-amd64.tar.gz"
ETCD_SHA256="c94423a71b2fd7ce4f291968ae7d7bc76194ee16b99d2d8a83001f25f64712b4"

GARAGE_URL="https://garagehq.deuxfleurs.fr/_releases/v2.6.0/x86_64-unknown-linux-musl/garage"
GARAGE_FILE="garage-2.6.0-musl"
GARAGE_SHA256="c270bd65431ca32f0b0d5df23bab71e3b64a08517fdf9037968f146ed17c51c7"

MEILISEARCH_URL="https://github.com/meilisearch/meilisearch/releases/download/v1.60.2/meilisearch-linux-amd64"
MEILISEARCH_FILE="meilisearch-1.60.2-linux-amd64"
MEILISEARCH_SHA256="81c44a22db2181fe85df5374ebf3869dc48fc2d04783fae3d170b25d1fab9f0d"

# Immutable Debian 13 (Trixie) glibc 2.41 + libgcc-s1 runtime packages for Meilisearch
# (100% hermetic — zero host OS libraries ever enter meilisearch.img).
DEBIAN_LIBC6_URL="https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.41-12+deb13u6_amd64.deb"
DEBIAN_LIBC6_FILE="libc6_2.41-12+deb13u6_amd64.deb"
DEBIAN_LIBC6_SHA256="e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e"

DEBIAN_LIBGCC_URL="https://deb.debian.org/debian/pool/main/g/gcc-14/libgcc-s1_14.2.0-19_amd64.deb"
DEBIAN_LIBGCC_FILE="libgcc-s1_14.2.0-19_amd64.deb"
DEBIAN_LIBGCC_SHA256="3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150"

WEAVIATE_URL="https://github.com/weaviate/weaviate/releases/download/v1.41.3/weaviate-v1.41.3-linux-amd64.tar.gz"
WEAVIATE_FILE="weaviate-v1.41.3-linux-amd64.tar.gz"
WEAVIATE_SHA256="c41b2135283ab73e750c2e82b9c34a14f7abe91b0f4ae5d38a8d79d51e86c274"

GO_URL="https://go.dev/dl/go1.27.5.linux-amd64.tar.gz"
GO_FILE="go1.27.5.linux-amd64.tar.gz"
GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"

# Pinned Alpine v3.25 PostgreSQL 18.7-r1 + liburing closure
PG18_APKS=(
  "postgresql18-18.7-r1.apk:0ddc4df5e54e190f929e9173b829f61ff210ae9382232bb72c46634af015c866"
  "postgresql18-client-18.7-r1.apk:84a8ec7082f172687f88c4617333a2286009b1edb66380fe614c60de3ba9cdeb"
  "libpq-19.0-r1.apk:43b7a2eb934d94cbdcbb1846c2dfa256bf717aef507394182b645dad3ae002fe"
  "liburing-2.15-r0.apk:dddaf5f9138914c0e4208acc0032b94c98e90ab8afb399c2c2b28a5114a0b4b0"
  "icu-libs-78.3-r0.apk:dc44561d30ae4a3b67c4b474f41479917a635b065729efe519a3027fafdd4fb0"
  "icu-data-en-78.3-r0.apk:db3cbff862a15f1d4c8f6beb63d59cded3fe2c3c17e8533caaff8a94dd6c9ca8"
  "libcrypto3-3.5.10-r0.apk:9c3030ec11ed1e93de79ed2075e2621d3f40595581df91fe75935d70b68a7b1a"
  "libssl3-3.5.10-r0.apk:6a470f7a398d115425f2e0393408f5e13e6eba2eebb11091f488e51c91e5d5da"
  "libldap-2.6.15-r0.apk:43e4c352b4e08e7db3a9f8d605c30afb7071f38ff11ec80936d1ec70f12dbf82"
  "libsasl-2.1.28-r9.apk:8bc62819ad4a2e90d1bc966865798800eee1ee8ed23134af1bbf0772e67191c9"
  "gdbm-1.26-r0.apk:de5d5cfcfd3cc5039e7e4f546cd681f8e00c47e8d824559634c44f279c5d31b4"
  "libxml2-2.13.9-r5.apk:2d12b169bf6ad8f21c3c380feaffd2e9fdec76dbe1bb4afb392e832e0342a25c"
  "xz-libs-5.8.5-r0.apk:b83186e63e847012ac95f2edd34e61ccf8a6e117079902d576df775846884d5b"
  "lz4-libs-1.10.0-r1.apk:fa9a17f0881ea53b8023db58ecfead825a425422649e159dde078c4a0c34b37d"
  "zstd-libs-1.6.0-r1.apk:caf4a298cda1f30b9c538dc51cd6871993f4595d2e05c95d611dab305a713b7b"
  "zlib-1.4-r0.apk:c81f2e580754a6bebb9b3a17034082d35cfa275723d5a27c47e8bfdfab18aca7"
  "libgcc-15.2.0-r9.apk:fa47fc50c5b1e8d99a4419203b64042d8c022e2d51d53c3770e3931a0ee68c16"
  "libstdc++-15.2.0-r9.apk:f4929ec367086be137ccf13149faae1675e3a6d5affaa9ed3bb21d8202c3f37f"
  "readline-8.3.3-r1.apk:066658219a8e18f88abefff0dd71d44fabf30b65acb5ed28de03d56edc1d117a"
  "libncursesw-6.6_p20261114-r0.apk:8b587a65d09ecbd5d83ad02bec88eaacf7c7420539bf4a8597b42c541216dceb"
)

DEFAULT_NEMESIS_BIN="$ROOT_DIR/target/release/nemesis"
NEMESIS_BIN="${NEMESIS_BIN:-$DEFAULT_NEMESIS_BIN}"
if [[ "$NEMESIS_BIN" == "$DEFAULT_NEMESIS_BIN" ]]; then
  if [[ ! -x "$NEMESIS_BIN" ]] || [[ -n "$(find "$ROOT_DIR/crates" "$ROOT_DIR/Cargo.toml" "$ROOT_DIR/Cargo.lock" \( -name '*.rs' -o -name 'Cargo.toml' -o -name 'Cargo.lock' \) -newer "$NEMESIS_BIN" -print -quit 2>/dev/null)" ]]; then
    echo "Building release nemesis CLI..."
    cargo build --locked --manifest-path "$ROOT_DIR/Cargo.toml" --release --bin nemesis
  fi
elif [[ ! -x "$NEMESIS_BIN" ]]; then
  echo "ERROR: NEMESIS_BIN=$NEMESIS_BIN is not executable" >&2
  exit 1
fi

for req in sbin/mke2fs sbin/debugfs lib/ld-musl-x86_64.so.1 etc/mke2fs.conf; do
  if [[ ! -f "$CACHE_DIR/host-tools/$req" ]]; then
    echo "ERROR: missing pinned host-tools/$req in $CACHE_DIR/host-tools — run ./scripts/build-guest.sh first" >&2
    exit 1
  fi
done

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
    local tmp="$dest.tmp.$$"
    TMP_CLEANUP+=("$tmp")
    echo "  downloading $fname..."
    curl --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 600 \
      -sSfL --retry 3 "$url" -o "$tmp"
    verify_sha256 "$tmp" "$sha"
    mv "$tmp" "$dest"
  else
    verify_sha256 "$dest" "$sha"
  fi
}

# Portable multi-stream Alpine .apk extractor (works identically on GNU tar, bsdtar, and BusyBox/Alpine).
extract_apk() {
  local apk="$1"
  local dest="$2"
  shift 2
  python3 - "$apk" "$dest" "$@" <<'PY'
import gzip, io, os, sys, tarfile

apk_path, dest_dir = sys.argv[1], sys.argv[2]
wanted = set(sys.argv[3:])

raw = open(apk_path, "rb").read()
# Alpine .apk files are concatenated gzip streams (signature, control, data).
# Split at gzip member magic boundaries via zlib/gzip streaming.
pos = 0
stream_idx = 0
bio = io.BytesIO(raw)
while bio.tell() < len(raw):
    # Read one gzip member using gzip.GzipFile on a slice starting at current offset
    start = bio.tell()
    if raw[start:start+2] != b"\x1f\x8b":
        break
    # Decompress single member using zlib with MAX_WBITS | 16 to find unused_data boundary
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunk = d.decompress(raw[start:])
    consumed = len(raw[start:]) - len(d.unused_data)
    if consumed <= 0:
        break
    bio.seek(start + consumed)
    stream_idx += 1
    try:
        with tarfile.open(fileobj=io.BytesIO(chunk), mode="r:") as tf:
            for m in tf.getmembers():
                name = m.name.lstrip("./")
                if name.startswith(".PKGINFO") or name.startswith(".SIGN.") or name.startswith(".pre-") or name.startswith(".post-"):
                    continue
                if wanted and name not in wanted:
                    continue
                out_path = os.path.join(dest_dir, name)
                out_real = os.path.realpath(os.path.dirname(out_path))
                dest_real = os.path.realpath(dest_dir)
                if not (out_real == dest_real or out_real.startswith(dest_real + os.sep)):
                    continue
                if m.isdir():
                    os.makedirs(out_path, exist_ok=True)
                elif m.issym():
                    os.makedirs(os.path.dirname(out_path), exist_ok=True)
                    if os.path.lexists(out_path):
                        os.unlink(out_path)
                    os.symlink(m.linkname, out_path)
                elif m.isfile():
                    os.makedirs(os.path.dirname(out_path), exist_ok=True)
                    if os.path.lexists(out_path):
                        os.unlink(out_path)
                    with tf.extractfile(m) as src, open(out_path, "wb") as dst:
                        dst.write(src.read())
                    os.chmod(out_path, m.mode & 0o777)
    except tarfile.TarError:
        continue
PY
}

# Portable rootless Debian .deb extractor using Python stdlib ar + lzma + tarfile.
extract_deb_libs() {
  local deb="$1"
  local dest="$2"
  shift 2
  python3 - "$deb" "$dest" "$@" <<'PY'
import io, lzma, os, sys, tarfile

deb_path, out_dir = sys.argv[1], sys.argv[2]
wanted = set(sys.argv[3:])
raw = open(deb_path, "rb").read()
assert raw[:8] == b"!<arch>\n", f"invalid ar archive: {deb_path}"
pos = 8
data_tar = None
while pos + 60 <= len(raw):
    hdr = raw[pos:pos+60]
    name = hdr[:16].decode("ascii").strip().rstrip("/")
    size = int(hdr[48:58].decode("ascii").strip())
    pos += 60
    payload = raw[pos:pos+size]
    pos += size + (size % 2)
    if name.startswith("data.tar.xz"):
        data_tar = lzma.decompress(payload)
        break
assert data_tar is not None, f"data.tar.xz not found in {deb_path}"
found = set()
with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:") as tf:
    for m in tf.getmembers():
        bn = os.path.basename(m.name)
        if bn in wanted and m.isfile():
            dst = os.path.join(out_dir, bn)
            with tf.extractfile(m) as src, open(dst, "wb") as out:
                out.write(src.read())
            os.chmod(dst, 0o755 if bn == "ld-linux-x86-64.so.2" else 0o644)
            found.add(bn)
missing = wanted - found
assert not missing, f"missing libs {missing} in {deb_path}"
PY
}

if [[ "$#" -eq 0 ]]; then
  TARGETS=(valkey tantivy turso fjall redb litestream nats)
elif [[ "$1" == "--all" ]]; then
  TARGETS=(valkey tantivy turso fjall redb litestream nats qdrant pg18 etcd-cluster nats-cluster valkey-cluster prometheus-tsdb garage meilisearch weaviate)
else
  TARGETS=("$@")
fi

NEED_RUST_ADAPTERS=0
NEED_TANTIVY=0
NEED_TURSO=0
NEED_PROMETHEUS=0
NEED_DISK_256M=0
for t in "${TARGETS[@]}"; do
  case "$t" in
    valkey|fjall|redb|litestream|nats|qdrant|pg18|nats-cluster|valkey-cluster|garage|meilisearch|weaviate) NEED_RUST_ADAPTERS=1 ;;
    etcd-cluster) NEED_RUST_ADAPTERS=1; NEED_DISK_256M=1 ;;
    tantivy) NEED_TANTIVY=1 ;;
    turso) NEED_TURSO=1 ;;
    prometheus-tsdb) NEED_PROMETHEUS=1 ;;
    *)
      echo "ERROR: unknown pack target '$t' (supported: valkey tantivy turso fjall redb litestream nats qdrant pg18 etcd-cluster nats-cluster valkey-cluster prometheus-tsdb garage meilisearch weaviate)" >&2
      exit 1
      ;;
  esac
done

if [[ "$NEED_RUST_ADAPTERS" -eq 1 ]]; then
  echo "[build] Compiling static musl targets/rust-adapters..."
  CARGO_ENCODED_RUSTFLAGS="$ENCODED_REMAPPED_FLAGS" \
    cargo build --locked --manifest-path "$ROOT_DIR/targets/rust-adapters/Cargo.toml" \
    --release --target x86_64-unknown-linux-musl
fi
if [[ "$NEED_TANTIVY" -eq 1 ]]; then
  echo "[build] Compiling static musl targets/tantivy-adapter..."
  CARGO_ENCODED_RUSTFLAGS="$ENCODED_REMAPPED_FLAGS" \
    cargo build --locked --manifest-path "$ROOT_DIR/targets/tantivy-adapter/Cargo.toml" \
    --release --target x86_64-unknown-linux-musl
fi
if [[ "$NEED_TURSO" -eq 1 ]]; then
  echo "[build] Compiling static musl targets/turso-adapter..."
  CARGO_ENCODED_RUSTFLAGS="$ENCODED_REMAPPED_FLAGS" \
    cargo build --locked --manifest-path "$ROOT_DIR/targets/turso-adapter/Cargo.toml" \
    --release --target x86_64-unknown-linux-musl
fi
PROMETHEUS_BIN="$STAGE_ROOT/prometheus-tsdb-adapter"
if [[ "$NEED_PROMETHEUS" -eq 1 ]]; then
  GO_STAMP="$CACHE_DIR/go/.nemesis-go.sha256"
  if [[ ! -x "$CACHE_DIR/go/bin/go" ]] || [[ ! -f "$GO_STAMP" ]] || [[ "$(cat "$GO_STAMP" 2>/dev/null)" != "$GO_SHA256" ]]; then
    fetch_pinned "$GO_URL" "$GO_FILE" "$GO_SHA256"
    echo "[toolchain] Unpacking pinned rootless Go 1.27.5 atomically into $CACHE_DIR/go..."
    GO_TMP="$CACHE_DIR/go.tmp.$$"
    TMP_CLEANUP+=("$GO_TMP")
    rm -rf "$GO_TMP"
    mkdir -p "$GO_TMP"
    tar -xzf "$DL_DIR/$GO_FILE" -C "$GO_TMP"
    printf '%s\n' "$GO_SHA256" > "$GO_TMP/go/.nemesis-go.sha256"
    rm -rf "$CACHE_DIR/go"
    mv "$GO_TMP/go" "$CACHE_DIR/go"
    rm -rf "$GO_TMP"
  fi
  echo "[build] Compiling static CGO_ENABLED=0 targets/prometheus-tsdb-adapter..."
  (
    cd "$ROOT_DIR/targets/prometheus-tsdb-adapter"
    PATH="$CACHE_DIR/go/bin:$PATH" \
    GOPATH="$CACHE_DIR/gopath" \
    GOCACHE="$CACHE_DIR/gocache" \
    GOTOOLCHAIN=local \
    CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH=amd64 \
    GOAMD64=v1 \
    GOEXPERIMENT="" \
    GOFLAGS="-mod=readonly" \
      go build -trimpath -buildvcs=false -ldflags="-s -w" \
      -o "$PROMETHEUS_BIN" .
  )
fi

RUST_ADAPTERS_BIN="$ROOT_DIR/targets/rust-adapters/target/x86_64-unknown-linux-musl/release"
TANTIVY_BIN="$ROOT_DIR/targets/tantivy-adapter/target/x86_64-unknown-linux-musl/release/nemesis-tantivy-adapter"
TURSO_BIN="$ROOT_DIR/targets/turso-adapter/target/x86_64-unknown-linux-musl/release/nemesis-turso-adapter"

if [[ "$NEED_DISK_256M" -eq 1 ]]; then
  DISK_256="$CACHE_DIR/base-ext4-256m.img"
  if [[ ! -f "$DISK_256" ]]; then
    echo "[disk] Building deterministic 256 MiB ext4 base disk ($DISK_256)..."
    DISK_256_TMP="$DISK_256.tmp.$$"
    TMP_CLEANUP+=("$DISK_256_TMP")
    rm -f "$DISK_256_TMP"
    truncate -s 256M "$DISK_256_TMP"
    MKE2FS_CONFIG="$CACHE_DIR/host-tools/etc/mke2fs.conf" \
    SOURCE_DATE_EPOCH=1765929600 E2FSPROGS_FAKE_TIME=1765929600 TZ=UTC LC_ALL=C \
      "$CACHE_DIR/host-tools/lib/ld-musl-x86_64.so.1" \
      --library-path "$CACHE_DIR/host-tools/lib" \
      "$CACHE_DIR/host-tools/sbin/mke2fs" \
      -t ext4 -b 4096 \
      -O has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum \
      -E lazy_itable_init=0,lazy_journal_init=0,nodiscard,hash_seed=11111111-2222-4333-8444-555555555556,root_owner=0:0 \
      -U 11111111-2222-4333-8444-555555555557 \
      -F -q "$DISK_256_TMP"
    mv "$DISK_256_TMP" "$DISK_256"
  fi
fi

pack_one() {
  local name="$1"
  local stage="$STAGE_ROOT/$name"
  rm -rf "$stage"
  mkdir -p "$stage/bin"

  case "$name" in
    valkey)
      fetch_pinned "$VALKEY_URL" "$VALKEY_FILE" "$VALKEY_SHA256"
      cp "$RUST_ADAPTERS_BIN/valkey-adapter" "$stage/bin/nemesis-adapter"
      extract_apk "$DL_DIR/$VALKEY_FILE" "$stage" usr/bin/valkey-server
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
    qdrant)
      fetch_pinned "$QDRANT_URL" "$QDRANT_FILE" "$QDRANT_SHA256"
      cp "$RUST_ADAPTERS_BIN/qdrant-adapter" "$stage/bin/nemesis-adapter"
      tar -xzf "$DL_DIR/$QDRANT_FILE" -C "$stage/bin" qdrant
      ;;
    pg18)
      local raw="$STAGE_ROOT/pg18-raw"
      rm -rf "$raw"
      mkdir -p "$raw" "$stage/lib" "$stage/share"
      for entry in "${PG18_APKS[@]}"; do
        local apk="${entry%%:*}"
        local sha="${entry#*:}"
        fetch_pinned "$ALPINE_MAIN/$apk" "$apk" "$sha"
        extract_apk "$DL_DIR/$apk" "$raw"
      done
      cp "$RUST_ADAPTERS_BIN/pg18-adapter" "$stage/bin/nemesis-adapter"
      for b in postgres initdb pg_ctl psql; do
        local src
        src="$(find "$raw/usr" -type f -name "$b" | sort | sed -n '1p')"
        if [[ -z "$src" ]]; then
          echo "ERROR: missing required PostgreSQL 18 binary '$b' in extracted APKs" >&2
          exit 1
        fi
        cp "$src" "$stage/bin/$b"
      done
      for libdir in "$raw/usr/lib" "$raw/lib"; do
        if [[ -d "$libdir" ]]; then
          while IFS= read -r so; do
            cp -af "$so" "$stage/lib/"
          done < <(find "$libdir" -maxdepth 2 \( -name '*.so' -o -name '*.so.*' \) | sort)
        fi
      done
      [[ -d "$raw/usr/lib/postgresql18" ]] && cp -a "$raw/usr/lib/postgresql18" "$stage/lib/"
      [[ -d "$raw/usr/share/postgresql18" ]] && cp -a "$raw/usr/share/postgresql18" "$stage/share/"
      [[ -d "$raw/usr/share/icu" ]] && cp -a "$raw/usr/share/icu" "$stage/share/"
      rm -rf "$raw"
      ;;
    etcd-cluster)
      fetch_pinned "$ETCD_URL" "$ETCD_FILE" "$ETCD_SHA256"
      cp "$RUST_ADAPTERS_BIN/etcd-cluster-adapter" "$stage/bin/nemesis-adapter"
      tar -xzf "$DL_DIR/$ETCD_FILE" -C "$stage" etcd-v3.7.5-linux-amd64/etcd
      mv "$stage/etcd-v3.7.5-linux-amd64/etcd" "$stage/bin/etcd"
      rm -rf "$stage/etcd-v3.7.5-linux-amd64"
      ;;
    nats-cluster)
      fetch_pinned "$NATS_URL" "$NATS_FILE" "$NATS_SHA256"
      cp "$RUST_ADAPTERS_BIN/nats-cluster-adapter" "$stage/bin/nemesis-adapter"
      tar -xzf "$DL_DIR/$NATS_FILE" -C "$stage" nats-server-v2.15.4-linux-amd64/nats-server
      mv "$stage/nats-server-v2.15.4-linux-amd64/nats-server" "$stage/bin/nats-server"
      rm -rf "$stage/nats-server-v2.15.4-linux-amd64"
      ;;
    valkey-cluster)
      fetch_pinned "$VALKEY_URL" "$VALKEY_FILE" "$VALKEY_SHA256"
      cp "$RUST_ADAPTERS_BIN/valkey-cluster-adapter" "$stage/bin/nemesis-adapter"
      extract_apk "$DL_DIR/$VALKEY_FILE" "$stage" usr/bin/valkey-server usr/bin/valkey-check-aof
      mv "$stage/usr/bin/valkey-server" "$stage/bin/valkey-server"
      mv "$stage/usr/bin/valkey-check-aof" "$stage/bin/valkey-check-aof"
      rm -rf "$stage/usr"
      ;;
    prometheus-tsdb)
      cp "$PROMETHEUS_BIN" "$stage/bin/nemesis-adapter"
      ;;
    garage)
      fetch_pinned "$GARAGE_URL" "$GARAGE_FILE" "$GARAGE_SHA256"
      cp "$RUST_ADAPTERS_BIN/garage-adapter" "$stage/bin/nemesis-adapter"
      cp "$DL_DIR/$GARAGE_FILE" "$stage/bin/garage"
      ;;
    meilisearch)
      fetch_pinned "$MEILISEARCH_URL" "$MEILISEARCH_FILE" "$MEILISEARCH_SHA256"
      fetch_pinned "$DEBIAN_LIBC6_URL" "$DEBIAN_LIBC6_FILE" "$DEBIAN_LIBC6_SHA256"
      fetch_pinned "$DEBIAN_LIBGCC_URL" "$DEBIAN_LIBGCC_FILE" "$DEBIAN_LIBGCC_SHA256"
      cp "$RUST_ADAPTERS_BIN/meilisearch-adapter" "$stage/bin/nemesis-adapter"
      cp "$DL_DIR/$MEILISEARCH_FILE" "$stage/bin/meilisearch"
      mkdir -p "$stage/lib"
      extract_deb_libs "$DL_DIR/$DEBIAN_LIBC6_FILE" "$stage/lib" ld-linux-x86-64.so.2 libc.so.6 libm.so.6
      extract_deb_libs "$DL_DIR/$DEBIAN_LIBGCC_FILE" "$stage/lib" libgcc_s.so.1
      ;;
    weaviate)
      fetch_pinned "$WEAVIATE_URL" "$WEAVIATE_FILE" "$WEAVIATE_SHA256"
      cp "$RUST_ADAPTERS_BIN/weaviate-adapter" "$stage/bin/nemesis-adapter"
      tar -xzf "$DL_DIR/$WEAVIATE_FILE" -C "$stage/bin" weaviate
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
  if [[ -f "$CACHE_DIR/base-ext4-256m.img" ]]; then
    sha256sum ./*.img ../base-ext4-256m.img > manifest.sha256
  else
    sha256sum ./*.img > manifest.sha256
  fi
  cat manifest.sha256
)
