#!/usr/bin/env bash
# 100% Rootless, Hermetic, Byte-Reproducible, SHA-256 Pinned Guest Image Builder for Nemesis
# Produces byte-identical artifacts across rebuilds and Linux distros:
#   .nemesis-cache/guest/vmlinuz-virt        (Alpine Linux 7.3.9-0-virt kernel)
#   .nemesis-cache/guest/initramfs.cpio      (Normalized, reproducible Alpine 3.25.1 + 8 .ko + sqlite 3.54.1 + e2fsprogs + libstdc++/libgcc + static musl guest-agent)
#   .nemesis-cache/guest/base-ext4-32m.img   (Deterministic 32 MiB ext4 built with pinned Alpine mke2fs 1.47.4, fixed timestamps/UUID/hash_seed)
#   .nemesis-cache/guest/tools-duckdb.img    (Deterministic read-only ext4 disk with official upstream DuckDB v2.0.1 musl CLI, mounted at /mnt/tools via /dev/vdb)
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT_DIR/.nemesis-cache}"
DL_DIR="$CACHE_DIR/dl"
OUT_DIR="$CACHE_DIR/guest"
WORK_DIR="$CACHE_DIR/work-initramfs"

ALPINE_BASE="https://dl-cdn.alpinelinux.org/alpine/v3.25"
DUCKDB_URL="https://github.com/duckdb/duckdb/releases/download/v2.0.1/duckdb-cli-linux-amd64-musl.tar.gz"
DUCKDB_TAR="duckdb-cli-v2.0.1-linux-amd64-musl.tar.gz"
DUCKDB_SHA256="a4b71ca703c143b1ee198a1d2d4c49778fc6660157098782acb94973a3ebcea1"
KVER="7.3.9-0-virt"

# Fixed build-reproducibility epoch and ext4 seeds (guarantee identical SHA-256 across rebuilds & hosts)
export SOURCE_DATE_EPOCH=1765929600
export E2FSPROGS_FAKE_TIME=1765929600
BASE_EXT4_UUID="11111111-2222-4333-8444-555555555555"
BASE_EXT4_HASH_SEED="22222222-3333-4444-8555-666666666666"
DUCKDB_TOOLS_UUID="33333333-4444-4555-8666-777777777777"
DUCKDB_TOOLS_HASH_SEED="44444444-5555-4666-8777-888888888888"

mkdir -p "$DL_DIR" "$OUT_DIR"

# Pinned Alpine v3.25.1 artifacts + verified SHA-256 checksums
ARTIFACTS=(
  "releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz|b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53"
  "main/x86_64/linux-virt-7.3.9-r0.apk|e773b4a1143447d6df88c716e9e4cc54c96edba3c7eb622849bdb5d88dcc8310"
  "main/x86_64/sqlite-3.54.1-r1.apk|6f6d6fbb5ce1c86d2341937de4c87427afbc20b9c93bbed5e65372f4e9bad27b"
  "main/x86_64/readline-8.3.3-r1.apk|066658219a8e18f88abefff0dd71d44fabf30b65acb5ed28de03d56edc1d117a"
  "main/x86_64/libncursesw-6.6_p20261114-r0.apk|8b587a65d09ecbd5d83ad02bec88eaacf7c7420539bf4a8597b42c541216dceb"
  "main/x86_64/ncurses-terminfo-base-6.6_p20261114-r0.apk|6649525d0ab6e6e0654b7a91b06295e72b97e79cd9b875280680f6fc6a687f4b"
  "main/x86_64/e2fsprogs-1.47.4-r0.apk|36aee186fa374692a3450e36da5aad3c89730a26bed9c12721514ba76c07b8d9"
  "main/x86_64/e2fsprogs-libs-1.47.4-r0.apk|fcb06a8568fda76828ce397e9b521cb30161adb9d9aebb93fd32784caaf810d5"
  "main/x86_64/libblkid-2.42.4-r3.apk|8d8dba04a09fb82112933432d3e254b6a11a4f12022da3845eb4a50772a7e03a"
  "main/x86_64/libcom_err-1.47.4-r0.apk|cabba48c794d9cf74f74b6d2455c3337ccda190aa328e3ddc51f3c920b72a1cf"
  "main/x86_64/libeconf-0.8.8-r0.apk|fc55659af035ee48370ec45d60e14d4c5d4aa332fd9836663216e96663fce587"
  "main/x86_64/libuuid-2.42.4-r3.apk|d1a8276a8f57514f5a35dc8fca7b6ecea109ce5f6e228ebd6278eca5aa8ec561"
  "main/x86_64/libgcc-15.2.0-r9.apk|fa47fc50c5b1e8d99a4419203b64042d8c022e2d51d53c3770e3931a0ee68c16"
  "main/x86_64/libstdc++-15.2.0-r9.apk|f4929ec367086be137ccf13149faae1675e3a6d5affaa9ed3bb21d8202c3f37f"
)

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: SHA-256 mismatch for $file" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    rm -f "$file"
    exit 1
  fi
}

echo "[1/6] Fetching and verifying 14 pinned Alpine v3.25.1 artifacts + official DuckDB v2.0.1..."
for item in "${ARTIFACTS[@]}"; do
  rel="${item%%|*}"
  expected="${item##*|}"
  fname="$(basename "$rel")"
  dest="$DL_DIR/$fname"
  if [[ ! -f "$dest" ]]; then
    echo "  downloading $fname..."
    curl -sSfL --retry 3 "$ALPINE_BASE/$rel" -o "$dest.tmp"
    mv "$dest.tmp" "$dest"
  fi
  verify_sha256 "$dest" "$expected"
done

DUCK_DEST="$DL_DIR/$DUCKDB_TAR"
if [[ ! -f "$DUCK_DEST" ]]; then
  echo "  downloading $DUCKDB_TAR..."
  curl -sSfL --retry 3 "$DUCKDB_URL" -o "$DUCK_DEST.tmp"
  mv "$DUCK_DEST.tmp" "$DUCK_DEST"
fi
verify_sha256 "$DUCK_DEST" "$DUCKDB_SHA256"

echo "[2/6] Building static musl nemesis-guest-agent (with remapped paths)..."
export PATH="$HOME/.cargo/bin:$PATH"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTFLAGS="--remap-path-prefix=$ROOT_DIR=/nemesis --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$HOME=/home/build" \
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" \
  --release --target x86_64-unknown-linux-musl -p nemesis-guest-agent
AGENT_BIN="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/nemesis-guest-agent"
if [[ ! -x "$AGENT_BIN" ]]; then
  echo "ERROR: expected static guest agent at $AGENT_BIN" >&2
  exit 1
fi

echo "[3/6] Extracting Alpine minirootfs, kernel, 8 decompressed .ko modules, sqlite, e2fsprogs, libstdc++..."
rm -rf "$WORK_DIR" "$CACHE_DIR/work-kernel"
mkdir -p "$WORK_DIR" "$CACHE_DIR/work-kernel"

tar -xzf "$DL_DIR/alpine-minirootfs-3.25.1-x86_64.tar.gz" -C "$WORK_DIR"

extract_apk() {
  local apk="$1"
  local target="$2"
  tar --warning=no-unknown-keyword -ixzf "$apk" -C "$target" \
    --exclude='.PKGINFO' --exclude='.SIGN.*' --exclude='.trigger'
}

extract_apk "$DL_DIR/linux-virt-7.3.9-r0.apk" "$CACHE_DIR/work-kernel"
cp "$CACHE_DIR/work-kernel/boot/vmlinuz-virt" "$OUT_DIR/vmlinuz-virt.tmp"
mv "$OUT_DIR/vmlinuz-virt.tmp" "$OUT_DIR/vmlinuz-virt"

for pkg in \
  sqlite-3.54.1-r1.apk \
  readline-8.3.3-r1.apk \
  libncursesw-6.6_p20261114-r0.apk \
  ncurses-terminfo-base-6.6_p20261114-r0.apk \
  e2fsprogs-1.47.4-r0.apk \
  e2fsprogs-libs-1.47.4-r0.apk \
  libblkid-2.42.4-r3.apk \
  libcom_err-1.47.4-r0.apk \
  libeconf-0.8.8-r0.apk \
  libuuid-2.42.4-r3.apk \
  libgcc-15.2.0-r9.apk \
  libstdc++-15.2.0-r9.apk; do
  extract_apk "$DL_DIR/$pkg" "$WORK_DIR"
done

MOD_SRC="$CACHE_DIR/work-kernel/lib/modules/$KVER/kernel"
MOD_DST="$WORK_DIR/lib/modules/nemesis"
mkdir -p "$MOD_DST"

MODULES=(
  "drivers/block/virtio_blk.ko.gz"
  "lib/crc/crc16.ko.gz"
  "fs/mbcache.ko.gz"
  "fs/jbd2/jbd2.ko.gz"
  "fs/ext4/ext4.ko.gz"
  "net/core/failover.ko.gz"
  "drivers/net/net_failover.ko.gz"
  "drivers/net/virtio_net.ko.gz"
)

for mod in "${MODULES[@]}"; do
  base="$(basename "$mod" .gz)"
  gzip -dc "$MOD_SRC/$mod" > "$MOD_DST/$base"
  chmod 0644 "$MOD_DST/$base"
done

mkdir -p "$WORK_DIR/usr/local/bin" "$WORK_DIR/mnt/data" "$WORK_DIR/mnt/data2" "$WORK_DIR/mnt/tools" "$WORK_DIR/proc" "$WORK_DIR/sys" "$WORK_DIR/dev" "$WORK_DIR/tmp"
cp "$AGENT_BIN" "$WORK_DIR/usr/local/bin/nemesis-guest-agent"
chmod 0755 "$WORK_DIR/usr/local/bin/nemesis-guest-agent"

# Hardened minimal PID-1 /init:
# - Fails loudly on insmod error
# - Waits up to 5s for /dev/vda AND virtio-serial port nemesis.ctl (+ /dev node)
# - If optional read-only /dev/vdb (tools disk, e.g. DuckDB v2.0.1) is attached, mounts it ro at /mnt/tools
# - Runs umount ONLY on clean agent exit (code 0), never masking unexpected crash dirty buffers
cat > "$WORK_DIR/init" <<'EOF'
#!/bin/sh
export PATH=/mnt/tools/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

for m in virtio_blk crc16 mbcache jbd2 ext4; do
  if ! insmod "/lib/modules/nemesis/$m.ko"; then
    echo "NEMESIS_INIT_FATAL: insmod $m.ko failed"
    reboot -f
    exit 1
  fi
done

# Discover data disk (serial=nemesis-data), optional 2nd data disk (serial=nemesis-data2),
# and optional read-only tools disk (serial=nemesis-tools) dynamically via /sys/block/vd*/serial
# so virtio-mmio slot order can NEVER swap vda/vdb/vdc!
CMDLINE=" $(cat /proc/cmdline 2>/dev/null || true) "
EXPECT_TOOLS=0
EXPECT_DATA2=0
NODE_ID=""
case "$CMDLINE" in
  *" nemesis.expect_tools=1 "*) EXPECT_TOOLS=1 ;;
esac
case "$CMDLINE" in
  *" nemesis.expect_data2=1 "*) EXPECT_DATA2=1 ;;
esac
for tok in $CMDLINE; do
  case "$tok" in
    nemesis.node_id=*) NODE_ID="${tok#nemesis.node_id=}" ;;
  esac
done

# Always bring up loopback for local daemons (e.g., Valkey/HTTP adapters)
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true

# Conditional virtio-net setup ONLY when nemesis.node_id=<N> is set (zero overhead on single-node runs!)
NODE_FLAG=""
if [ -n "$NODE_ID" ]; then
  for nm in failover net_failover virtio_net; do
    if ! insmod "/lib/modules/nemesis/$nm.ko"; then
      echo "NEMESIS_INIT_FATAL: insmod $nm.ko failed"
      reboot -f
      exit 1
    fi
  done
  ni=0
  while [ ! -d /sys/class/net/eth0 ] && [ "$ni" -lt 1000 ]; do
    usleep 5000 2>/dev/null || sleep 1
    ni=$((ni + 1))
  done
  if [ ! -d /sys/class/net/eth0 ]; then
    echo "NEMESIS_INIT_FATAL: virtio-net eth0 did not appear within 5s"
    reboot -f
    exit 1
  fi
  ip addr add "10.77.0.${NODE_ID}/24" dev eth0 2>/dev/null || ifconfig eth0 "10.77.0.${NODE_ID}" netmask 255.255.255.0 up
  ip link set eth0 up 2>/dev/null || true
  NODE_FLAG="--node-id $NODE_ID"
fi

DATA_DEV=""
DATA_NAME=""
DATA2_DEV=""
DATA2_NAME=""
TOOLS_DEV=""
i=0
while [ "$i" -lt 1000 ]; do
  for d in /sys/block/vd*; do
    [ -r "$d/serial" ] || continue
    ser="$(cat "$d/serial" 2>/dev/null || true)"
    bname="$(basename "$d")"
    if [ "$ser" = "nemesis-data" ] && [ -b "/dev/$bname" ]; then
      DATA_DEV="/dev/$bname"
      DATA_NAME="$bname"
    elif [ "$ser" = "nemesis-data2" ] && [ -b "/dev/$bname" ]; then
      DATA2_DEV="/dev/$bname"
      DATA2_NAME="$bname"
    elif [ "$ser" = "nemesis-tools" ] && [ -b "/dev/$bname" ]; then
      TOOLS_DEV="/dev/$bname"
    fi
  done
  if [ -n "$DATA_DEV" ] \
    && { [ "$EXPECT_TOOLS" -eq 0 ] || [ -n "$TOOLS_DEV" ]; } \
    && { [ "$EXPECT_DATA2" -eq 0 ] || [ -n "$DATA2_DEV" ]; }; then
    break
  fi
  usleep 5000 2>/dev/null || sleep 1
  i=$((i + 1))
done
if [ -z "$DATA_DEV" ]; then
  echo "NEMESIS_INIT_FATAL: block device serial=nemesis-data did not appear within 5s"
  reboot -f
  exit 1
fi
if [ "$EXPECT_TOOLS" -eq 1 ] && [ -z "$TOOLS_DEV" ]; then
  echo "NEMESIS_INIT_FATAL: expected tools disk serial=nemesis-tools did not appear within 5s"
  reboot -f
  exit 1
fi
if [ "$EXPECT_DATA2" -eq 1 ] && [ -z "$DATA2_DEV" ]; then
  echo "NEMESIS_INIT_FATAL: expected 2nd data disk serial=nemesis-data2 did not appear within 5s"
  reboot -f
  exit 1
fi

TOOLS_FLAG=""
if [ -n "$TOOLS_DEV" ]; then
  if ! mount -t ext4 -o ro "$TOOLS_DEV" /mnt/tools; then
    echo "NEMESIS_INIT_FATAL: failed to mount read-only tools disk $TOOLS_DEV"
    reboot -f
    exit 1
  fi
  TOOLS_FLAG="--tools-mounted"
fi

DATA2_FLAG=""
if [ -n "$DATA2_DEV" ]; then
  if mount -t ext4 -o barrier=1,data=ordered,errors=remount-ro "$DATA2_DEV" /mnt/data2 2>/dev/null; then
    DATA2_FLAG="--data2-mounted --block-name2 $DATA2_NAME"
  fi
fi

# Discover virtio-serial port named "nemesis.ctl" dynamically (may be vport1p1!)
CTL_DEV=""
i=0
while [ -z "$CTL_DEV" ] && [ "$i" -lt 1000 ]; do
  for p in /sys/class/virtio-ports/vport*; do
    if [ -r "$p/name" ] && [ "$(cat "$p/name")" = "nemesis.ctl" ]; then
      cand="/dev/$(basename "$p")"
      if [ -c "$cand" ]; then
        CTL_DEV="$cand"
        break
      fi
    fi
  done
  if [ -z "$CTL_DEV" ]; then
    usleep 5000 2>/dev/null || sleep 1
    i=$((i + 1))
  fi
done

if [ -z "$CTL_DEV" ]; then
  echo "NEMESIS_INIT_FATAL: virtio-serial port nemesis.ctl did not appear"
  reboot -f
  exit 1
fi

MOUNT_ERR="$(mount -t ext4 -o barrier=1,data=ordered,errors=remount-ro "$DATA_DEV" /mnt/data 2>&1)"
MOUNT_RC=$?

if [ "$MOUNT_RC" -eq 0 ]; then
  /usr/local/bin/nemesis-guest-agent --ctl "$CTL_DEV" --data /mnt/data --block-name "$DATA_NAME" $TOOLS_FLAG $DATA2_FLAG $NODE_FLAG
  AGENT_RC=$?
else
  /usr/local/bin/nemesis-guest-agent --ctl "$CTL_DEV" --data /mnt/data --block-name "$DATA_NAME" $TOOLS_FLAG $DATA2_FLAG $NODE_FLAG --mount-failed "$MOUNT_ERR"
  AGENT_RC=$?
fi

if [ "$AGENT_RC" -eq 0 ]; then
  umount /mnt/data2 2>/dev/null || true
  umount /mnt/data 2>/dev/null || true
fi
reboot -f
exit 1
EOF
chmod 0755 "$WORK_DIR/init"

rm -rf "$WORK_DIR/usr/share/man" "$WORK_DIR/usr/share/doc" "$WORK_DIR/var/cache/apk" "$CACHE_DIR/work-kernel"

run_pinned_mke2fs() {
  MKE2FS_CONFIG="$WORK_DIR/etc/mke2fs.conf" \
    "$WORK_DIR/lib/ld-musl-x86_64.so.1" \
    --library-path "$WORK_DIR/lib:$WORK_DIR/usr/lib" \
    "$WORK_DIR/sbin/mke2fs" "$@"
}

echo "[4/6] Creating deterministic 32 MiB ext4 base disk with PINNED Alpine mke2fs 1.47.4..."
EMPTY_DIR="$CACHE_DIR/empty-ext4"
rm -rf "$EMPTY_DIR"
mkdir -p "$EMPTY_DIR"
touch -h -d "@$SOURCE_DATE_EPOCH" "$EMPTY_DIR"
BASE_IMG="$OUT_DIR/base-ext4-32m.img"
BASE_TMP="$OUT_DIR/base-ext4-32m.img.tmp"
rm -f "$BASE_TMP"
truncate -s 32M "$BASE_TMP"
run_pinned_mke2fs \
  -t ext4 -b 4096 \
  -O has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum \
  -J size=4 \
  -E "lazy_itable_init=0,lazy_journal_init=0,nodiscard,hash_seed=$BASE_EXT4_HASH_SEED,root_owner=0:0" \
  -U "$BASE_EXT4_UUID" \
  -d "$EMPTY_DIR" \
  -F -q "$BASE_TMP"
mv "$BASE_TMP" "$BASE_IMG"
rm -rf "$EMPTY_DIR"

echo "[5/6] Creating deterministic read-only DuckDB v2.0.1 tools disk (tools-duckdb.img)..."
DUCK_STAGE="$CACHE_DIR/work-tools-duckdb"
rm -rf "$DUCK_STAGE"
mkdir -p "$DUCK_STAGE/bin"
tar -xzf "$DUCK_DEST" -C "$DUCK_STAGE/bin" duckdb
chmod 0755 "$DUCK_STAGE/bin/duckdb"
find "$DUCK_STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
TOOLS_IMG="$OUT_DIR/tools-duckdb.img"
TOOLS_TMP="$OUT_DIR/tools-duckdb.img.tmp"
rm -f "$TOOLS_TMP"
truncate -s 84M "$TOOLS_TMP"
run_pinned_mke2fs \
  -t ext4 -b 4096 \
  -O ^has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum \
  -E "lazy_itable_init=0,nodiscard,hash_seed=$DUCKDB_TOOLS_HASH_SEED,root_owner=0:0" \
  -U "$DUCKDB_TOOLS_UUID" \
  -d "$DUCK_STAGE" \
  -F -q "$TOOLS_TMP"
mv "$TOOLS_TMP" "$TOOLS_IMG"
rm -rf "$DUCK_STAGE"

# Stage pinned Alpine mke2fs 1.47.4 + musl loader into .nemesis-cache/host-tools for `nemesis pack`
HOST_TOOLS="$CACHE_DIR/host-tools"
rm -rf "$HOST_TOOLS"
mkdir -p "$HOST_TOOLS/lib" "$HOST_TOOLS/sbin" "$HOST_TOOLS/etc"
cp -a "$WORK_DIR/lib/ld-musl-x86_64.so.1" "$HOST_TOOLS/lib/"
cp -a "$WORK_DIR/lib"/lib*.so* "$HOST_TOOLS/lib/" 2>/dev/null || true
cp -a "$WORK_DIR/usr/lib"/lib*.so* "$HOST_TOOLS/lib/" 2>/dev/null || true
cp -a "$WORK_DIR/sbin/mke2fs" "$HOST_TOOLS/sbin/"
cp -a "$WORK_DIR/etc/mke2fs.conf" "$HOST_TOOLS/etc/"

echo "[6/6] Normalizing timestamps/ownership and packing reproducible initramfs.cpio..."
find "$WORK_DIR" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
(
  cd "$WORK_DIR"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible -R 0:0 --quiet > "$OUT_DIR/initramfs.cpio.tmp"
)
mv "$OUT_DIR/initramfs.cpio.tmp" "$OUT_DIR/initramfs.cpio"
rm -rf "$WORK_DIR"

echo "=== Guest Build Complete ==="
ls -lh "$OUT_DIR/vmlinuz-virt" "$OUT_DIR/initramfs.cpio" "$OUT_DIR/base-ext4-32m.img" "$OUT_DIR/tools-duckdb.img"
(
  cd "$OUT_DIR"
  sha256sum vmlinuz-virt initramfs.cpio base-ext4-32m.img tools-duckdb.img > manifest.sha256
  cat manifest.sha256
)
