#!/usr/bin/env bash
# 100% Rootless, Hermetic, Byte-Reproducible, SHA-256 Pinned Guest Image Builder for Nemesis
# Produces byte-identical artifacts across rebuilds and Linux distros:
#   .nemesis-cache/guest/vmlinuz-virt        (Alpine Linux 7.3.9-0-virt kernel)
#   .nemesis-cache/guest/initramfs.cpio      (Normalized, reproducible Alpine 3.25.1 + 8 .ko + sqlite 3.54.1 + e2fsprogs + static musl guest-agent)
#   .nemesis-cache/guest/base-ext4-32m.img   (Deterministic 32 MiB ext4 built with pinned Alpine mke2fs 1.47.4, fixed timestamps/UUID/hash_seed)
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT_DIR/.nemesis-cache}"
DL_DIR="$CACHE_DIR/dl"
OUT_DIR="$CACHE_DIR/guest"
WORK_DIR="$CACHE_DIR/work-initramfs"

ALPINE_BASE="https://dl-cdn.alpinelinux.org/alpine/v3.25"
KVER="7.3.9-0-virt"

# Fixed build-reproducibility epoch and ext4 seeds (guarantee identical SHA-256 across rebuilds & hosts)
export SOURCE_DATE_EPOCH=1765929600
export E2FSPROGS_FAKE_TIME=1765929600
BASE_EXT4_UUID="11111111-2222-4333-8444-555555555555"
BASE_EXT4_HASH_SEED="22222222-3333-4444-8555-666666666666"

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

echo "[1/5] Fetching and verifying 12 pinned Alpine v3.25.1 artifacts..."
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

echo "[2/5] Building static musl nemesis-guest-agent (with remapped paths)..."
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

echo "[3/5] Extracting Alpine minirootfs, kernel, 8 decompressed .ko modules, sqlite, e2fsprogs..."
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
  libuuid-2.42.4-r3.apk; do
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

mkdir -p "$WORK_DIR/usr/local/bin" "$WORK_DIR/mnt/data" "$WORK_DIR/proc" "$WORK_DIR/sys" "$WORK_DIR/dev" "$WORK_DIR/tmp"
cp "$AGENT_BIN" "$WORK_DIR/usr/local/bin/nemesis-guest-agent"
chmod 0755 "$WORK_DIR/usr/local/bin/nemesis-guest-agent"

# Hardened minimal PID-1 /init:
# - Fails loudly on insmod error
# - Waits up to 5s for /dev/vda AND virtio-serial port nemesis.ctl (+ /dev node)
# - Runs umount ONLY on clean agent exit (code 0), never masking unexpected crash dirty buffers
cat > "$WORK_DIR/init" <<'EOF'
#!/bin/sh
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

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

# Wait up to 5s for /dev/vda (accommodates TCG -icount boots)
i=0
while [ ! -b /dev/vda ] && [ "$i" -lt 1000 ]; do
  usleep 5000 2>/dev/null || sleep 1
  i=$((i + 1))
done
if [ ! -b /dev/vda ]; then
  echo "NEMESIS_INIT_FATAL: /dev/vda did not appear within 5s"
  reboot -f
  exit 1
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

MOUNT_ERR="$(mount -t ext4 -o barrier=1,data=ordered,errors=remount-ro /dev/vda /mnt/data 2>&1)"
MOUNT_RC=$?

if [ "$MOUNT_RC" -eq 0 ]; then
  /usr/local/bin/nemesis-guest-agent --ctl "$CTL_DEV" --data /mnt/data
  AGENT_RC=$?
else
  /usr/local/bin/nemesis-guest-agent --ctl "$CTL_DEV" --data /mnt/data --mount-failed "$MOUNT_ERR"
  AGENT_RC=$?
fi

# Only unmount cleanly when guest agent exited cleanly via Shutdown RPC (rc=0)
if [ "$AGENT_RC" -eq 0 ]; then
  umount /mnt/data 2>/dev/null || true
fi
reboot -f
exit 1
EOF
chmod 0755 "$WORK_DIR/init"

rm -rf "$WORK_DIR/usr/share/man" "$WORK_DIR/usr/share/doc" "$WORK_DIR/var/cache/apk" "$CACHE_DIR/work-kernel"

echo "[4/5] Creating deterministic 32 MiB ext4 base disk with PINNED Alpine mke2fs 1.47.4..."
EMPTY_DIR="$CACHE_DIR/empty-ext4"
rm -rf "$EMPTY_DIR"
mkdir -p "$EMPTY_DIR"
touch -h -d "@$SOURCE_DATE_EPOCH" "$EMPTY_DIR"
BASE_IMG="$OUT_DIR/base-ext4-32m.img"
BASE_TMP="$OUT_DIR/base-ext4-32m.img.tmp"
rm -f "$BASE_TMP"
truncate -s 32M "$BASE_TMP"

# Run the pinned Alpine e2fsprogs 1.47.4 mke2fs via Alpine's musl dynamic loader
# so host distro e2fsprogs versions & /etc/mke2fs.conf can NEVER cause SHA-256 drift!
MKE2FS_CONFIG="$WORK_DIR/etc/mke2fs.conf" \
  "$WORK_DIR/lib/ld-musl-x86_64.so.1" \
  --library-path "$WORK_DIR/lib:$WORK_DIR/usr/lib" \
  "$WORK_DIR/sbin/mke2fs" \
  -t ext4 -b 4096 \
  -O has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum \
  -J size=4 \
  -E "lazy_itable_init=0,lazy_journal_init=0,nodiscard,hash_seed=$BASE_EXT4_HASH_SEED,root_owner=0:0" \
  -U "$BASE_EXT4_UUID" \
  -d "$EMPTY_DIR" \
  -F -q "$BASE_TMP"
mv "$BASE_TMP" "$BASE_IMG"
rm -rf "$EMPTY_DIR"

echo "[5/5] Normalizing timestamps/ownership and packing reproducible initramfs.cpio..."
find "$WORK_DIR" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
(
  cd "$WORK_DIR"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible -R 0:0 --quiet > "$OUT_DIR/initramfs.cpio.tmp"
)
mv "$OUT_DIR/initramfs.cpio.tmp" "$OUT_DIR/initramfs.cpio"
rm -rf "$WORK_DIR"

echo "=== Guest Build Complete ==="
ls -lh "$OUT_DIR/vmlinuz-virt" "$OUT_DIR/initramfs.cpio" "$OUT_DIR/base-ext4-32m.img"
(
  cd "$OUT_DIR"
  sha256sum vmlinuz-virt initramfs.cpio base-ext4-32m.img > manifest.sha256
  cat manifest.sha256
)
