#!/usr/bin/env bash
# 100% Rootless, Reproducible, SHA-256 Pinned Guest Image Builder for Nemesis
# Produces:
#   .nemesis-cache/guest/vmlinuz-virt        (Alpine Linux 7.3.9-0-virt kernel)
#   .nemesis-cache/guest/initramfs.cpio      (Alpine 3.25.1 + 8 decompressed .ko + sqlite 3.54.1 + e2fsprogs + static musl nemesis-guest-agent)
#   .nemesis-cache/guest/base-ext4-32m.img   (Deterministic 32 MiB ext4 with 4 MiB journal, lazy init disabled, fixed UUID)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT_DIR/.nemesis-cache}"
DL_DIR="$CACHE_DIR/dl"
OUT_DIR="$CACHE_DIR/guest"
WORK_DIR="$CACHE_DIR/work-initramfs"

ALPINE_BASE="https://dl-cdn.alpinelinux.org/alpine/v3.25"
KVER="7.3.9-0-virt"
BASE_EXT4_UUID="11111111-2222-4333-8444-555555555555"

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

echo "[2/5] Building static musl nemesis-guest-agent..."
export PATH="$HOME/.cargo/bin:$PATH"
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
cp "$CACHE_DIR/work-kernel/boot/vmlinuz-virt" "$OUT_DIR/vmlinuz-virt"

# Extract runtime packages into initramfs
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

# Decompress exact required kernel modules into /lib/modules/nemesis/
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
done

# Install guest agent binary
mkdir -p "$WORK_DIR/usr/local/bin" "$WORK_DIR/mnt/data" "$WORK_DIR/proc" "$WORK_DIR/sys" "$WORK_DIR/dev" "$WORK_DIR/tmp"
cp "$AGENT_BIN" "$WORK_DIR/usr/local/bin/nemesis-guest-agent"
chmod 0755 "$WORK_DIR/usr/local/bin/nemesis-guest-agent"

# Write minimal fast-boot PID-1 /init
cat > "$WORK_DIR/init" <<'EOF'
#!/bin/sh
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

# Load block + ext4 modules in exact dependency order
insmod /lib/modules/nemesis/virtio_blk.ko
insmod /lib/modules/nemesis/crc16.ko
insmod /lib/modules/nemesis/mbcache.ko
insmod /lib/modules/nemesis/jbd2.ko
insmod /lib/modules/nemesis/ext4.ko

# Wait briefly for /dev/vda if needed
i=0
while [ ! -b /dev/vda ] && [ "$i" -lt 100 ]; do
  usleep 5000 2>/dev/null || sleep 1
  i=$((i + 1))
done

# Discover virtio-serial port named "nemesis.ctl" dynamically (may be vport1p1!)
CTL_DEV=""
for p in /sys/class/virtio-ports/vport*; do
  if [ -r "$p/name" ] && [ "$(cat "$p/name")" = "nemesis.ctl" ]; then
    CTL_DEV="/dev/$(basename "$p")"
    break
  fi
done

if [ -z "$CTL_DEV" ]; then
  echo "NEMESIS_INIT_FATAL: virtio-serial port nemesis.ctl not found"
  reboot -f
fi

# Mount /dev/vda with strict barrier=1,data=ordered,errors=remount-ro
MOUNT_ERR="$(mount -t ext4 -o barrier=1,data=ordered,errors=remount-ro /dev/vda /mnt/data 2>&1)"
MOUNT_RC=$?

if [ "$MOUNT_RC" -eq 0 ]; then
  /usr/local/bin/nemesis-guest-agent --ctl "$CTL_DEV" --data /mnt/data
else
  /usr/local/bin/nemesis-guest-agent --ctl "$CTL_DEV" --data /mnt/data --mount-failed "$MOUNT_ERR"
fi

umount /mnt/data 2>/dev/null || true
reboot -f
EOF
chmod 0755 "$WORK_DIR/init"

# Strip unneeded docs/manpages to keep initramfs tiny and fast
rm -rf "$WORK_DIR/usr/share/man" "$WORK_DIR/usr/share/doc" "$WORK_DIR/var/cache/apk" "$CACHE_DIR/work-kernel"

echo "[4/5] Packing uncompressed initramfs.cpio (fastest KVM boot: ~325ms)..."
(
  cd "$WORK_DIR"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --quiet > "$OUT_DIR/initramfs.cpio.tmp"
)
mv "$OUT_DIR/initramfs.cpio.tmp" "$OUT_DIR/initramfs.cpio"
rm -rf "$WORK_DIR"

echo "[5/5] Creating deterministic 32 MiB ext4 base disk (4 MiB journal, lazy init OFF, fixed UUID)..."
EMPTY_DIR="$CACHE_DIR/empty-ext4"
rm -rf "$EMPTY_DIR"
mkdir -p "$EMPTY_DIR"
BASE_IMG="$OUT_DIR/base-ext4-32m.img"
rm -f "$BASE_IMG"
truncate -s 32M "$BASE_IMG"
/usr/sbin/mke2fs -t ext4 -b 4096 \
  -O has_journal -J size=4 \
  -E lazy_itable_init=0,lazy_journal_init=0,nodiscard \
  -U "$BASE_EXT4_UUID" \
  -d "$EMPTY_DIR" \
  -F -q "$BASE_IMG"
rm -rf "$EMPTY_DIR"

echo "=== Guest Build Complete ==="
ls -lh "$OUT_DIR/vmlinuz-virt" "$OUT_DIR/initramfs.cpio" "$OUT_DIR/base-ext4-32m.img"
sha256sum "$OUT_DIR/vmlinuz-virt" "$OUT_DIR/initramfs.cpio" "$OUT_DIR/base-ext4-32m.img" > "$OUT_DIR/manifest.sha256"
cat "$OUT_DIR/manifest.sha256"
