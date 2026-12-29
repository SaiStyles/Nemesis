#!/usr/bin/env bash
# 100% Rootless, Hermetic, Byte-Reproducible, SHA-256 Pinned Guest Image Builder for Nemesis
# Produces byte-identical artifacts across rebuilds and Linux distros:
#   .nemesis-cache/guest/vmlinuz-virt        (Alpine Linux 7.3.11-0-virt kernel)
#   .nemesis-cache/guest/initramfs.cpio      (Normalized, reproducible Alpine 3.25.1 + 8 .ko + sqlite 3.54.1 + e2fsprogs + libstdc++/libgcc + static musl guest-agent)
#   .nemesis-cache/guest/base-ext4-32m.img   (Deterministic 32 MiB ext4 built with pinned Alpine mke2fs 1.47.4, fixed timestamps/UUID/hash_seed)
#   .nemesis-cache/guest/tools-duckdb.img    (Deterministic read-only ext4 disk with official upstream DuckDB v2.0.1 musl CLI, mounted at /mnt/tools via /dev/vdb)
set -euo pipefail
umask 022
export TZ=UTC
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${NEMESIS_CACHE_DIR:-$ROOT_DIR/.nemesis-cache}"
DL_DIR="$CACHE_DIR/dl"
OUT_DIR="$CACHE_DIR/guest"
WORK_DIR="$CACHE_DIR/work-initramfs"

ALPINE_BASE="https://dl-cdn.alpinelinux.org/alpine/v3.25"
DUCKDB_URL="https://github.com/duckdb/duckdb/releases/download/v2.0.1/duckdb-cli-linux-amd64-musl.tar.gz"
DUCKDB_TAR="duckdb-cli-v2.0.1-linux-amd64-musl.tar.gz"
DUCKDB_SHA256="a4b71ca703c143b1ee198a1d2d4c49778fc6660157098782acb94973a3ebcea1"
KVER="7.3.11-0-virt"

# Fixed build-reproducibility epoch and ext4 seeds (guarantee identical SHA-256 across rebuilds & hosts)
export SOURCE_DATE_EPOCH=1765929600
export E2FSPROGS_FAKE_TIME=1765929600
BASE_EXT4_UUID="11111111-2222-4333-8444-555555555555"
BASE_EXT4_HASH_SEED="22222222-3333-4444-8555-666666666666"
BASE_XFS_UUID="55555555-6666-4777-8888-999999999999"
DUCKDB_TOOLS_UUID="33333333-4444-4555-8666-777777777777"
DUCKDB_TOOLS_HASH_SEED="44444444-5555-4666-8777-888888888888"

mkdir -p "$DL_DIR" "$OUT_DIR"

# Pinned Alpine v3.25.1 artifacts + verified SHA-256 checksums
ARTIFACTS=(
  "releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz|b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53"
  "main/x86_64/linux-virt-7.3.11-r0.apk|f74b08817b02fba8ec093c3c56f637b40bc6e059fc4543b404e67883f63654b6"
  "main/x86_64/sqlite-3.54.1-r1.apk|6f6d6fbb5ce1c86d2341937de4c87427afbc20b9c93bbed5e65372f4e9bad27b"
  "main/x86_64/readline-8.3.3-r1.apk|066658219a8e18f88abefff0dd71d44fabf30b65acb5ed28de03d56edc1d117a"
  "main/x86_64/libncursesw-6.6_p20261114-r0.apk|8b587a65d09ecbd5d83ad02bec88eaacf7c7420539bf4a8597b42c541216dceb"
  "main/x86_64/ncurses-terminfo-base-6.6_p20261114-r0.apk|6649525d0ab6e6e0654b7a91b06295e72b97e79cd9b875280680f6fc6a687f4b"
  "main/x86_64/e2fsprogs-1.47.4-r0.apk|36aee186fa374692a3450e36da5aad3c89730a26bed9c12721514ba76c07b8d9"
  "main/x86_64/e2fsprogs-extra-1.47.4-r0.apk|35fef2a2f928d0ea2cf0eaba9096cf0c81a4abc7e71efc64b357577f0760814c"
  "main/x86_64/e2fsprogs-libs-1.47.4-r0.apk|fcb06a8568fda76828ce397e9b521cb30161adb9d9aebb93fd32784caaf810d5"
  "main/x86_64/libblkid-2.42.4-r3.apk|8d8dba04a09fb82112933432d3e254b6a11a4f12022da3845eb4a50772a7e03a"
  "main/x86_64/libcom_err-1.47.4-r0.apk|cabba48c794d9cf74f74b6d2455c3337ccda190aa328e3ddc51f3c920b72a1cf"
  "main/x86_64/libeconf-0.8.8-r0.apk|fc55659af035ee48370ec45d60e14d4c5d4aa332fd9836663216e96663fce587"
  "main/x86_64/libuuid-2.42.4-r3.apk|d1a8276a8f57514f5a35dc8fca7b6ecea109ce5f6e228ebd6278eca5aa8ec561"
  "main/x86_64/libgcc-15.2.0-r9.apk|fa47fc50c5b1e8d99a4419203b64042d8c022e2d51d53c3770e3931a0ee68c16"
  "main/x86_64/libstdc++-15.2.0-r9.apk|f4929ec367086be137ccf13149faae1675e3a6d5affaa9ed3bb21d8202c3f37f"
  "community/x86_64/erofs-utils-1.9.4-r1.apk|0bc80820a2aa2bf4d87906df1c4a067cfbf4820215f84f05262dbd12613dc363"
  "main/x86_64/lz4-libs-1.10.0-r1.apk|fa9a17f0881ea53b8023db58ecfead825a425422649e159dde078c4a0c34b37d"
  "main/x86_64/zlib-1.4-r0.apk|c81f2e580754a6bebb9b3a17034082d35cfa275723d5a27c47e8bfdfab18aca7"
  "main/x86_64/xfsprogs-7.3.0-r0.apk|383015d810f998162bdef79617b5bd53175bb4b5492920e22bd9bd3b662fc5e7"
  "main/x86_64/userspace-rcu-0.15.3-r0.apk|181bc455d7b78b58ec566a01e1fcd689b573ca355345d9c776d39ec037df2916"
  "main/x86_64/inih-62-r0.apk|deeae257a09d86956684a8a5381d05856bd5088100b56b76691a853d9c4b45e0"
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

echo "[1/6] Fetching and verifying 21 pinned Alpine v3.25.1 artifacts + official DuckDB v2.0.1..."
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
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
# rustc applies --remap-path-prefix in reverse (last match wins): broadest ($HOME) first, narrowest ($ROOT_DIR) last!
RUSTFLAGS="--remap-path-prefix=$HOME=/home/build --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$ROOT_DIR=/nemesis" \
  cargo build --locked --manifest-path "$ROOT_DIR/Cargo.toml" \
  --release --target x86_64-unknown-linux-musl -p nemesis-guest-agent
AGENT_BIN="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/nemesis-guest-agent"
if [[ ! -x "$AGENT_BIN" ]]; then
  echo "ERROR: expected static guest agent at $AGENT_BIN" >&2
  exit 1
fi

echo "[3/6] Extracting Alpine minirootfs, kernel, 12 decompressed .ko modules, sqlite, e2fsprogs, libstdc++..."
rm -rf "$WORK_DIR" "$CACHE_DIR/work-kernel"
mkdir -p "$WORK_DIR" "$CACHE_DIR/work-kernel"

tar -xzf "$DL_DIR/alpine-minirootfs-3.25.1-x86_64.tar.gz" -C "$WORK_DIR"

extract_apk() {
  local apk="$1"
  local target="$2"
  tar --warning=no-unknown-keyword -ixzf "$apk" -C "$target" \
    --exclude='.PKGINFO' --exclude='.SIGN.*' --exclude='.trigger'
}

extract_apk "$DL_DIR/linux-virt-7.3.11-r0.apk" "$CACHE_DIR/work-kernel"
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
  libstdc++-15.2.0-r9.apk \
  userspace-rcu-0.15.3-r0.apk \
  inih-62-r0.apk; do
  extract_apk "$DL_DIR/$pkg" "$WORK_DIR"
done

# Extract xfsprogs to a staging dir: bundle only /sbin/xfs_repair in initramfs and /sbin/mkfs.xfs in host-tools.
XFS_STAGE="$CACHE_DIR/work-xfs-tools"
rm -rf "$XFS_STAGE"
mkdir -p "$XFS_STAGE"
extract_apk "$DL_DIR/xfsprogs-7.3.0-r0.apk" "$XFS_STAGE"
if [[ -f "$XFS_STAGE/usr/sbin/xfs_repair" ]]; then
  cp -a "$XFS_STAGE/usr/sbin/xfs_repair" "$WORK_DIR/sbin/xfs_repair"
elif [[ -f "$XFS_STAGE/sbin/xfs_repair" ]]; then
  cp -a "$XFS_STAGE/sbin/xfs_repair" "$WORK_DIR/sbin/xfs_repair"
fi
chmod 0755 "$WORK_DIR/sbin/xfs_repair"

MOD_SRC="$CACHE_DIR/work-kernel/lib/modules/$KVER/kernel"
MOD_DST="$WORK_DIR/lib/modules/nemesis"
mkdir -p "$MOD_DST"

MODULES=(
  "drivers/block/virtio_blk.ko.gz"
  "lib/crc/crc16.ko.gz"
  "fs/mbcache.ko.gz"
  "fs/jbd2/jbd2.ko.gz"
  "fs/ext4/ext4.ko.gz"
  "fs/xfs/xfs.ko.gz"
  "drivers/char/hw_random/rng-core.ko.gz"
  "drivers/char/hw_random/virtio-rng.ko.gz"
  "fs/erofs/erofs.ko.gz"
  "fs/overlayfs/overlay.ko.gz"
  "net/core/failover.ko.gz"
  "drivers/net/net_failover.ko.gz"
  "drivers/net/virtio_net.ko.gz"
)

for mod in "${MODULES[@]}"; do
  base="$(basename "$mod" .gz)"
  gzip -dc "$MOD_SRC/$mod" > "$MOD_DST/$base"
  chmod 0644 "$MOD_DST/$base"
done

mkdir -p "$WORK_DIR/usr/local/bin" "$WORK_DIR/usr/bin" "$WORK_DIR/mnt/data" "$WORK_DIR/mnt/data2" "$WORK_DIR/mnt/tools" "$WORK_DIR/proc" "$WORK_DIR/sys" "$WORK_DIR/dev" "$WORK_DIR/tmp"
cp "$AGENT_BIN" "$WORK_DIR/usr/local/bin/nemesis-guest-agent"
chmod 0755 "$WORK_DIR/usr/local/bin/nemesis-guest-agent"
ln -sf /usr/local/bin/nemesis-guest-agent "$WORK_DIR/usr/bin/nemesis-http"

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

# Rootless guest cgroup v2 isolation (0 host sudo, 0 virtio slots, 0 new .ko modules):
# - Move PID-1 & nemesis-guest-agent into /sys/fs/cgroup/agent with oom_score_adj=-1000
# - Enable +cpu +memory +pids on BOTH root and /sys/fs/cgroup/target (never place PIDs in target/ directly!)
# - Mount tracefs (/sys/kernel/tracing) for read-only zero-recompile eBPF raw_syscalls/sys_exit coverage!
mkdir -p /sys/fs/cgroup /run/nemesis
chmod 1777 /run/nemesis 2>/dev/null || true
mkdir -p /sys/kernel/tracing 2>/dev/null || true
mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
if mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null; then
  mkdir -p /sys/fs/cgroup/agent /sys/fs/cgroup/target
  echo $$ > /sys/fs/cgroup/agent/cgroup.procs 2>/dev/null || true
  echo -1000 > /proc/$$/oom_score_adj 2>/dev/null || true
  echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
  echo "+cpu +memory +pids" > /sys/fs/cgroup/target/cgroup.subtree_control 2>/dev/null || true
fi

for m in virtio_blk crc16 mbcache jbd2 ext4 rng-core virtio-rng erofs overlay; do
  if ! insmod "/lib/modules/nemesis/$m.ko"; then
    echo "NEMESIS_INIT_FATAL: insmod $m.ko failed"
    reboot -f
    exit 1
  fi
done

# Discover data disk (serial=nemesis-data), optional 2nd data disk (serial=nemesis-data2),
# optional read-only tools disk (serial=nemesis-tools), and optional OCI container EROFS disks
# (serial=nemesis-c0..nemesis-c3) dynamically via /sys/block/vd*/serial
# so virtio-mmio slot order can NEVER swap devices!
CMDLINE=" $(cat /proc/cmdline 2>/dev/null || true) "
EXPECT_TOOLS=0
EXPECT_DATA2=0
EXPECT_PROPS=0
EXPECT_CONTAINERS=0
NODE_ID=""
RPC_TIMEOUT_MS=""
FS_TYPE="ext4"
case "$CMDLINE" in
  *" nemesis.expect_tools=1 "*) EXPECT_TOOLS=1 ;;
esac
case "$CMDLINE" in
  *" nemesis.expect_data2=1 "*) EXPECT_DATA2=1 ;;
esac
case "$CMDLINE" in
  *" nemesis.expect_props=1 "*) EXPECT_PROPS=1 ;;
esac
for tok in $CMDLINE; do
  case "$tok" in
    nemesis.node_id=*) NODE_ID="${tok#nemesis.node_id=}" ;;
    nemesis.rpc_timeout_ms=*) RPC_TIMEOUT_MS="${tok#nemesis.rpc_timeout_ms=}" ;;
    nemesis.expect_containers=*) EXPECT_CONTAINERS="${tok#nemesis.expect_containers=}" ;;
    nemesis.fs=*) FS_TYPE="${tok#nemesis.fs=}" ;;
  esac
done

# Load xfs.ko ONLY when nemesis.fs=xfs is requested (zero overhead on default ext4 boots).
if [ "$FS_TYPE" = "xfs" ]; then
  if ! insmod /lib/modules/nemesis/xfs.ko; then
    echo "NEMESIS_INIT_FATAL: insmod xfs.ko failed"
    reboot -f
    exit 1
  fi
fi

# Always bring up loopback for local daemons (e.g., Valkey/HTTP adapters)
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true

# Conditional virtio-net setup ONLY when nemesis.node_id=<N> is set (zero overhead on single-node runs!)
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
  if ! ip addr add "10.77.0.${NODE_ID}/24" dev eth0 2>/dev/null; then
    if ! ifconfig eth0 "10.77.0.${NODE_ID}" netmask 255.255.255.0 up; then
      echo "NEMESIS_INIT_FATAL: failed to configure eth0 for node_id=${NODE_ID}"
      reboot -f
      exit 1
    fi
  fi
  if ! ip link set eth0 up 2>/dev/null; then
    if ! ifconfig eth0 up 2>/dev/null; then
      echo "NEMESIS_INIT_FATAL: failed to bring eth0 link up"
      reboot -f
      exit 1
    fi
  fi
fi

DATA_DEV=""
DATA_NAME=""
DATA2_DEV=""
DATA2_NAME=""
TOOLS_DEV=""
CONTAINER_DISKS=""
CONTAINER_COUNT=0
i=0
while [ "$i" -lt 1000 ]; do
  CONTAINER_DISKS=""
  CONTAINER_COUNT=0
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
    else
      case "$ser" in
        nemesis-c[0-9])
          if [ -b "/dev/$bname" ]; then
            cname="${ser#nemesis-}"
            if [ -z "$CONTAINER_DISKS" ]; then
              CONTAINER_DISKS="${cname}=/dev/${bname}"
            else
              CONTAINER_DISKS="${CONTAINER_DISKS},${cname}=/dev/${bname}"
            fi
            CONTAINER_COUNT=$((CONTAINER_COUNT + 1))
          fi
          ;;
      esac
    fi
  done
  if [ -n "$DATA_DEV" ] \
    && { [ "$EXPECT_TOOLS" -eq 0 ] || [ -n "$TOOLS_DEV" ]; } \
    && { [ "$EXPECT_DATA2" -eq 0 ] || [ -n "$DATA2_DEV" ]; } \
    && [ "$CONTAINER_COUNT" -ge "$EXPECT_CONTAINERS" ]; then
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
if [ "$CONTAINER_COUNT" -lt "$EXPECT_CONTAINERS" ]; then
  echo "NEMESIS_INIT_FATAL: expected $EXPECT_CONTAINERS container disks (nemesis-c*), found $CONTAINER_COUNT"
  reboot -f
  exit 1
fi

if [ -n "$TOOLS_DEV" ]; then
  if ! mount -t ext4 -o ro "$TOOLS_DEV" /mnt/tools; then
    echo "NEMESIS_INIT_FATAL: failed to mount read-only tools disk $TOOLS_DEV"
    reboot -f
    exit 1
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

# Discover optional 2nd virtio-serial port named "nemesis.props" (0 extra virtio-mmio slots)
PROPS_DEV=""
pi=0
props_max=1
if [ "$EXPECT_PROPS" -eq 1 ]; then
  props_max=200
fi
while [ -z "$PROPS_DEV" ] && [ "$pi" -lt "$props_max" ]; do
  for p in /sys/class/virtio-ports/vport*; do
    if [ -r "$p/name" ] && [ "$(cat "$p/name")" = "nemesis.props" ]; then
      cand="/dev/$(basename "$p")"
      if [ -c "$cand" ]; then
        PROPS_DEV="$cand"
        break
      fi
    fi
  done
  if [ -z "$PROPS_DEV" ] && [ "$EXPECT_PROPS" -eq 1 ]; then
    usleep 5000 2>/dev/null || sleep 1
  fi
  pi=$((pi + 1))
done

# Build properly-quoted argv via POSIX positional parameters (no word-splitting on mount errors!)
set -- --ctl "$CTL_DEV" --data /mnt/data --block-name "$DATA_NAME" --fs-type "$FS_TYPE"
if [ -n "$PROPS_DEV" ]; then
  set -- "$@" --props "$PROPS_DEV"
fi
if [ -n "$TOOLS_DEV" ]; then
  set -- "$@" --tools-mounted
fi
if [ -n "$NODE_ID" ]; then
  set -- "$@" --node-id "$NODE_ID"
fi
if [ -n "$RPC_TIMEOUT_MS" ]; then
  set -- "$@" --rpc-timeout-ms "$RPC_TIMEOUT_MS"
fi
if [ -n "$CONTAINER_DISKS" ]; then
  set -- "$@" --container-disks "$CONTAINER_DISKS"
fi
mount_data_fs() {
  local dev="$1"
  local mnt="$2"
  if [ "$FS_TYPE" = "xfs" ]; then
    # NEVER pass barrier=1 to XFS (removed in Linux 4.19+, fails with EINVAL; XFS always issues barriers on write-back disks).
    mount -t xfs -o rw,relatime "$dev" "$mnt" 2>&1
  else
    mount -t ext4 -o barrier=1,data=ordered,errors=remount-ro "$dev" "$mnt" 2>&1
  fi
}
if [ -n "$DATA2_DEV" ]; then
  set -- "$@" --block-name2 "$DATA2_NAME"
  DATA2_ERR="$(mount_data_fs "$DATA2_DEV" /mnt/data2)"
  DATA2_RC=$?
  if [ "$DATA2_RC" -eq 0 ]; then
    set -- "$@" --data2-mounted
  else
    set -- "$@" --data2-mount-failed "$DATA2_ERR"
  fi
fi

MOUNT_ERR="$(mount_data_fs "$DATA_DEV" /mnt/data)"
MOUNT_RC=$?
if [ "$MOUNT_RC" -ne 0 ]; then
  set -- "$@" --mount-failed "$MOUNT_ERR"
fi

/usr/local/bin/nemesis-guest-agent "$@"
AGENT_RC=$?

if [ "$AGENT_RC" -eq 0 ]; then
  umount /mnt/data2 2>/dev/null || true
  umount /mnt/data 2>/dev/null || true
fi
reboot -f
exit 1
EOF
chmod 0755 "$WORK_DIR/init"

rm -rf "$WORK_DIR/usr/share/man" "$WORK_DIR/usr/share/doc" "$WORK_DIR/var/cache/apk" "$CACHE_DIR/work-kernel"

# Extract pinned musl debugfs + mkfs.erofs + lz4/zlib runtime libs (host-tools only, not initramfs)
DEBUGFS_STAGE="$CACHE_DIR/work-debugfs"
rm -rf "$DEBUGFS_STAGE"
mkdir -p "$DEBUGFS_STAGE"
tar --warning=no-unknown-keyword -ixzf "$DL_DIR/e2fsprogs-extra-1.47.4-r0.apk" -C "$DEBUGFS_STAGE" usr/sbin/debugfs
DEBUGFS_BIN="$DEBUGFS_STAGE/usr/sbin/debugfs"

EROFS_STAGE="$CACHE_DIR/work-erofs-tools"
rm -rf "$EROFS_STAGE"
mkdir -p "$EROFS_STAGE"
extract_apk "$DL_DIR/erofs-utils-1.9.4-r1.apk" "$EROFS_STAGE"
extract_apk "$DL_DIR/lz4-libs-1.10.0-r1.apk" "$EROFS_STAGE"
extract_apk "$DL_DIR/zlib-1.4-r0.apk" "$EROFS_STAGE"

run_pinned_mke2fs() {
  MKE2FS_CONFIG="$WORK_DIR/etc/mke2fs.conf" \
    "$WORK_DIR/lib/ld-musl-x86_64.so.1" \
    --library-path "$WORK_DIR/lib:$WORK_DIR/usr/lib" \
    "$WORK_DIR/sbin/mke2fs" "$@"
}

# Normalize EVERY populated inode to deterministic 0:0 ownership + SOURCE_DATE_EPOCH timestamps
# using pinned Alpine debugfs 1.47.4 (works 100% rootlessly even when userns/unshare is restricted!).
normalize_ext4_tree() {
  local img="$1"
  local stage_dir="$2"
  local script_file="$CACHE_DIR/debugfs-norm.cmd"
  : > "$script_file"
  while IFS= read -r rel; do
    local p="/${rel#./}"
    [[ "$p" == "/." ]] && p="/"
    {
      echo "set_inode_field \"$p\" uid 0"
      echo "set_inode_field \"$p\" gid 0"
      echo "set_inode_field \"$p\" osd2.linux2.l_i_uid_high 0"
      echo "set_inode_field \"$p\" osd2.linux2.l_i_gid_high 0"
      echo "set_inode_field \"$p\" ctime @$SOURCE_DATE_EPOCH"
      echo "set_inode_field \"$p\" crtime @$SOURCE_DATE_EPOCH"
      echo "set_inode_field \"$p\" mtime @$SOURCE_DATE_EPOCH"
      echo "set_inode_field \"$p\" atime @$SOURCE_DATE_EPOCH"
      echo "set_inode_field \"$p\" ctime_extra 0"
      echo "set_inode_field \"$p\" crtime_extra 0"
      echo "set_inode_field \"$p\" mtime_extra 0"
      echo "set_inode_field \"$p\" atime_extra 0"
    } >> "$script_file"
  done < <(cd "$stage_dir" && find . -mindepth 1 | LC_ALL=C sort)
  echo "set_super_value wtime @$SOURCE_DATE_EPOCH" >> "$script_file"
  "$WORK_DIR/lib/ld-musl-x86_64.so.1" \
    --library-path "$WORK_DIR/lib:$WORK_DIR/usr/lib" \
    "$DEBUGFS_BIN" -w -f "$script_file" "$img" >/dev/null 2>&1
  rm -f "$script_file"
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
  -E "lazy_itable_init=0,lazy_journal_init=0,nodiscard,no_copy_xattrs,hash_seed=$BASE_EXT4_HASH_SEED,root_owner=0:0" \
  -U "$BASE_EXT4_UUID" \
  -d "$EMPTY_DIR" \
  -F -q "$BASE_TMP"
mv "$BASE_TMP" "$BASE_IMG"
rm -rf "$EMPTY_DIR"

# Also create deterministic 256 MiB sparse ext4 base disk (identical UUID/hash_seed to build-packs.sh, ~6 MiB on disk)
BASE256_IMG="$OUT_DIR/base-ext4-256m.img"
BASE256_TMP="$OUT_DIR/base-ext4-256m.img.tmp"
rm -f "$BASE256_TMP"
truncate -s 256M "$BASE256_TMP"
run_pinned_mke2fs \
  -t ext4 -b 4096 \
  -O has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum \
  -E "lazy_itable_init=0,lazy_journal_init=0,nodiscard,no_copy_xattrs,hash_seed=11111111-2222-4333-8444-555555555556,root_owner=0:0" \
  -U "11111111-2222-4333-8444-555555555557" \
  -F -q "$BASE256_TMP"
mv "$BASE256_TMP" "$BASE256_IMG"

# Create deterministic 320 MiB sparse XFS base disk (>= 300 MiB xfsprogs 6+/7+ floor, 4 AGs x 80 MiB, 64 MiB log -> 256 MiB data)
MKFS_XFS_BIN="$XFS_STAGE/usr/sbin/mkfs.xfs"
if [[ ! -f "$MKFS_XFS_BIN" ]]; then
  MKFS_XFS_BIN="$XFS_STAGE/sbin/mkfs.xfs"
fi
BASE_XFS_IMG="$OUT_DIR/base-xfs-320m.img"
BASE_XFS_TMP="$OUT_DIR/base-xfs-320m.img.tmp"
rm -f "$BASE_XFS_TMP"
truncate -s 320M "$BASE_XFS_TMP"
SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" DETERMINISTIC_SEED=1 \
  "$WORK_DIR/lib/ld-musl-x86_64.so.1" \
  --library-path "$WORK_DIR/lib:$WORK_DIR/usr/lib" \
  "$MKFS_XFS_BIN" \
  -f -K \
  -b size=4096 -s size=512 \
  -d agcount=4 \
  -l size=64m,version=2 \
  -m "crc=1,finobt=1,reflink=1,rmapbt=1,uuid=$BASE_XFS_UUID" \
  -n size=4096 -i size=512 \
  -L nemesis-xfs -q "$BASE_XFS_TMP"
mv "$BASE_XFS_TMP" "$BASE_XFS_IMG"

echo "[5/6] Creating deterministic read-only DuckDB v2.0.1 tools disk (tools-duckdb.img)..."
DUCK_STAGE="$CACHE_DIR/work-tools-duckdb"
rm -rf "$DUCK_STAGE"
mkdir -p "$DUCK_STAGE/bin"
tar -xzf "$DUCK_DEST" -C "$DUCK_STAGE/bin" duckdb
chmod 0755 "$DUCK_STAGE/bin" "$DUCK_STAGE/bin/duckdb"
find "$DUCK_STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
TOOLS_IMG="$OUT_DIR/tools-duckdb.img"
TOOLS_TMP="$OUT_DIR/tools-duckdb.img.tmp"
rm -f "$TOOLS_TMP"
truncate -s 84M "$TOOLS_TMP"
run_pinned_mke2fs \
  -t ext4 -b 4096 \
  -O ^has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum \
  -E "lazy_itable_init=0,nodiscard,no_copy_xattrs,hash_seed=$DUCKDB_TOOLS_HASH_SEED,root_owner=0:0" \
  -U "$DUCKDB_TOOLS_UUID" \
  -d "$DUCK_STAGE" \
  -F -q "$TOOLS_TMP"
normalize_ext4_tree "$TOOLS_TMP" "$DUCK_STAGE"
mv "$TOOLS_TMP" "$TOOLS_IMG"
rm -rf "$DUCK_STAGE"

# Atomically stage pinned Alpine mke2fs + debugfs 1.47.4 + mkfs.erofs 1.9.4 + musl loader into .nemesis-cache/host-tools
HOST_TOOLS="$CACHE_DIR/host-tools"
HOST_TOOLS_TMP="$CACHE_DIR/host-tools.tmp.$$"
HOST_TOOLS_OLD="$CACHE_DIR/host-tools.old.$$"
rm -rf "$HOST_TOOLS_TMP" "$HOST_TOOLS_OLD"
mkdir -p "$HOST_TOOLS_TMP/lib" "$HOST_TOOLS_TMP/sbin" "$HOST_TOOLS_TMP/bin" "$HOST_TOOLS_TMP/etc"
cp -a "$WORK_DIR/lib/ld-musl-x86_64.so.1" "$HOST_TOOLS_TMP/lib/"
cp -a "$WORK_DIR/lib"/lib*.so* "$HOST_TOOLS_TMP/lib/" 2>/dev/null || true
cp -a "$WORK_DIR/usr/lib"/lib*.so* "$HOST_TOOLS_TMP/lib/" 2>/dev/null || true
cp -a "$EROFS_STAGE/usr/lib"/liblz4.so* "$HOST_TOOLS_TMP/lib/" 2>/dev/null || true
cp -a "$EROFS_STAGE/usr/lib"/libz.so* "$HOST_TOOLS_TMP/lib/" 2>/dev/null || true
cp -a "$EROFS_STAGE/lib"/libz.so* "$HOST_TOOLS_TMP/lib/" 2>/dev/null || true
cp -a "$WORK_DIR/sbin/mke2fs" "$HOST_TOOLS_TMP/sbin/"
cp -a "$DEBUGFS_BIN" "$HOST_TOOLS_TMP/sbin/debugfs"
cp -a "$MKFS_XFS_BIN" "$HOST_TOOLS_TMP/sbin/mkfs.xfs"
cp -a "$EROFS_STAGE/usr/bin/mkfs.erofs" "$HOST_TOOLS_TMP/bin/mkfs.erofs"
cp -a "$WORK_DIR/etc/mke2fs.conf" "$HOST_TOOLS_TMP/etc/"
rm -rf "$DEBUGFS_STAGE" "$EROFS_STAGE" "$XFS_STAGE"
if [[ -e "$HOST_TOOLS" ]]; then
  mv "$HOST_TOOLS" "$HOST_TOOLS_OLD"
fi
mv "$HOST_TOOLS_TMP" "$HOST_TOOLS"
rm -rf "$HOST_TOOLS_OLD"

echo "[6/6] Normalizing timestamps/ownership and packing reproducible initramfs.cpio..."
find "$WORK_DIR" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
(
  cd "$WORK_DIR"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible -R 0:0 --quiet > "$OUT_DIR/initramfs.cpio.tmp"
)
mv "$OUT_DIR/initramfs.cpio.tmp" "$OUT_DIR/initramfs.cpio"
rm -rf "$WORK_DIR"

echo "=== Guest Build Complete ==="
ls -lh "$OUT_DIR/vmlinuz-virt" "$OUT_DIR/initramfs.cpio" "$OUT_DIR/base-ext4-32m.img" "$OUT_DIR/base-ext4-256m.img" "$OUT_DIR/base-xfs-320m.img" "$OUT_DIR/tools-duckdb.img"
(
  cd "$OUT_DIR"
  sha256sum vmlinuz-virt initramfs.cpio base-ext4-32m.img base-ext4-256m.img base-xfs-320m.img tools-duckdb.img > manifest.sha256
  cat manifest.sha256
)
