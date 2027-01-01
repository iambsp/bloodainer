#!/usr/bin/env bash
set -euo pipefail

# Standalone signed guest BuildKit regression test using a bounded ext4
# virtio-blk scratch disk (guest-storage 99419cc boot path) and a minimal
# initramfs. Runs entirely inside an isolated ARM64 Linux guest.

BIN="$(realpath "${1:?usage: $0 /path/to/signed/bloodainer [work_dir]}")"
WORK="${2:-/tmp/ba-bk-work}"
BK_DIR="$WORK/buildkit"
K_DIR="$WORK/kernel"
DISK_MB="${GUEST_BUILDKIT_DISK_MB:-512}"
MKE2FS="${MKE2FS_BIN:-$(command -v mke2fs || echo /opt/homebrew/opt/e2fsprogs/sbin/mke2fs)}"
MARKER="bk-$(date +%s)-$$"

for req in "$K_DIR/Image" "$K_DIR/busybox-static.apk" "$BK_DIR/bin/buildkitd" "$BK_DIR/bin/buildctl" "$BK_DIR/bin/buildkit-runc"; do
  if [[ ! -f "$req" ]]; then
    echo "error: missing required artifact: $req" >&2
    exit 2
  fi
done
if [[ ! -x "$MKE2FS" ]]; then
  echo "error: mke2fs not found (install e2fsprogs or set MKE2FS_BIN)" >&2
  exit 2
fi

R="$(mktemp -d /tmp/ba-guest-bk.XXXXXX)"
cleanup() {
  rm -rf -- "$R"
}
trap cleanup EXIT

# 1. Provision bounded private ext4 virtio-blk disk with BuildKit binaries + offline context.
DISK_STAGE="$R/disk-stage"
DISK_IMG="$R/buildkit-disk.ext4"
mkdir -p "$DISK_STAGE"/{bin,ctx,bk-root,oci}
cp "$BK_DIR/bin/buildkitd" "$BK_DIR/bin/buildctl" "$BK_DIR/bin/buildkit-runc" "$DISK_STAGE/bin/"
chmod 0755 "$DISK_STAGE/bin/"*
tar -xOzf "$K_DIR/busybox-static.apk" bin/busybox.static > "$DISK_STAGE/ctx/busybox"
chmod 0755 "$DISK_STAGE/ctx/busybox"
cat > "$DISK_STAGE/ctx/Dockerfile" <<DOCKERFILE
FROM scratch
COPY busybox /busybox
RUN ["/busybox", "sh", "-ec", "echo guest-buildkit-ok-${MARKER} > /marker"]
DOCKERFILE

cat > "$DISK_STAGE/stage2.sh" <<'STAGE2'
#!/busybox-bin/sh
export PATH=/bin:/busybox-bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o size=128m tmpfs /tmp
mount -t tmpfs -o size=16m tmpfs /run
mkdir -p /run/buildkit /sys/fs/cgroup
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true
/bin/buildkitd \
  --addr unix:///run/buildkit/buildkitd.sock \
  --root /bk-root \
  --oci-worker=true \
  --oci-worker-snapshotter=native \
  --containerd-worker=false \
  > /tmp/buildkitd.log 2>&1 &
BK_PID=$!

i=0
while [ ! -S /run/buildkit/buildkitd.sock ] && [ $i -lt 100 ]; do
  if ! kill -0 $BK_PID 2>/dev/null; then
    echo "[guest-bk] buildkitd exited early!"
    cat /tmp/buildkitd.log
    echo "GUEST_BUILDKIT_TEST_EXIT=10"
    poweroff -f
  fi
  sleep 0.2
  i=$((i + 1))
done

if [ ! -S /run/buildkit/buildkitd.sock ]; then
  echo "[guest-bk] buildkitd socket timeout!"
  cat /tmp/buildkitd.log
  echo "GUEST_BUILDKIT_TEST_EXIT=11"
  kill $BK_PID 2>/dev/null || true
  poweroff -f
fi

echo "[guest-bk] buildkitd socket ready"
/bin/buildctl --addr unix:///run/buildkit/buildkitd.sock \
  build \
  --frontend dockerfile.v0 \
  --local context=/ctx \
  --local dockerfile=/ctx \
  --output type=oci,dest=/out.tar \
  --progress=plain \
  > /tmp/buildctl.log 2>&1
RC=$?
echo "[guest-bk] buildctl exit=$RC"
cat /tmp/buildctl.log

if [ $RC -eq 0 ] && [ -f /out.tar ]; then
  tar -xf /out.tar -C /oci
  echo "[guest-bk] oci files: $(ls /oci | tr '\n' ' ')"
  FOUND=""
  for blob in /oci/blobs/sha256/*; do
    if [ -f "$blob" ] && tar -xzf "$blob" -O marker 2>/dev/null | grep -q "guest-buildkit-ok-__MARKER__"; then
      FOUND=$(tar -xzf "$blob" -O marker 2>/dev/null)
      break
    fi
    if [ -f "$blob" ] && tar -xf "$blob" -O marker 2>/dev/null | grep -q "guest-buildkit-ok-__MARKER__"; then
      FOUND=$(tar -xf "$blob" -O marker 2>/dev/null)
      break
    fi
  done
  echo "GUEST_BUILDKIT_MARKER=$FOUND"
  if [ "$FOUND" = "guest-buildkit-ok-__MARKER__" ]; then
    echo "GUEST_BUILDKIT_TEST_EXIT=0"
  else
    echo "GUEST_BUILDKIT_TEST_EXIT=12"
  fi
else
  echo "[guest-bk] buildkitd log tail:"
  tail -n 60 /tmp/buildkitd.log
  echo "GUEST_BUILDKIT_TEST_EXIT=$RC"
fi

kill $BK_PID 2>/dev/null || true
sleep 0.2
sync
poweroff -f
STAGE2
sed -i '' "s/__MARKER__/${MARKER}/g" "$DISK_STAGE/stage2.sh"
chmod 0755 "$DISK_STAGE/stage2.sh"

"$MKE2FS" -q -t ext4 -d "$DISK_STAGE" "$DISK_IMG" "${DISK_MB}M"
chmod 0600 "$DISK_IMG"
ls -lh "$DISK_IMG"

# 2. Build minimal initramfs (only busybox + virtio-blk/ext4/overlay modules + /init).
ROOT="$R/initramfs-root"
INITRD="$R/initramfs.cpio.gz"
mkdir -p "$ROOT"/{bin,dev,etc,lib/modules,mnt,proc,run/buildkit,sys,tmp}
tar -xOzf "$K_DIR/busybox-static.apk" bin/busybox.static > "$ROOT/bin/busybox.static"
chmod 0755 "$ROOT/bin/busybox.static"
for cmd in sh mount umount mkdir cat echo ls sleep kill poweroff uname chmod cp mv rm printf test tr insmod gunzip grep tar sha256sum date mktemp find head tail awk sed id env stat touch ln readlink sync switch_root; do
  ln -sf busybox.static "$ROOT/bin/$cmd"
done

if [[ -f "$K_DIR/linux-virt-6.18.71-r0.apk" ]]; then
  MODS=(
    "drivers/virtio/virtio_mmio.ko.gz"
    "drivers/block/virtio_blk.ko.gz"
    "lib/crc/crc16.ko.gz"
    "fs/mbcache.ko.gz"
    "fs/jbd2/jbd2.ko.gz"
    "fs/ext4/ext4.ko.gz"
    "fs/overlayfs/overlay.ko.gz"
  )
  for m in "${MODS[@]}"; do
    base="$(basename "$m" .gz)"
    if tar -xOzf "$K_DIR/linux-virt-6.18.71-r0.apk" "lib/modules/6.18.71-0-virt/kernel/$m" > "$ROOT/lib/modules/$base.gz" 2>/dev/null; then
      gunzip -f "$ROOT/lib/modules/$base.gz"
    else
      rm -f "$ROOT/lib/modules/$base.gz"
    fi
  done
fi

cat > "$ROOT/init" <<INIT
#!/bin/sh
export PATH=/mnt/bin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o size=128m tmpfs /tmp
mount -t tmpfs -o size=16m tmpfs /run
mkdir -p /run/buildkit /sys/fs/cgroup
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true

echo "[guest-bk] booted: \$(uname -a)"
for mod in virtio_mmio.ko virtio_blk.ko crc16.ko mbcache.ko jbd2.ko ext4.ko overlay.ko; do
  if [ -f "/lib/modules/\$mod" ]; then
    insmod "/lib/modules/\$mod" 2>/dev/null && echo "[guest-bk] loaded \$mod" || echo "[guest-bk] skip \$mod"
  fi
done

if [ ! -b /dev/vda ]; then
  echo "[guest-bk] FAIL: /dev/vda not found"
  ls -la /dev/vd* 2>/dev/null || true
  echo "GUEST_BUILDKIT_TEST_EXIT=20"
  poweroff -f
fi

if ! mount -t ext4 -o rw,nosuid,nodev /dev/vda /mnt; then
  echo "[guest-bk] FAIL: mount /dev/vda failed"
  echo "GUEST_BUILDKIT_TEST_EXIT=21"
  poweroff -f
fi

echo "[guest-bk] mounted /dev/vda: \$(ls /mnt/bin | tr '\n' ' ')"
mkdir -p /mnt/bk-root /mnt/oci /mnt/proc /mnt/sys /mnt/dev /mnt/tmp /mnt/run/buildkit /mnt/sys/fs/cgroup
cp -a /bin /mnt/busybox-bin
exec switch_root /mnt /stage2.sh
INIT
chmod 0755 "$ROOT/init"

(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -1 > "$INITRD")
ls -lh "$INITRD"

echo "Booting signed guest-disk BuildKit test (disk=${DISK_MB}MB, marker=${MARKER})..."
timeout 180 "$BIN" guest-disk "$K_DIR/Image" "$INITRD" "$DISK_IMG" open | tee "$R/console.log"

grep -q "GUEST_BUILDKIT_TEST_EXIT=0" "$R/console.log"
grep -q "GUEST_BUILDKIT_MARKER=guest-buildkit-ok-${MARKER}" "$R/console.log"
echo "PASS: offline guest buildctl FROM scratch + COPY + RUN marker verified via virtio-blk disk"
