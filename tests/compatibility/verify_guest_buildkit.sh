#!/usr/bin/env bash
set -euo pipefail

# Standalone signed guest BuildKit regression test.
# Runs entirely inside an isolated ARM64 Linux guest booted by Bloodainer HVF.
# No host-side Dockerfile execution, no external builders, no global installs.

BIN="$(realpath "${1:?usage: $0 /path/to/signed/bloodainer [work_dir]}")"
WORK="${2:-/tmp/ba-bk-work}"
BK_DIR="$WORK/buildkit"
K_DIR="$WORK/kernel"
RAM_MB="${GUEST_BUILDKIT_RAM_MB:-1024}"
MARKER="bk-$(date +%s)-$$"

for req in "$K_DIR/Image" "$K_DIR/busybox-static.apk" "$BK_DIR/bin/buildkitd" "$BK_DIR/bin/buildctl"; do
  if [[ ! -f "$req" ]]; then
    echo "error: missing required artifact: $req" >&2
    exit 2
  fi
done

R="$(mktemp -d /tmp/ba-guest-bk.XXXXXX)"
cleanup() {
  rm -rf -- "$R"
}
trap cleanup EXIT

ROOT="$R/initramfs-root"
INITRD="$R/initramfs.cpio.gz"
mkdir -p "$ROOT"/{bin,dev,etc,lib/modules,proc,run/buildkit,sys,tmp,usr/bin,usr/local/bin}

# Extract verified static BusyBox
tar -xOzf "$K_DIR/busybox-static.apk" bin/busybox.static > "$ROOT/bin/busybox.static"
chmod 0755 "$ROOT/bin/busybox.static"
for cmd in sh mount umount mkdir cat echo ls sleep kill poweroff uname chmod cp mv rm printf test tr insmod gunzip grep tar sha256sum date mktemp find head tail awk sed id env stat touch ln readlink sync; do
  ln -sf busybox.static "$ROOT/bin/$cmd"
done

# Copy only required BuildKit binaries (skip unused qemu/cni binaries to keep initramfs compact)
cp -a "$BK_DIR/bin/buildkitd" "$BK_DIR/bin/buildctl" "$BK_DIR/bin/buildkit-runc" "$ROOT/usr/local/bin/"
chmod 0755 "$ROOT/usr/local/bin/"*

# Extract minimal kernel modules if kernel APK is available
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
export PATH=/usr/local/bin:/usr/bin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o size=512m tmpfs /tmp
mount -t tmpfs -o size=16m tmpfs /run
mkdir -p /run/buildkit /sys/fs/cgroup /tmp/bk-root /tmp/ctx /tmp/oci
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true

echo "[guest-bk] booted: \$(uname -a)"
for mod in virtio_mmio.ko virtio_blk.ko crc16.ko mbcache.ko jbd2.ko ext4.ko overlay.ko; do
  if [ -f "/lib/modules/\$mod" ]; then
    insmod "/lib/modules/\$mod" 2>/dev/null && echo "[guest-bk] loaded \$mod" || echo "[guest-bk] skip \$mod"
  fi
done

echo "[guest-bk] binaries: \$(ls /usr/local/bin | tr '\n' ' ')"
cp /bin/busybox.static /tmp/ctx/busybox
chmod 0755 /tmp/ctx/busybox
cat > /tmp/ctx/Dockerfile <<'DOCKERFILE'
FROM scratch
COPY busybox /busybox
RUN ["/busybox", "sh", "-ec", "echo guest-buildkit-ok-${MARKER} > /marker"]
DOCKERFILE

buildkitd \
  --addr unix:///run/buildkit/buildkitd.sock \
  --root /tmp/bk-root \
  --oci-worker=true \
  --oci-worker-snapshotter=native \
  --containerd-worker=false \
  --oci-worker-no-process-sandbox \
  --debug \
  > /tmp/buildkitd.log 2>&1 &
BK_PID=\$!

i=0
while [ ! -S /run/buildkit/buildkitd.sock ] && [ \$i -lt 50 ]; do
  if ! kill -0 \$BK_PID 2>/dev/null; then
    echo "[guest-bk] buildkitd exited early!"
    cat /tmp/buildkitd.log
    echo "GUEST_BUILDKIT_TEST_EXIT=10"
    poweroff -f
  fi
  sleep 0.2
  i=\$((i + 1))
done

if [ ! -S /run/buildkit/buildkitd.sock ]; then
  echo "[guest-bk] buildkitd socket timeout!"
  cat /tmp/buildkitd.log
  echo "GUEST_BUILDKIT_TEST_EXIT=11"
  kill \$BK_PID 2>/dev/null || true
  poweroff -f
fi

echo "[guest-bk] buildkitd socket ready"
buildctl --addr unix:///run/buildkit/buildkitd.sock \
  build \
  --frontend dockerfile.v0 \
  --local context=/tmp/ctx \
  --local dockerfile=/tmp/ctx \
  --output type=oci,dest=/tmp/out.tar \
  --progress=plain \
  > /tmp/buildctl.log 2>&1
RC=\$?
echo "[guest-bk] buildctl exit=\$RC"
cat /tmp/buildctl.log

if [ \$RC -eq 0 ] && [ -f /tmp/out.tar ]; then
  tar -xf /tmp/out.tar -C /tmp/oci
  echo "[guest-bk] oci files: \$(ls /tmp/oci | tr '\n' ' ')"
  FOUND=""
  for blob in /tmp/oci/blobs/sha256/*; do
    if [ -f "\$blob" ] && tar -xzf "\$blob" -O marker 2>/dev/null | grep -q "guest-buildkit-ok-${MARKER}"; then
      FOUND=\$(tar -xzf "\$blob" -O marker 2>/dev/null)
      break
    fi
    if [ -f "\$blob" ] && tar -xf "\$blob" -O marker 2>/dev/null | grep -q "guest-buildkit-ok-${MARKER}"; then
      FOUND=\$(tar -xf "\$blob" -O marker 2>/dev/null)
      break
    fi
  done
  echo "GUEST_BUILDKIT_MARKER=\$FOUND"
  if [ "\$FOUND" = "guest-buildkit-ok-${MARKER}" ]; then
    echo "GUEST_BUILDKIT_TEST_EXIT=0"
  else
    echo "GUEST_BUILDKIT_TEST_EXIT=12"
  fi
else
  echo "[guest-bk] buildkitd log tail:"
  tail -n 60 /tmp/buildkitd.log
  echo "GUEST_BUILDKIT_TEST_EXIT=\$RC"
fi

kill \$BK_PID 2>/dev/null || true
sleep 0.2
poweroff -f
INIT
chmod 0755 "$ROOT/init"

(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -1 > "$INITRD")
ls -lh "$INITRD"

echo "Booting signed guest BuildKit test (RAM=${RAM_MB}MB, marker=${MARKER})..."
timeout 180 "$BIN" boot "$K_DIR/Image" "$RAM_MB" "$INITRD" | tee "$R/console.log"

grep -q "GUEST_BUILDKIT_TEST_EXIT=0" "$R/console.log"
grep -q "GUEST_BUILDKIT_MARKER=guest-buildkit-ok-${MARKER}" "$R/console.log"
echo "PASS: offline guest buildctl FROM scratch + COPY + RUN marker verified inside Bloodainer HVF"
