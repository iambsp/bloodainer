#!/usr/bin/env bash
set -euo pipefail

# Reproducible live AF_VSOCK round-trip regression on signed Bloodainer HVF boot.
# Requires pinned artifacts in /tmp/bloodainer-kernel (Image, linux-virt-6.18.71-r0.apk, busybox-static.apk).

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BA="$REPO_ROOT/bloodainer"
SRC_DIR="${BA_KERNEL_DIR:-/tmp/bloodainer-kernel}"
AGENT_BIN="${BA_AGENT_BIN:-/tmp/ba-vsock-live/bloodainer-agent}"
WORK="$(mktemp -d /tmp/ba-vsock-test.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

cp "$SRC_DIR/Image" "$SRC_DIR/linux-virt-6.18.71-r0.apk" "$SRC_DIR/busybox-static.apk" "$WORK/"

if [[ ! -x "$AGENT_BIN" ]]; then
  echo "FAIL: missing executable guest agent at $AGENT_BIN" >&2
  exit 1
fi

ROOT="$WORK/initramfs-root"
INITRD="$WORK/initramfs.cpio.gz"
mkdir -p "$ROOT"/{bin,dev,etc,lib/modules,proc,sys,tmp}

tar -xzf "$WORK/busybox-static.apk" -C "$ROOT" bin/busybox.static
for cmd in sh mount ls cat poweroff echo uname tr insmod gunzip grep sleep; do
  ln -sf busybox.static "$ROOT/bin/$cmd"
done

MODS=(
  "lib/modules/6.18.71-0-virt/kernel/drivers/virtio/virtio_mmio.ko.gz"
  "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vsock.ko.gz"
  "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz"
  "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz"
)
tar -xzf "$WORK/linux-virt-6.18.71-r0.apk" -C "$ROOT" "${MODS[@]}"
for m in "${MODS[@]}"; do
  base=$(basename "$m" .gz)
  gunzip -c "$ROOT/$m" > "$ROOT/lib/modules/$base"
  rm -f "$ROOT/$m"
done
rm -rf "$ROOT/lib/modules/6.18.71-0-virt"

cp "$AGENT_BIN" "$ROOT/bin/bloodainer-agent"
chmod 755 "$ROOT/bin/bloodainer-agent"

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "[vsock-init] PID 1 started: $(uname -r)"
for mod in virtio_mmio.ko vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko; do
  if [ -f "/lib/modules/$mod" ]; then
    insmod "/lib/modules/$mod" && echo "[vsock-init] loaded $mod" || echo "[vsock-init] FAILED $mod"
  fi
done
if [ -d /sys/bus/virtio/devices ]; then
  echo "[vsock-init] virtio devices: $(ls /sys/bus/virtio/devices 2>/dev/null | tr '\n' ' ')"
fi
echo "[vsock-init] starting bloodainer-agent"
exec /bin/bloodainer-agent
INIT
chmod +x "$ROOT/init"

(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 > "$INITRD")

MARKER="BA-VSOCK-LIVE-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
LOG="$WORK/boot.log"

echo "=== Running signed live AF_VSOCK boot test (marker=$MARKER) ==="
BA_VSOCK_MARKER="$MARKER" "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1
RC=$?
echo "boot_exit=$RC"

grep -E "\[vsock-init\]|vmw_vsock|VSOCK_HOST|VSOCK_STATS|bloodainer-agent" "$LOG" || true

[[ "$RC" -eq 0 ]] || { echo "FAIL: non-zero boot exit $RC"; exit 1; }
grep -q "VSOCK_HOST connected" "$LOG" || { echo "FAIL: vsock stream did not connect"; exit 1; }
grep -q "VSOCK_HOST marker_verified=$MARKER" "$LOG" || { echo "FAIL: marker not echoed back over vsock"; exit 1; }
grep -q "VSOCK_HOST poweroff_ack=1" "$LOG" || { echo "FAIL: missing poweroff ack"; exit 1; }
grep -q "marker_verified=1 state=6" "$LOG" || { echo "FAIL: final VSOCK_STATS did not confirm completion"; exit 1; }

echo "PASS: live AF_VSOCK round trip verified with marker=$MARKER"
