#!/usr/bin/env bash
set -euo pipefail

# Builds a tiny reproducible cpio.gz initramfs for ARM64 Linux 6.18.71
# using Alpine v3.23 official busybox-static + virtio-mmio kernel modules.

OUT_DIR="${1:-/tmp/bloodainer-kernel}"
INITRD_OUT="${2:-$OUT_DIR/initramfs.cpio.gz}"
ROOT="$OUT_DIR/initramfs-root"
KAPK="$OUT_DIR/linux-virt-6.18.71-r0.apk"

mkdir -p "$OUT_DIR"
rm -rf "$ROOT"
mkdir -p "$ROOT"/{bin,dev,etc,lib/modules,proc,sys,tmp}

# Fetch official Alpine v3.23 aarch64 busybox-static APK (cached in $OUT_DIR)
BB_APK="$OUT_DIR/busybox-static.apk"
if [[ ! -f "$BB_APK" ]]; then
  BB_NAME=$(curl -fsSL "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/" \
    | grep -oE 'busybox-static-[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+\.apk' | sort -u | tail -n 1)
  [[ -n "$BB_NAME" ]] || { echo "FAIL: could not locate busybox-static APK"; exit 1; }
  echo "Downloading $BB_NAME..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$BB_APK" \
    "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/$BB_NAME"
fi

tar -xzf "$BB_APK" -C "$ROOT" bin/busybox.static
for cmd in sh mount ls cat poweroff echo uname tr insmod gunzip grep sleep; do
  ln -sf busybox.static "$ROOT/bin/$cmd"
done

# Extract minimal virtio-mmio + balloon + blk + net + vsock kernel modules if kernel APK is present
if [[ -f "$KAPK" ]]; then
  MODS=(
    "lib/modules/6.18.71-0-virt/kernel/drivers/virtio/virtio_mmio.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/drivers/virtio/virtio_balloon.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/drivers/block/virtio_blk.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/net/core/failover.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/drivers/net/net_failover.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/drivers/net/virtio_net.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vsock.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz"
    "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz"
  )
  tar -xzf "$KAPK" -C "$ROOT" "${MODS[@]}"
  for m in "${MODS[@]}"; do
    base=$(basename "$m" .gz)
    gunzip -c "$ROOT/$m" > "$ROOT/lib/modules/$base"
    rm -f "$ROOT/$m"
  done
  rm -rf "$ROOT/lib/modules/6.18.71-0-virt"
fi

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo ""
echo "[bloodainer-init] userspace PID 1 started!"
echo "[bloodainer-init] kernel: $(uname -a)"

for mod in virtio_mmio.ko virtio_balloon.ko virtio_blk.ko failover.ko net_failover.ko virtio_net.ko vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko; do
  if [ -f "/lib/modules/$mod" ]; then
    insmod "/lib/modules/$mod" 2>/dev/null && echo "[bloodainer-init] loaded $mod" || echo "[bloodainer-init] skip $mod"
  fi
done

if [ -d /sys/bus/virtio/devices ]; then
  echo "[bloodainer-init] virtio devices: $(ls /sys/bus/virtio/devices 2>/dev/null | tr '\n' ' ')"
fi
echo "[bloodainer-init] triggering clean PSCI SYSTEM_OFF"
poweroff -f
INIT
chmod +x "$ROOT/init"

(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 > "$INITRD_OUT")
ls -lh "$INITRD_OUT"
echo "OK: built $INITRD_OUT"
