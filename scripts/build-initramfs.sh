#!/usr/bin/env bash
set -euo pipefail

# Builds a tiny reproducible cpio.gz initramfs for ARM64 Linux 6.18.71
# using Alpine v3.23 official busybox-static (no giant binaries committed to git).

OUT_DIR="${1:-/tmp/bloodainer-kernel}"
INITRD_OUT="${2:-$OUT_DIR/initramfs.cpio.gz}"
ROOT="$OUT_DIR/initramfs-root"

mkdir -p "$OUT_DIR"
rm -rf "$ROOT"
mkdir -p "$ROOT"/{bin,dev,etc,proc,sys,tmp}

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
ln -sf busybox.static "$ROOT/bin/sh"
ln -sf busybox.static "$ROOT/bin/mount"
ln -sf busybox.static "$ROOT/bin/ls"
ln -sf busybox.static "$ROOT/bin/cat"
ln -sf busybox.static "$ROOT/bin/poweroff"
ln -sf busybox.static "$ROOT/bin/echo"
ln -sf busybox.static "$ROOT/bin/uname"

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo ""
echo "[bloodainer-init] userspace PID 1 started!"
echo "[bloodainer-init] kernel: $(uname -a)"
if [ -d /sys/bus/virtio/devices ]; then
  echo "[bloodainer-init] virtio devices: $(ls /sys/bus/virtio/devices 2>/dev/null | tr '\n' ' ')"
fi
echo "[bloodainer-init] triggering clean PSCI SYSTEM_OFF"
poweroff -f
INIT
chmod +x "$ROOT/init"

# Pack as newc cpio.gz
(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 > "$INITRD_OUT")
ls -lh "$INITRD_OUT"
echo "OK: built $INITRD_OUT"
