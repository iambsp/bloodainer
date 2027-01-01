#!/usr/bin/env bash
set -euo pipefail
tool_dir="$(cd "$(dirname "$0")" && pwd)"
base_only=0
kernel_apk=""
if [[ $# == 5 && "$1" == --base && "$2" == --modules ]]; then
  base_only=1
  kernel_apk="$3"
  apk="$4"
  output="$5"
elif [[ $# == 3 && "$1" == --base ]]; then
  base_only=1
  apk="$2"
  output="$3"
elif [[ $# -ge 4 && "$4" == /* ]]; then
  apk="$1"
  rootfs="$2"
  output="$3"
  shift 3
else
  echo "usage: $0 --base [--modules <linux-virt.apk>] <busybox-static.apk> <initramfs-out>" >&2
  echo "       $0 <busybox-static.apk> <rootfs-dir> <initramfs-out> <absolute-command> [args...]" >&2
  exit 2
fi
umask 077
stage="$(mktemp -d)"
archive="$(mktemp)"
trap 'rm -rf "$stage"; rm -f "$archive"' EXIT
digest="$(shasum -a 256 < "$apk")"
if [[ "${digest%% *}" != "7da9066dac6d32fd2f308b6f43940efa04c2b96efb139a9900fa322cb65b9363" ]]; then
  echo "expected pinned Alpine aarch64 busybox-static 1.37.0-r34 APK" >&2
  exit 1
fi
mkdir "$stage"/{bin,dev,proc,sys,rootfs}
tar -xOzf "$apk" bin/busybox.static > "$stage/bin/busybox"
chmod 0755 "$stage/bin/busybox" "$stage/rootfs"
python3 "$tool_dir/build-arm64-elf.py" "$tool_dir/../guest/launch.S" "$stage/bin/launch"
cp "$tool_dir/../guest/run-init.sh" "$stage/init"
chmod 0755 "$stage/init"
if [[ -n "$kernel_apk" ]]; then
  mkdir -p "$stage/modules"
  for module in drivers/virtio/virtio_mmio fs/fuse/fuse fs/fuse/virtiofs; do
    tar -xOzf "$kernel_apk" "lib/modules/6.18.71-0-virt/kernel/$module.ko.gz" |
      gzip -dc > "$stage/modules/${module##*/}.ko"
  done
fi
if [[ -n "${BLOODAINER_NET_MODULES:-}" ]]; then
  mkdir "$stage/net-modules"
  for module in virtio_mmio failover net_failover virtio_net; do
    gzip -dc "$BLOODAINER_NET_MODULES/$module.ko.gz" > "$stage/net-modules/$module.ko"
  done
fi
if [[ "$base_only" == 0 ]]; then
  cp -pRP "$rootfs/." "$stage/rootfs/"
  chmod 0755 "$stage/rootfs"
  python3 - "$stage/argv" "$@" <<'PY'
import pathlib
import shlex
import sys

pathlib.Path(sys.argv[1]).write_text("set -- " + shlex.join(sys.argv[2:]) + "\n")
PY
fi
(cd "$stage" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n > "$archive")
cp "$archive" "$output"
