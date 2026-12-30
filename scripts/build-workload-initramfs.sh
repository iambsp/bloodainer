#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 4 || "$4" != /* ]]; then
  echo "usage: $0 <busybox-static.apk> <rootfs-dir> <initramfs-out> <absolute-command> [args...]" >&2
  exit 2
fi
tool_dir="$(cd "$(dirname "$0")" && pwd)"
apk="$1"
rootfs="$2"
output="$3"
shift 3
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
chmod 0755 "$stage/bin/busybox"
cp -RP "$rootfs/." "$stage/rootfs/"
cp "$tool_dir/../guest/run-init.sh" "$stage/init"
chmod 0755 "$stage/init"
if [[ -n "${BLOODAINER_NET_MODULES:-}" ]]; then
  mkdir "$stage/net-modules"
  for module in virtio_mmio failover net_failover virtio_net; do
    gzip -dc "$BLOODAINER_NET_MODULES/$module.ko.gz" > "$stage/net-modules/$module.ko"
  done
fi
python3 - "$stage/argv" "$@" <<'PY'
import pathlib
import shlex
import sys

pathlib.Path(sys.argv[1]).write_text("set -- " + shlex.join(sys.argv[2:]) + "\n")
PY
(cd "$stage" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n > "$archive")
cp "$archive" "$output"
