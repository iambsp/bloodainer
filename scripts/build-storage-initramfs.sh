#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 4 ]]; then
  echo "usage: $0 <linux-virt.apk> <busybox-static.apk> <trusted-guest-plan> <output>" >&2
  exit 2
fi
kernel="$1" busybox="$2" plan="$3" output="$4"
[[ "$(shasum -a 256 < "$kernel" | cut -d ' ' -f1)" == e17336fb4cae37b378595d0853c700af8a2336707f219b94308439c8a10e73a0 ]]
[[ "$(shasum -a 256 < "$busybox" | cut -d ' ' -f1)" == 7da9066dac6d32fd2f308b6f43940efa04c2b96efb139a9900fa322cb65b9363 ]]
umask 077
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage"/{bin,dev,proc,sys,modules,disk,rootfs}
tar -xOzf "$busybox" bin/busybox.static > "$stage/bin/busybox"
root=$(cd "$(dirname "$0")/.." && pwd)
cp "$root/guest/storage-init.sh" "$stage/init"
cp "$plan" "$stage/plan"
cp "$root/guest/storage-functions.sh" "$stage/storage-functions"
python3 "$root/scripts/build-arm64-elf.py" "$root/guest/launch.S" "$stage/bin/launch"
chmod 0755 "$stage/init" "$stage/bin/busybox"
mods=(
  drivers/virtio/virtio_mmio drivers/block/virtio_blk
  lib/crc/crc16 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 fs/overlayfs/overlay
)
for module in "${mods[@]}"; do
  tar -xOzf "$kernel" "lib/modules/6.18.71-0-virt/kernel/$module.ko.gz" |
    gzip -dc > "$stage/modules/${module##*/}.ko"
done
(cd "$stage" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n) > "$output"
