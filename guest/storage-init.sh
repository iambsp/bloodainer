#!/bin/busybox sh
# This supervisor and /plan are trusted inputs to guest-disk.
export PATH=/bin
bb=/bin/busybox
fail() {
    echo "BA-STORAGE-ERROR $1"
    "$bb" sync
    "$bb" poweroff -f
    exit 1
}
"$bb" mount -t devtmpfs devtmpfs /dev || fail devtmpfs
"$bb" mount -t proc proc /proc || fail proc
"$bb" mount -t sysfs sysfs /sys || fail sysfs
for module in virtio_mmio virtio_blk crc16 mbcache jbd2 ext4 overlay; do
    "$bb" insmod "/modules/$module.ko" || fail "$module"
done
"$bb" mount -t ext4 -o nodev,nosuid /dev/vda /disk || fail mount
. /storage-functions || fail functions
storage_initialize || fail initialize
if [ -f /storage-import ]; then
    . /storage-import || fail import
fi
( . /plan )
[ "$?" = 0 ] || fail plan
"$bb" sync
"$bb" umount /disk || fail unmount
echo "BA-STORAGE-OK"
"$bb" poweroff -f
