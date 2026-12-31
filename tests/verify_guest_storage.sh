#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 6 ]]; then
  echo "usage: $0 <signed-bloodainer> <Image> <kernel-apk> <busybox-apk> <probe-layout> <busybox-layout>" >&2
  exit 2
fi
ba=$1 kernel=$2 kapk=$3 bbapk=$4
root=$(cd "$(dirname "$0")/.." && pwd)
probe=2359a8cc3ff0a10595653ef34fccadf5855db4f63d7aea6e84bf531d4fd83b51
busy=049bef498eca568213ceea298e0548f7c0fdf95aa5fd4e5e69688b8fc4b723a4
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cp -R "$5" "$d/probe"
cp -R "$6" "$d/busy"
disk=$("$root/scripts/create-storage-disk.sh" "$d/disk")
build() { "$root/scripts/build-storage-initramfs.sh" "$kapk" "$bbapk" "$d/$1.plan" "$d/$1.gz"; }
run() {
  if ! /usr/bin/time -l "$ba" "$@" > "$d/last.log" 2>&1; then
    cat "$d/last.log"
    return 1
  fi
  awk '/maximum resident set size/ {print "peak_rss_bytes=" $1}' "$d/last.log"
  grep -q 'BA-STORAGE-OK' "$d/last.log"
}
printf 'true\n' > "$d/import.plan"
build import
run guest-disk-import "$kernel" "$d/import.gz" "$disk" "$d/probe" probe "sha256:$probe"
run guest-disk-import "$kernel" "$d/import.gz" "$disk" "$d/busy" image "sha256:$busy"

whiteout=$(python3 - "$d/whiteouts" <<'PYFIXTURE'
import hashlib
import io
import json
import pathlib
import sys
import tarfile

layout = pathlib.Path(sys.argv[1])
blobs = layout / "blobs" / "sha256"
blobs.mkdir(parents=True)
prefix = "application/vnd.oci.image."

def blob(media, payload):
    digest = hashlib.sha256(payload).hexdigest()
    (blobs / digest).write_bytes(payload)
    return {"mediaType": prefix + media, "digest": "sha256:" + digest, "size": len(payload)}

def encode(value):
    return json.dumps(value).encode()

def layer(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        directory = tarfile.TarInfo("opaque")
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        archive.addfile(directory)
        for name, data, mode in entries:
            member = tarfile.TarInfo(name)
            member.mode = mode
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return blob("layer.v1.tar", buffer.getvalue())

layers = [
    layer([("remove", b"old", 0o644), ("opaque/old", b"old", 0o644)]),
    layer([(".wh.remove", b"", 0), ("opaque/new", b"new", 0o751),
           ("opaque/.wh..wh..opq", b"", 0)]),
]
config = blob("config.v1+json", encode({
    "architecture": "arm64", "os": "linux", "config": {"Cmd": ["/unused"]},
    "rootfs": {"type": "layers", "diff_ids": [layer["digest"] for layer in layers]},
}))
manifest = blob("manifest.v1+json", encode({"schemaVersion": 2, "config": config, "layers": layers}))
print(manifest["digest"])
manifest.update(platform={"architecture": "arm64", "os": "linux"},
                annotations={"org.opencontainers.image.ref.name": "test"})
(layout / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
(layout / "index.json").write_bytes(encode({"schemaVersion": 2, "manifests": [manifest]}))
PYFIXTURE
)
printf "image=/disk/images/%s\n" "${whiteout#sha256:}" > "$d/whiteout.plan"
cat >> "$d/whiteout.plan" <<'PLAN'
set -e
test ! -e "$image/remove"
test ! -e "$image/.wh.remove"
test ! -e "$image/opaque/old"
test ! -e "$image/opaque/.wh..wh..opq"
test "$("$bb" cat "$image/opaque/new")" = new
test "$("$bb" stat -c %a "$image/opaque/new")" = 751
PLAN
build whiteout
run guest-disk-import "$kernel" "$d/whiteout.gz" "$disk" "$d/whiteouts" test "$whiteout"

printf "busy='%s'\nprobe='%s'\n" "$busy" "$probe" > "$d/write.plan"
cat >> "$d/write.plan" <<'PLAN'
set -e
test -d "/disk/images/$probe"
"$bb" mkdir /other
storage_container_open first "$busy" /rootfs
storage_container_open second "$busy" /other
! storage_image_prune "$busy" || return 1
volume=$(storage_volume durable)
"$bb" mkdir /rootfs/volume
"$bb" mount --bind "$volume" /rootfs/volume

status=0
"$bb" unshare -mpnuf /bin/launch /bin/busybox sh -c '
    test "$(id -u):$(id -g)" = 65534:65534 || exit 1
    echo persistent >/volume/message || exit 2
    echo busy-out
    echo busy-err >&2
    exit 23
' || status=$?
test "$status" = 23
"$bb" umount /rootfs/volume
echo one >/rootfs/first-marker
echo two >/other/second-marker
test ! -e /other/first-marker
test ! -e /rootfs/second-marker
test ! -e "/disk/images/$busy/first-marker"
test ! -e "/disk/images/$busy/second-marker"
storage_container_close first "$busy" /rootfs
! storage_image_prune "$busy" || return 1
storage_container_close second "$busy" /other
storage_container_remove first
storage_container_remove second
"$bb" dd if=/dev/zero of=/disk/ballast bs=1M count=32 status=none
PLAN
build write
run guest-disk "$kernel" "$d/write.gz" "$disk" open
grep -q busy-out "$d/last.log"
grep -q busy-err "$d/last.log"
cat > "$d/interrupted.plan" <<'PLAN'
storage_image_begin aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa || return 1
echo partial > "$storage_pending/incomplete"
"$bb" sync
echo b > /proc/sysrq-trigger
PLAN
build interrupted
if "$ba" guest-disk "$kernel" "$d/interrupted.gz" "$disk" open > "$d/reset.log" 2>&1; then
  echo "expected an interrupted boot" >&2
  exit 1
fi
grep -q 'PSCI SYSTEM_RESET' "$d/reset.log"
before=$(stat -f %b "$disk")

printf "busy='%s'\nprobe='%s'\n" "$busy" "$probe" > "$d/reboot.plan"
cat >> "$d/reboot.plan" <<'PLAN'
set -e
test ! -e /disk/import
test ! -e /disk/images/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
test ! -e /disk/containers/first
test ! -e /disk/containers/second
test "$("$bb" cat /disk/volumes/durable/message)" = persistent
storage_container_open reboot "$busy" /rootfs
test ! -e /rootfs/first-marker
test ! -e /rootfs/second-marker
"$bb" unshare -mpnuf /bin/launch /bin/busybox true
storage_container_close reboot "$busy" /rootfs
storage_container_open probe "$probe" /rootfs
probe_status=0
"$bb" unshare -mpnuf /bin/launch /probe 37 || probe_status=$?
test "$probe_status" = 37
storage_container_close probe "$probe" /rootfs
"$bb" rm /disk/ballast
"$bb" sync
"$bb" fstrim -v /disk
PLAN
build reboot
run guest-disk "$kernel" "$d/reboot.gz" "$disk" open
grep 'bytes trimmed' "$d/last.log"
after=$(stat -f %b "$disk")
echo "apfs_bytes_before=$((before * 512)) apfs_bytes_after=$((after * 512))"
[[ "$after" -lt "$before" ]]
