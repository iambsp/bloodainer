#!/usr/bin/env bash
# Run only with a locally built, HVF-signed binary and trusted matching Linux artifacts.
set -euo pipefail
if [[ $# != 3 ]]; then
    echo "usage: $0 <signed-bloodainer> <arm64-Image> <prepared-initramfs-root>" >&2
    exit 2
fi
scratch=$(mktemp -d /tmp/ba-linux-balloon.XXXXXX)
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/root/"{bin,dev,proc,sys,tmp}
cp "$3/bin/busybox.static" "$scratch/root/bin/busybox"
cp "$3/lib/modules/"{virtio_mmio,virtio_balloon}.ko "$scratch/root/"
ln -s busybox "$scratch/root/bin/sh"
cat > "$scratch/root/init" <<'INIT'
#!/bin/sh
set -eu
bb=/bin/busybox
"$bb" mount -t proc proc /proc
"$bb" mount -t sysfs sysfs /sys
"$bb" mount -t devtmpfs devtmpfs /dev
"$bb" mount -t tmpfs -o size=32m tmpfs /tmp
printf 'balloon fixture sentinel\n' > /tmp/sentinel
echo BA_REPORT_BASELINE
"$bb" dd if=/dev/urandom of=/tmp/working bs=1048576 count=24
echo BA_REPORT_ACTIVE
"$bb" insmod /virtio_mmio.ko
(
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        "$bb" awk '
            $1 == "some" {some=substr($2, 7)+0}
            $1 == "full" {full=substr($2, 7)+0; valid=1}
            END {if (valid) printf "BA_REPORT_PSI %.0f %.0f\n", some*100, full*100}
        ' /proc/pressure/memory
        "$bb" sleep 1
    done
) &
sampler=$!
"$bb" insmod /virtio_balloon.ko
echo BA_REPORT_MODULE_READY
"$bb" sleep 3
"$bb" rm /tmp/working
echo BA_REPORT_WORKING_SET_FREED
"$bb" sleep 7
echo BA_REPORT_RELEASED
test "$("$bb" cat /tmp/sentinel)" = "balloon fixture sentinel"
echo BA_REPORT_SENTINEL_OK
kill "$sampler" 2>/dev/null || true
wait "$sampler" 2>/dev/null || true
"$bb" poweroff -f
INIT
chmod 0755 "$scratch/root/init"
(cd "$scratch/root" && find . | cpio -o -H newc --quiet | gzip -n) > "$scratch/initramfs.gz"
python3 - "$1" "$2" "$scratch/initramfs.gz" <<'PY'
import os
import re
import subprocess
import sys

env = dict(os.environ, BLOODAINER_REPORT_FIXTURE="1")
with subprocess.Popen(
    [sys.argv[1], "boot", sys.argv[2], "256", sys.argv[3], "report-psi"],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
) as vm:
    try:
        output, _ = vm.communicate(timeout=35)
    except subprocess.TimeoutExpired:
        vm.kill()
        output, _ = vm.communicate()
        print(output, end="")
        raise SystemExit("Linux balloon run timed out")
print(output, end="")
if vm.returncode or not re.search(r"BALLOON_TOTAL reports=[1-9]\d* remapped=[1-9]\d*", output):
    raise SystemExit("Linux balloon report did not return guest memory")
if not any(int(before) > int(after) > 0 for before, after in
           re.findall(r"footprint_before=(\d+) footprint_after=(\d+)", output)):
    raise SystemExit("No observed VMM physical footprint reduction")
for phase in ("HOST_BASELINE", "BASELINE", "ACTIVE", "RELEASED", "SHUTDOWN"):
    if not re.search(rf"BALLOON_PHASE {phase} footprint=[1-9]\d*", output):
        raise SystemExit(f"Missing physical footprint for phase {phase}")
negotiated = re.search(r"BALLOON_NEGOTIATED features=0x([0-9a-f]+) queue=(2|4) size=([1-9]\d*)", output)
if not negotiated or not int(negotiated[1], 16) & (1 << 5):
    raise SystemExit("Reporting feature negotiation was not observed")
if "BA_REPORT_SENTINEL_OK" not in output:
    raise SystemExit("Guest did not verify its retained file")
PY
