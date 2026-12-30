#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 ]]; then
  echo "usage: $0 <pinned-linux-virt.apk> <pinned-busybox-static.apk>" >&2
  exit 2
fi

repo="$(cd "$(dirname "$0")/.." && pwd)"
umask 077
scratch="$(mktemp -d /tmp/ba-guest.XXXXXX)"
trap 'rm -rf "$scratch"' EXIT
cp "$1" "$scratch/linux-virt-6.18.71-r0.apk"
"$repo/scripts/fetch-kernel.sh" "$scratch"
"$repo/scripts/build-workload-initramfs.sh" --base "$2" "$scratch/base.gz"
mkdir "$scratch/context" "$scratch/host"
printf 'host-only\n' > "$scratch/host/marker"
python3 "$repo/scripts/build-arm64-elf.py" "$repo/tests/fixtures/probe.S" "$scratch/context/probe"
cat > "$scratch/context/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY probe /probe
COPY marker /marker
ENTRYPOINT ["/probe"]
CMD ["37"]
DOCKERFILE
printf 'marker one\n' > "$scratch/context/marker"
first=$("$repo/bloodainer" build "$scratch/context" Dockerfile "$scratch/first" probe)
repeat=$("$repo/bloodainer" build "$scratch/context" Dockerfile "$scratch/repeat" probe)
[[ "$first" == "$repeat" ]]
diff -r "$scratch/first" "$scratch/repeat"
printf 'marker two\n' > "$scratch/context/marker"
changed=$("$repo/bloodainer" build "$scratch/context" Dockerfile "$scratch/changed" probe)
[[ "$first" != "$changed" ]]

mkdir -p "$scratch/timer/bin"
tar -xOzf "$2" bin/busybox.static > "$scratch/timer/bin/busybox"
chmod 0755 "$scratch/timer/bin" "$scratch/timer/bin/busybox"
"$repo/scripts/build-workload-initramfs.sh" "$2" "$scratch/timer" "$scratch/timer.gz" /bin/busybox sh -ec '
  test "$(/bin/busybox id -u)" = 65534
  test "$(/bin/busybox id -g)" = 65534
  test ! -e /dev/console
  test ! -e /proc/self
  for wake in 1 2 3; do
    /bin/busybox sleep 0.25
    printf "wake %s\n" "$wake"
  done
'

python3 - "$repo/bloodainer" "$scratch" <<'PY'
import json
import pathlib
import resource
import shutil
import subprocess
import sys
import time

exe, scratch = sys.argv[1], pathlib.Path(sys.argv[2])
def run(*args):
    return subprocess.run([exe, *args], cwd=scratch / "host",
                          capture_output=True, timeout=35)

for layout, marker, override, status in (
    ("first", b"marker one\n", [], 37),
    ("repeat", b"marker one\n", [], 37),
    ("changed", b"marker two\n", ["19"], 19),
):
    result = run("run-oci", scratch / "Image", scratch / "base.gz", scratch / layout, "probe", *override)
    assert (result.returncode, result.stdout, result.stderr) == (status, marker, b"guest probe stderr\n"), result
    print(f"PASS {layout}: stdout={marker!r} stderr={result.stderr!r} status={status} PSCI and HVF cleanup")

shutil.copytree(scratch / "first", scratch / "corrupt")
layout = scratch / "corrupt"
idx = json.loads((layout / "index.json").read_bytes())
def blob(desc):
    return layout / "blobs" / "sha256" / desc["digest"].split(":")[1]
manifest = json.loads(blob(idx["manifests"][0]).read_bytes())
path = blob(manifest["layers"][0])
data = bytearray(path.read_bytes())
data[-1] ^= 1
path.write_bytes(data)
result = run("run-oci", scratch / "Image", scratch / "base.gz", layout, "probe")
assert result.returncode == 125 and result.stdout == b"" and b"verification failed" in result.stderr, result
print("PASS changed same-size OCI layer bytes rejected before VM startup")

cpu_start = resource.getrusage(resource.RUSAGE_CHILDREN)
wall_start = time.monotonic()
result = run("guest-run", scratch / "Image", scratch / "timer.gz")
wall_elapsed = time.monotonic() - wall_start
cpu_end = resource.getrusage(resource.RUSAGE_CHILDREN)
cpu_elapsed = (cpu_end.ru_utime - cpu_start.ru_utime) + (cpu_end.ru_stime - cpu_start.ru_stime)
assert (result.returncode, result.stdout, result.stderr) == (0, b"wake 1\nwake 2\nwake 3\n", b""), result
assert wall_elapsed >= 0.75 and cpu_elapsed < wall_elapsed - 0.45, (wall_elapsed, cpu_elapsed)
print(f"PASS guest UID/GID 65534, no proc/console, three timer wakeups and clean exit ({wall_elapsed:.3f}s wall, {cpu_elapsed:.3f}s host CPU)")
PY
