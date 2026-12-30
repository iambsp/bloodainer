#!/usr/bin/env bash
set -euo pipefail

# Fetches and verifies the official Alpine v3.23 linux-virt 6.18.71 aarch64 kernel
# and decompresses its EFI zboot payload into an uncompressed ARM64 Linux Image.
# No giant binary is committed to git.

OUT_DIR="${1:-/tmp/bloodainer-kernel}"
APK_URL="https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/linux-virt-6.18.71-r0.apk"
APK_SHA256="e17336fb4cae37b378595d0853c700af8a2336707f219b94308439c8a10e73a0"
APK_PATH="$OUT_DIR/linux-virt-6.18.71-r0.apk"
IMAGE_PATH="$OUT_DIR/Image"

mkdir -p "$OUT_DIR"
if [[ ! -f "$APK_PATH" ]]; then
  curl -fsSL --proto '=https' --tlsv1.2 -o "$APK_PATH" "$APK_URL"
fi

echo "$APK_SHA256  $APK_PATH" | shasum -a 256 -c -

tar -xzf "$APK_PATH" -C "$OUT_DIR" boot/vmlinuz-virt boot/config-6.18.71-0-virt

python3 - "$OUT_DIR/boot/vmlinuz-virt" "$IMAGE_PATH" <<'PY'
import gzip, struct, sys
src, dst = sys.argv[1], sys.argv[2]
d = open(src, "rb").read()
poff, plen = struct.unpack_from("<II", d, 0x08)
comp = d[0x18:0x20].rstrip(b"\x00").decode("ascii", "replace")
if not comp.startswith("gzip"):
    raise SystemExit(f"unexpected EFI zboot compression: {comp}")
img = gzip.decompress(d[poff:poff+plen])
magic = struct.unpack_from("<I", img, 0x38)[0]
if magic != 0x644D5241:
    raise SystemExit(f"invalid ARM64 Image magic: 0x{magic:08x}")
open(dst, "wb").write(img)
print(f"OK: {dst} ({len(img)} bytes, magic=0x{magic:08x})")
PY
