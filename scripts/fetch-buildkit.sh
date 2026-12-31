#!/usr/bin/env bash
set -euo pipefail

# Download and verify the pinned official Linux ARM64 BuildKit release archive
# into a disposable destination directory (never installs globally).
VERSION="${BUILDKIT_VERSION:-v0.35.2}"
EXPECTED_SHA256="57def7822b3159b49843bcce41adde80f5622d0f28352acd5779a082b6ab9eb1"
URL="https://github.com/moby/buildkit/releases/download/${VERSION}/buildkit-${VERSION}.linux-arm64.tar.gz"
DEST="${1:?usage: $0 <disposable-output-dir>}"

if [[ "$VERSION" != "v0.35.2" ]]; then
  echo "error: only pinned version v0.35.2 has a verified SHA-256 in this script" >&2
  exit 2
fi

mkdir -p "$DEST"
ARCHIVE="$DEST/buildkit-${VERSION}.linux-arm64.tar.gz"
if [[ ! -f "$ARCHIVE" ]]; then
  curl -fsSL --proto '=https' --tlsv1.2 -o "$ARCHIVE.tmp" "$URL"
  mv "$ARCHIVE.tmp" "$ARCHIVE"
fi

ACTUAL_SHA256="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  echo "error: SHA-256 mismatch for $ARCHIVE: got $ACTUAL_SHA256 expected $EXPECTED_SHA256" >&2
  rm -f "$ARCHIVE"
  exit 1
fi

echo "VERIFIED $ARCHIVE sha256=$ACTUAL_SHA256"
tar -xzf "$ARCHIVE" -C "$DEST"
ls -la "$DEST/bin"
