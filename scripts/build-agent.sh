#!/usr/bin/env bash
set -euo pipefail

# Reproducibly cross-compiles guest/bloodainer-agent.c into a static aarch64 Linux
# ELF binary using zig cc (-target aarch64-linux-musl -static) with no system installs.
# Uses ZIG env var if provided; otherwise downloads and SHA256-verifies Zig 0.17.1
# into a private temporary directory.

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <output-agent-binary>" >&2
  exit 2
fi

OUT_BIN="$1"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO_ROOT/guest/bloodainer-agent.c"

ZIG_VER="0.17.1"
ZIG_URL="https://ziglang.org/download/0.17.1/zig-aarch64-macos-0.17.1.tar.xz"
ZIG_SHA256="75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d"

TMP_DIR="$(mktemp -d /tmp/ba-agent-build.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT
umask 077

if [[ -n "${ZIG:-}" ]]; then
  ZIG_BIN="$ZIG"
else
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP_DIR/zig.tar.xz" "$ZIG_URL"
  echo "$ZIG_SHA256  $TMP_DIR/zig.tar.xz" | shasum -a 256 -c -
  tar -xf "$TMP_DIR/zig.tar.xz" -C "$TMP_DIR"
  ZIG_BIN="$TMP_DIR/zig-aarch64-macos-$ZIG_VER/zig"
fi

export ZIG_GLOBAL_CACHE_DIR="$TMP_DIR/zig-global-cache"
export ZIG_LOCAL_CACHE_DIR="$TMP_DIR/zig-local-cache"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR" "$(dirname "$OUT_BIN")"

"$ZIG_BIN" cc -target aarch64-linux-musl -static -O2 -Wall -Wextra "$SRC" -o "$OUT_BIN"
file "$OUT_BIN"
shasum -a 256 "$OUT_BIN"
