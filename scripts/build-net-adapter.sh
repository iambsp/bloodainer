#!/usr/bin/env bash
# Build the optional macOS adapter from a pinned upstream checkout and local GLib.
set -euo pipefail
if [[ $# != 3 ]]; then
  echo "usage: $0 <libslirp-4.9.1-checkout> <glib-prefix> <output.dylib>" >&2
  exit 2
fi
src=$1
glib=$2
output=$3
repo="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$(git -C "$src" rev-parse HEAD)" == 9c744e1e52aa0d9646ed91d789d588696292c21e ]]
[[ -z "$(git -C "$src" status --porcelain)" ]]
build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT
sed -e 's/@SLIRP_MAJOR_VERSION@/4/' -e 's/@SLIRP_MINOR_VERSION@/9/' \
    -e 's/@SLIRP_MICRO_VERSION@/1/' -e 's/@SLIRP_VERSION_STRING@/"4.9.1"/' \
    "$src/src/libslirp-version.h.in" > "$build/libslirp-version.h"
fixture_flags=()
if [[ "${BA_NET_TEST_DROP_SYN_ACK:-0}" == 1 ]]; then
  fixture_flags=(-DBA_NET_TEST_DROP_SYN_ACK)
fi
clang -dynamiclib -O2 -DBUILDING_LIBSLIRP ${fixture_flags[@]+"${fixture_flags[@]}"} \
    -I"$build" -I"$src/src" -I"$glib/include/glib-2.0" \
    -I"$glib/lib/glib-2.0/include" "$repo/native/ba_slirp_backend.c" \
    "$src"/src/*.c -L"$glib/lib" -lglib-2.0 -lresolv -o "$output"
