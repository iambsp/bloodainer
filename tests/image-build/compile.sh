#!/bin/sh
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 OUTPUT" >&2
    exit 2
fi
case "$1" in
    /*) output=$1 ;;
    *) output=$PWD/$1 ;;
esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
blood=${BLOOD:-"$HOME/.blood/bin/blood"}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/ba-image-compiler.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/native"
cp "$root"/image_*.blood "$root/json_util.blood" "$scratch/"
cp "$root"/native/ba_image*.c "$scratch/native/"
cp "$root/tests/image-build/"*.blood "$scratch/"
cd "$scratch"
"$blood" check --all-errors
"$blood" test
"$blood" build -o "$output"
