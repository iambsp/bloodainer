#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 1 ]]; then
    echo "usage: $0 <new-private-directory>" >&2
    exit 2
fi
umask 077
mkdir -- "$1"
disk="$1/guest.raw"
(set -C; : > "$disk")
truncate -s 512m "$disk"
mke2fs -q -F -t ext4 "$disk"
printf '%s\n' "$disk"
