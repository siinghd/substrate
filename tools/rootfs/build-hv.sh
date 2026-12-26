#!/usr/bin/env bash
# Build a bootable hv-tier disk: a root filesystem plus guestd and an init.
#
# Usage: sudo tools/rootfs/build-hv.sh NAME SOURCE [templates-build flags]
#   SOURCE is a directory, or the output of `docker export` (gzip accepted).
#
# Needs root (file ownership), mkfs.ext4, and what `make bin guestd-static`
# builds. Set GUESTD or TEMPLATES_BUILD to use other binaries.
set -euo pipefail

if [[ $# -lt 2 || "$1" == -* ]]; then
  sed -n '2,8s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
name=$1 source=$2
shift 2

repo=$(cd "$(dirname "$0")/../.." && pwd)
guestd=${GUESTD:-$repo/bin/guestd}
builder=${TEMPLATES_BUILD:-$repo/bin/templates-build}
for bin in "$guestd" "$builder"; do
  if [[ ! -x "$bin" ]]; then
    echo "$bin is missing; run 'make bin guestd-static' as your own user first" >&2
    exit 1
  fi
done

if [[ -d "$source" ]]; then from=--dir; else from=--from-oci-tar; fi
exec "$builder" --name "$name" "$from" "$source" --ext4 --guestd "$guestd" "$@"
