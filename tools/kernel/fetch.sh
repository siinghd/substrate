#!/usr/bin/env bash
# Download the pinned hv guest kernel and check its SHA-256.
#
# Usage: tools/kernel/fetch.sh [OUTPUT]   (default: ./vmlinux)
#
# This is Firecracker's own CI kernel. Its config has what the hv tier needs:
# IP_PNP (the kernel sets the address from the command line), VIRTIO_VSOCKETS
# (the agent connection), EXT4_FS, DEVTMPFS and VMGENID. It is meant for
# testing; for production build a kernel you maintain with the same options.
set -euo pipefail

VERSION=6.1.155
BASE=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15

case "${ARCH:-$(uname -m)}" in
  x86_64)  arch=x86_64  sum=e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2 ;;
  aarch64) arch=aarch64 sum=e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591 ;;
  *) echo "no pinned kernel for ${ARCH:-$(uname -m)}" >&2; exit 1 ;;
esac

out=${1:-vmlinux}
matches() { echo "$sum  $1" | sha256sum --check --status; }

if [[ -f "$out" ]] && matches "$out"; then
  echo "==> $out is already the pinned kernel"
  exit 0
fi
# Next to the target, so that it is never seen half-written.
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' \
  --output "$tmp" "$BASE/$arch/vmlinux-$VERSION"
if ! matches "$tmp"; then
  echo "SHA-256 mismatch for vmlinux-$VERSION ($arch); not installing it" >&2
  exit 1
fi
chmod 0644 "$tmp"
mv "$tmp" "$out"
echo "==> wrote $out (vmlinux-$VERSION, $arch)"
