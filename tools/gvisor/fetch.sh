#!/usr/bin/env bash
# Download the pinned runsc and check its SHA-512.
#
# Usage: tools/gvisor/fetch.sh [OUTPUT]   (default: ./runsc)
#
# This is the release the kernel tier's live tests are run against. runsc needs the
# programs in gvisor-bin beside it, so the release gets a directory of its own,
# OUTPUT-RELEASE, and OUTPUT becomes a link into it. Replacing that link is one step:
# nobody ever finds a runsc with the programs of another release.
set -euo pipefail

RELEASE=20261214
case "${ARCH:-$(uname -m)}" in
  x86_64)  arch=x86_64  sum=0017f87e94d855d103158a2d506933ba9ea047010d3edeaba5c8e93a6813a18c5fdb0e9e6c98b9605d8e8377244a121a9937eb0aec4154b4fa6d3c3bef6c51fb ;;
  aarch64) arch=aarch64 sum=f0432ea1927fa0a5bddb76678280c3d442cd52df64d22d6f5d5c19ba7945ac9d94e79d3047c349949e1e9d5bbf445006f0e7706cde395f3998b37e6d483becf3 ;;
  *) echo "no pinned runsc for ${ARCH:-$(uname -m)}" >&2; exit 1 ;;
esac
if ! command -v zstd >/dev/null; then
  echo "zstd is needed to unpack gVisor; install the package zstd" >&2
  exit 1
fi

out=${1:-runsc}
if [ -d "$out" ]; then
  echo "$out is a directory; name the file to write" >&2
  exit 1
fi
dir=$out-$RELEASE
tmp=$(mktemp -d "$out.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' --output "$tmp/archive" \
  "https://storage.googleapis.com/gvisor/releases/release/$RELEASE/$arch/gvisor.tar.zstd"
if ! echo "$sum  $tmp/archive" | sha512sum --check --status; then
  echo "SHA-512 mismatch for gVisor $RELEASE ($arch); not installing it" >&2
  exit 1
fi
mkdir "$tmp/new"
zstd -dc "$tmp/archive" | tar -x --no-same-owner -C "$tmp/new" runsc gvisor-bin
# runsc gives up its privileges and starts itself again, so others need access.
chmod -R u=rwX,go=rX "$tmp/new"
# A directory that is there already may be in use, and may be of another
# architecture or incomplete: move it away as a whole.
if [ -e "$dir" ]; then mv -T "$dir" "$tmp/old"; fi
mv -T "$tmp/new" "$dir"
ln -s "$(basename "$dir")/runsc" "$tmp/link"
mv -fT "$tmp/link" "$out"
echo "==> wrote $out (release-$RELEASE, $arch)"
