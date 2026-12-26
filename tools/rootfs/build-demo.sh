#!/usr/bin/env bash
# Build the demo tree for the PROCESS tier, where sandboxes run host binaries
# and only need some directories and files to look at.
#
# It holds no shell or libc, so it cannot serve the isolated tiers. For those
# see docs/TEMPLATES.md and build-hv.sh.
#
# Usage: tools/rootfs/build-demo.sh [output-dir]
set -euo pipefail

if [[ $# -gt 1 || "${1:-}" == -* ]]; then
  echo "usage: $0 [output-dir]" >&2
  echo "for a bootable hv image use tools/rootfs/build-hv.sh" >&2
  exit 2
fi
OUT="${1:-tools/rootfs/demo-rootfs}"
# It is deleted below, so only ever replace something this script made.
MARKER=".substrate-demo-rootfs"
if [[ -e "$OUT" && ! -e "$OUT/$MARKER" ]]; then
  echo "$OUT exists and was not made by this script; remove it yourself" >&2
  exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT"/{etc,root,tmp,workspace,run,usr/bin,usr/local/bin}
touch "$OUT/$MARKER" "$OUT/etc/machine-id"
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$OUT/etc/passwd"
cat > "$OUT/workspace/README.md" <<'MD'
# Demo workspace

This is the substrate demo template. Try:

    subctl exec <sandbox> -- sh -c 'python3 --version; node --version'
MD
echo "export PS1='sandbox> '" > "$OUT/root/.profile"
echo "==> built $OUT"
