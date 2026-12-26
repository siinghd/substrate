#!/usr/bin/env bash
# Pack what `make bin guestd-static` built into dist/substrate_VERSION_ARCH.tar.gz.
#
# Usage: tools/release/archive.sh VERSION ARCH
set -euo pipefail
[[ $# -eq 2 ]] || { sed -n '4p' "$0" >&2; exit 2; }
cd "$(dirname "$0")/../.."
name=substrate_$1_$2

for f in noded cell subctl substrate-shim templates-build guestd SHA256SUMS; do
  [[ -f bin/$f ]] || { echo "bin/$f is missing; run 'make bin guestd-static'" >&2; exit 1; }
done
(cd bin && sha256sum --check --quiet --strict SHA256SUMS)

mkdir -p dist
stage=$(mktemp -d)
trap 'rm -r "$stage"' EXIT
mkdir -p "$stage/$name/tools"
# The plan and the research are what the documents link to.
cp -r bin deploy docs research substrate-plan.md LICENSE README.md CHANGELOG.md SECURITY.md "$stage/$name/"
cp -r tools/rootfs tools/kernel tools/gvisor "$stage/$name/tools/"
python3 -I tools/release/licenses.py > "$stage/$name/THIRD_PARTY_LICENSES"

# Fixed order, owner and time, so that the same input gives the same archive.
tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner \
  --mtime="@$(git log -1 --format=%ct)" -cf - "$name" | gzip -n > "dist/$name.tar.gz"
echo "==> wrote dist/$name.tar.gz"
