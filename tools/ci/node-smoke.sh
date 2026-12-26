#!/usr/bin/env bash
# Check an installed node end to end, as docs/INSTALL.md describes: build an
# image from Alpine, register it, and run a command in a gVisor sandbox.
#
# Run as root on a machine where substrate-noded is running. It creates one
# image, one template and one sandbox, and destroys the sandbox.
set -euo pipefail
cd "$(dirname "$0")/../.."

env_value() { sed -n "s/^$1=//p" /etc/substrate/noded.env; }
SUBSTRATE_URL=${SUBSTRATE_URL:-http://127.0.0.1:8080}
SUBSTRATE_KEY=$(env_value SUBSTRATE_API_KEY)
admin=$(env_value SUBSTRATE_ADMIN_KEY)
export SUBSTRATE_URL SUBSTRATE_KEY
field() { python3 -I -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
# The header goes through a file, so that no key shows up in the process list.
post() { # key path body
  curl --fail-with-body --silent --show-error -X POST "$SUBSTRATE_URL$2" \
    -H @<(printf 'Authorization: Bearer %s\n' "$1") \
    -H "Idempotency-Key: smoke-$(openssl rand -hex 16)" -H 'Content-Type: application/json' -d "$3"
}

for _ in $(seq 60); do
  curl --fail --silent "$SUBSTRATE_URL/healthz" >/dev/null && break
  sleep 1
done
curl --fail --silent --show-error "$SUBSTRATE_URL/healthz" >/dev/null

work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
case "$(uname -m)" in
  x86_64)  sum=b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53 ;;
  aarch64) sum=ec3045bc27d4fdb0a6f4405f7f8a71058477832225c03f853f062e949d442964 ;;
esac
curl --fail --silent --show-error --location -o "$work/alpine.tgz" \
  "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/$(uname -m)/alpine-minirootfs-3.25.1-$(uname -m).tar.gz"
echo "$sum  $work/alpine.tgz" | sha256sum --check --quiet

name=smoke-$(openssl rand -hex 4)
templates-build --name "$name" --from-oci-tar "$work/alpine.tgz" >"$work/build.log"
rootfs=$(sed -n 's/^==> installed //p' "$work/build.log")
post "$admin" /v1/admin/images "{\"name\":\"$name\",\"rootfs_path\":\"$rootfs\"}" >/dev/null
post "$SUBSTRATE_KEY" /v1/templates "{\"name\":\"$name\",\"image\":\"$name\"}" >/dev/null

sb=$(subctl sandboxes create --template "$name" | field id)
kernel=$(subctl exec "$sb" -- uname -r)
[[ "$kernel" == *gvisor* ]] || { echo "kernel is $kernel, not gVisor's" >&2; exit 1; }
subctl exec "$sb" -- nslookup dl-cdn.alpinelinux.org >/dev/null || { echo "DNS does not work in the sandbox" >&2; exit 1; }
subctl sandboxes destroy "$sb" >/dev/null
echo "node smoke test passed (kernel $kernel)"
