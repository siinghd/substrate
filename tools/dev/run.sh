#!/usr/bin/env bash
# Run a development node on loopback (`make dev`). Stop it with Ctrl-C.
#
# It uses the process tier: sandboxes are ordinary processes of your user, with
# NO isolation. State lives in .substrate/ (override with SUBSTRATE_DEV_DIR);
# delete that directory to start over.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
dir=${SUBSTRATE_DEV_DIR:-$repo/.substrate}
api=${SUBSTRATE_DEV_API:-127.0.0.1:8080}
gateway=${SUBSTRATE_DEV_GATEWAY:-127.0.0.1:8081}
console=${SUBSTRATE_DEV_CONSOLE:-127.0.0.1:8082}
key=${SUBSTRATE_API_KEY:-sk_dev}
admin=${SUBSTRATE_ADMIN_KEY:-ak_dev}

for bin in noded subctl substrate-shim; do
  [[ -x "$repo/bin/$bin" ]] || { echo "bin/$bin is missing; run 'make bin'" >&2; exit 1; }
done

# Linux limits the path of a unix socket to 107 bytes. Past that, sandboxes only
# report that their agent never appeared.
socket=$dir/data/sandboxes/sb_0123456789abc/agent.sock
if (( ${#socket} > 107 )); then
  echo "$dir is too long a path; set SUBSTRATE_DEV_DIR to a shorter one" >&2
  exit 1
fi

mkdir -p "$dir"
if [[ ! -e "$dir/noded.yaml" ]]; then
  cat > "$dir/noded.yaml" <<YAML
mode: standalone
node:
  data_dir: $dir/data
api:
  listen: $api
  metrics_listen: ""
  console_listen: $console
gateway:
  listen: $gateway
driver:
  name: process
  allow_process: true
  agent_bin: $repo/bin/substrate-shim
backup:
  enabled: false
YAML
fi

SUBSTRATE_INSECURE_DEV=1 SUBSTRATE_API_KEY=$key SUBSTRATE_ADMIN_KEY=$admin \
  "$repo/bin/noded" --config "$dir/noded.yaml" &
node=$!
trap 'kill "$node" 2>/dev/null || true; wait "$node" || true' EXIT
trap 'exit 130' INT TERM

export SUBSTRATE_URL=http://$api SUBSTRATE_KEY=$key
until curl --fail --silent "$SUBSTRATE_URL/healthz" >/dev/null; do
  kill -0 "$node" 2>/dev/null || { echo "noded did not start; see its log above" >&2; exit 1; }
  sleep 0.2
done
if ! "$repo/bin/subctl" templates list | grep -q '"name": "demo"'; then
  "$repo/bin/subctl" templates create --name demo >/dev/null
fi
cat <<MSG

==> ready. In another terminal:

    export SUBSTRATE_URL=$SUBSTRATE_URL SUBSTRATE_KEY=$key
    ./bin/subctl sandboxes create --template demo
    ./bin/subctl exec SANDBOX_ID -- sh -c 'echo hello from \$(pwd)'

MSG
# A config from before the console has no listener for it.
if grep -q '^  console_listen:' "$dir/noded.yaml"; then
  echo "    Console: http://$console with the key $admin"
  echo
fi
wait "$node"
