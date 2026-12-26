#!/usr/bin/env bash
# Run every client against a real noded, using the process tier.
#
# The clients' own tests talk to fakes that accept anything, which is how a
# DELETE without its required header passed for so long. `make dev` starts the
# node, so this also covers the quickstart. After a short check, each client
# runs the live suite it ships.
#
# Usage: tools/conformance/run.sh [subctl|python|typescript|go|mcp ...]
# Needs `make bin` and Go, and `npm ci` in mcp/ for the mcp client.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
here=$repo/tools/conformance
clients=("$@")
[[ $# -gt 0 ]] || clients=(subctl python typescript go mcp)

# Short on purpose: the agent socket lives below it, and a unix socket path is
# capped near 108 bytes.
work=$(mktemp -d /tmp/sbconf.XXXXXX)
node=
cleanup() {
  if [[ -n "$node" ]]; then
    kill "$node" 2>/dev/null || true
    wait "$node" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

free_ports() {
  python3 -I -c 'import socket
s = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
print(*(x.getsockname()[1] for x in s))'
}
read -r api gateway < <(free_ports)

export SUBSTRATE_API_KEY=sk_conformance_$RANDOM$RANDOM
: >"$work/node.log"
SUBSTRATE_DEV_DIR=$work SUBSTRATE_DEV_API=127.0.0.1:$api SUBSTRATE_DEV_GATEWAY=127.0.0.1:$gateway \
  "$repo/tools/dev/run.sh" >"$work/node.log" 2>&1 &
node=$!
for _ in $(seq 150); do
  grep -q '==> ready' "$work/node.log" && break
  kill -0 "$node" 2>/dev/null || break
  sleep 0.2
done
if ! grep -q '==> ready' "$work/node.log"; then
  cat "$work/node.log" >&2
  echo "the node did not become ready" >&2
  exit 1
fi

export SUBSTRATE_URL=http://127.0.0.1:$api SUBSTRATE_KEY=$SUBSTRATE_API_KEY
failed=()
for client in "${clients[@]}"; do
  echo "==> $client"
  case "$client" in
    subctl)     "$here/subctl.sh" "$repo/bin/subctl" &&
                (cd "$repo" && go test ./cmd/subctl -run '^TestLive$' -count=1) ;;
    python)     PYTHONPATH=$repo/sdk/python python3 "$here/check.py" &&
                python3 "$repo/sdk/python/test_live.py" ;;
    typescript) node "$here/check.mjs" && node "$repo/sdk/typescript/test/live.mjs" ;;
    go)         (cd "$here/go" && go run .) &&
                (cd "$repo/sdk/go" && go test ./substrate -run '^TestLive$' -count=1) ;;
    mcp)        node "$here/mcp.mjs" && node "$repo/mcp/test/live.mjs" ;;
    *) echo "unknown client $client" >&2; exit 2 ;;
  esac && echo "    ok" || failed+=("$client")
done
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "FAILED: ${failed[*]}" >&2
  tail -n 40 "$work/node.log" >&2
  exit 1
fi
echo "==> all clients conform"
