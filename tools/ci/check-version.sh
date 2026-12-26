#!/usr/bin/env bash
# Every binary must report the version it was built with, and --version must not
# start a server. The guest agent has no such flag: noded recognises it by its Go
# build information, so that must survive the flags of the Makefile.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -r "$out"' EXIT
want=v0.0.0-check
for cmd in noded cell subctl templates-build; do
  CGO_ENABLED=0 go build -ldflags "-X github.com/substrate-sh/substrate/internal/version.Version=$want" \
    -o "$out/$cmd" "./cmd/$cmd"
  # A binary that ignores the flag would run until the timeout stops it.
  got=$(timeout 10 "$out/$cmd" --version </dev/null) || { echo "$cmd --version failed" >&2; exit 1; }
  if [[ "$got" != *" $want"* ]]; then
    echo "$cmd --version printed: $got" >&2
    exit 1
  fi
done
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$out/shim" ./cmd/shim
go version -m "$out/shim" | grep -q $'\tpath\t.*/cmd/shim$' || { echo "the guest agent has no build information" >&2; exit 1; }
echo "all binaries report $want"
