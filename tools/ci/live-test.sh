#!/usr/bin/env bash
# Run tests that need root or special hardware, and fail if any was skipped: in
# CI a skipped isolation test looks exactly like one that passed.
#
# Usage: tools/ci/live-test.sh GO_TEST_ARGUMENTS...
set -euo pipefail
log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test -count=1 -v "$@" 2>&1 | tee "$log"
if grep -E '^ *--- SKIP' "$log"; then
  echo "tests were skipped, see above" >&2
  exit 1
fi
if ! grep -qE '^--- PASS' "$log"; then
  echo "no test ran" >&2
  exit 1
fi
