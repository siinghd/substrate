#!/usr/bin/env bash
# The quickstart plus the parts scripts rely on: exact output and exit codes.
set -euo pipefail
subctl=$1
fail() { echo "subctl: $*" >&2; exit 1; }
id_of() { python3 -I -c 'import json, sys; print(json.load(sys.stdin)["id"])'; }

"$subctl" --version | grep -q '^subctl ' || fail "--version does not print a version"

sb=$("$subctl" sandboxes create --template demo | id_of)
other=$("$subctl" sandboxes create --template demo | id_of)
[[ "$sb" != "$other" ]] || fail "two creates returned the same sandbox"
"$subctl" sandboxes destroy "$other" >/dev/null

# The dot protects trailing newlines from the command substitution.
got=$("$subctl" exec "$sb" -- printf 'one\n\ntwo\\n%s' end; echo .)
[[ "$got" == $'one\n\ntwo\\nend.' ]] || fail "output was altered: $(printf %q "$got")"

code=0
"$subctl" exec "$sb" -- sh -c 'exit 3' || code=$?
[[ $code -eq 3 ]] || fail "exec exited with $code, want the command's 3"

"$subctl" sandboxes destroy "$sb" >/dev/null
