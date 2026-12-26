#!/usr/bin/env bash
# Run a command with SUBSTRATE_TEST_DB_URL naming a throwaway Postgres, and
# remove that Postgres again. Tests that need it fail instead of being skipped.
#
# Usage: tools/ci/with-postgres.sh COMMAND...
# SUBSTRATE_TEST_PG_NAME names the container. SUBSTRATE_TEST_PG_ARGS adds
# arguments to `docker run`, such as --pull=never.
set -euo pipefail
[[ $# -gt 0 ]] || { sed -n '2,7s/^# \{0,1\}//p' "$0" >&2; exit 2; }

read -ra extra <<<"${SUBSTRATE_TEST_PG_ARGS:-}"
password=$(openssl rand -hex 16)
# Docker picks a free port and refuses a name that is taken, so this never
# touches a container of anybody else.
id=$(POSTGRES_PASSWORD=$password docker run --detach --rm "${extra[@]}" \
  --name "${SUBSTRATE_TEST_PG_NAME:-substrate-test-pg-$$}" --memory 1g \
  --env POSTGRES_PASSWORD --env POSTGRES_DB=substrate --publish 127.0.0.1::5432 \
  postgres:17-alpine -c max_connections=300)
trap 'docker rm --force --volumes "$id" >/dev/null' EXIT
trap 'exit 130' INT TERM

# Over TCP: while it is being set up the server listens on a socket only.
for _ in $(seq 60); do
  docker exec "$id" pg_isready --quiet --host 127.0.0.1 --username postgres && break
  sleep 1
done
address=$(docker port "$id" 5432/tcp)

export SUBSTRATE_TEST_DB_URL="postgres://postgres:$password@$address/substrate?sslmode=disable"
SUBSTRATE_TEST_REQUIRE_PG=1 "$@"
