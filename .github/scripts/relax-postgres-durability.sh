#!/usr/bin/env bash
# Turn off crash durability on a job's disposable PostgreSQL service.
#
# Suites create a database per test, so most of their database time is spent
# flushing files that are deleted with the runner. Only a host crash can lose
# data without these flushes. Commit and isolation behavior does not change,
# and synchronous_commit keeps its default so the tests see it.
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
  printf 'Usage: relax-postgres-durability.sh CONTAINER_ID\n' >&2
  exit 2
fi
container=$1

query() {
  # The variables expand inside the container, which holds the credentials.
  # shellcheck disable=SC2016
  docker exec "$container" sh -c \
    'psql -X -q -A -t -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh "$1"
}

query 'ALTER SYSTEM SET fsync = off'
query 'ALTER SYSTEM SET full_page_writes = off'
query 'SELECT pg_reload_conf()' >/dev/null

# The reload is asynchronous. Refuse to continue on a server that ignored it.
for _ in {1..20}; do
  if [[ "$(query "SELECT current_setting('fsync') || current_setting('full_page_writes')")" == offoff ]]; then
    printf 'PostgreSQL crash durability is off for this disposable service.\n'
    exit 0
  fi
  sleep 0.25
done
printf 'PostgreSQL did not apply the relaxed durability settings.\n' >&2
exit 1
