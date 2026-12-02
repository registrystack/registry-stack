#!/usr/bin/env bash
set -euo pipefail

state=${1:?Pass the disposable rstack development state directory}
[[ "$state" == /* && "$state" != / ]] || {
  printf 'Pass an absolute preview state directory.\n' >&2
  exit 2
}

# The driver creates a fresh state root for every run. rstack labels its
# managed PostgreSQL volume with that root before it starts a container.
volume_scope="label=org.registrystack.rstack.state-root=$state"
volumes=$(docker volume ls -q --filter "$volume_scope")
if [[ -z "$volumes" ]]; then exit 0; fi
while IFS= read -r volume; do
  container_filter=(--filter label=org.registrystack.rstack.dev-run --filter "volume=$volume")
  containers=$(docker ps -aq "${container_filter[@]}")
  if [[ -n "$containers" ]]; then
    mapfile -t ids <<<"$containers"
    if ! docker rm --force "${ids[@]}"; then
      printf 'Could not remove the disposable preview container.\n' >&2
      exit 1
    fi
  fi
  remaining=$(docker ps -aq "${container_filter[@]}")
  if [[ -n "$remaining" ]]; then
    printf 'A disposable preview container survived cleanup.\n' >&2
    exit 1
  fi
  docker volume rm "$volume"
done <<<"$volumes"
remaining=$(docker volume ls -q --filter "$volume_scope")
if [[ -n "$remaining" ]]; then
  printf 'A disposable preview volume survived cleanup.\n' >&2
  exit 1
fi
