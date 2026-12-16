#!/usr/bin/env bash
set -euo pipefail

state=${1:?Pass the disposable rstack development state directory}
[[ "$state" == /* && "$state" != / ]] || {
  printf 'Pass an absolute preview state directory.\n' >&2
  exit 2
}

remove_preview_containers() {
  local containers remaining
  local -a ids container_filter=(--filter label=org.registrystack.rstack.dev-run --filter "$1")
  shift
  containers=$(docker ps -aq "${container_filter[@]}")
  if [[ -n "$containers" ]]; then
    mapfile -t ids <<<"$containers"
    if ! docker rm --force "$@" "${ids[@]}"; then
      printf 'Could not remove the disposable preview container.\n' >&2
      exit 1
    fi
  fi
  remaining=$(docker ps -aq "${container_filter[@]}")
  if [[ -n "$remaining" ]]; then
    printf 'A disposable preview container survived cleanup.\n' >&2
    exit 1
  fi
}

# The driver creates a fresh state root for every run. Function databases
# use anonymous volumes and can exist without a managed project volume.
state_scope="label=org.registrystack.rstack.state-root=$state"
remove_preview_containers "$state_scope" --volumes

# rstack labels its managed PostgreSQL volume before it starts a container.
volumes=$(docker volume ls -q --filter "$state_scope")
if [[ -z "$volumes" ]]; then exit 0; fi
while IFS= read -r volume; do
  remove_preview_containers "volume=$volume"
  docker volume rm "$volume"
done <<<"$volumes"
remaining=$(docker volume ls -q --filter "$state_scope")
if [[ -n "$remaining" ]]; then
  printf 'A disposable preview volume survived cleanup.\n' >&2
  exit 1
fi
