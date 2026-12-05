#!/usr/bin/env bash
# Start or bootstrap ThunderID with every owner-only file in
# /run/identity-secrets exported under its own name, so the identity
# deployment's people and session apps need no launcher change.
set -euo pipefail
shopt -s nullglob

for path in /run/identity-secrets/*; do
  name=${path##*/}
  if [[ ! "$name" =~ ^[A-Z][A-Z0-9_]*$ ]]; then
    printf 'Unexpected ThunderID input name.\n' >&2
    exit 1
  fi
  if [[ -L "$path" || ! -f "$path" ]]; then
    printf 'ThunderID input %s is not a regular file.\n' "$name" >&2
    exit 1
  fi
  value=$(<"$path")
  if [[ -z "$value" ]]; then
    printf 'Missing ThunderID input %s.\n' "$name" >&2
    exit 1
  fi
  printf -v "$name" '%s' "$value"
  export "${name?}"
done
if [[ -z "${DB_CONFIG_PASSWORD:-}" ]]; then
  printf 'Missing ThunderID input DB_CONFIG_PASSWORD.\n' >&2
  exit 1
fi
export DB_RUNTIME_TRANSIENT_PASSWORD="$DB_CONFIG_PASSWORD"
export DB_ENTITY_PASSWORD="$DB_CONFIG_PASSWORD"
export DB_RUNTIME_PERSISTENT_PASSWORD="$DB_CONFIG_PASSWORD"

case "${1:-}" in
  serve)
    exec ./start.sh
    ;;
  # The Casework profile names its bootstrap setup-casework. It is the same
  # bootstrap: the inputs it needs are the files it is given.
  setup | setup-casework)
    # Suppress the upstream bootstrap's credential notices.
    if ./setup.sh >/dev/null 2>&1; then
      printf 'ThunderID bootstrap completed.\n'
    else
      status=$?
      printf 'ThunderID bootstrap failed with status %s. Check the reviewed bootstrap inputs.\n' "$status" >&2
      exit "$status"
    fi
    ;;
  *)
    printf 'Choose ThunderID setup or serve.\n' >&2
    exit 2
    ;;
esac
