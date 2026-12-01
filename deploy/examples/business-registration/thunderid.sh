#!/usr/bin/env bash
set -euo pipefail

read_secret() {
  local name=$1 value
  value=$(<"/run/identity-secrets/$name")
  if [[ -z "$value" ]]; then
    printf 'Missing ThunderID input %s.\n' "$name" >&2
    exit 1
  fi
  printf -v "$name" '%s' "$value"
  export "${name?}"
}

read_secret DB_CONFIG_PASSWORD
export DB_RUNTIME_TRANSIENT_PASSWORD="$DB_CONFIG_PASSWORD"
export DB_ENTITY_PASSWORD="$DB_CONFIG_PASSWORD"
export DB_RUNTIME_PERSISTENT_PASSWORD="$DB_CONFIG_PASSWORD"

case "${1:-}" in
  serve)
    read_secret REGISTRAR_CLIENT_SECRET
    read_secret REGISTRAR_PASSWORD
    read_secret SECOND_REGISTRAR_PASSWORD
    exec ./start.sh
    ;;
  setup)
    read_secret ADMIN_PASSWORD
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
