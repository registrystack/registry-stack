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

read_casework_secrets() {
  read_secret CASEWORK_ADMIN_CLIENT_SECRET
  read_secret ADMIN_REVIEW_PASSWORD
}

case "${1:-}" in
  serve)
    read_secret REGISTRAR_CLIENT_SECRET
    read_secret REGISTRAR_PASSWORD
    read_secret SECOND_REGISTRAR_PASSWORD
    if [[ -f /run/identity-secrets/CASEWORK_ADMIN_CLIENT_SECRET ]]; then
      read_casework_secrets
    fi
    exec ./start.sh
    ;;
  setup | setup-casework)
    read_secret ADMIN_PASSWORD
    if [[ "$1" == setup-casework ]]; then
      read_secret REGISTRAR_CLIENT_SECRET
      read_secret REGISTRAR_PASSWORD
      read_secret SECOND_REGISTRAR_PASSWORD
      read_casework_secrets
    fi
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
