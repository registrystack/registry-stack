#!/usr/bin/env bash
set -euo pipefail

proxy=${REGISTRY_FUNCTIONS_EGRESS_PROXY:-}
if [[ -n "$proxy" ]]; then
  # Node's native clients and libraries that read proxy variables see these at
  # startup. An HTTP request made over a Unix socket needs no proxy exemption.
  unset http_proxy https_proxy no_proxy
  export NODE_USE_ENV_PROXY=1 HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy"
  case "${REGISTRY_FUNCTIONS_PRODUCTS_URL:-}" in
  unix:*) export NO_PROXY= ;;
  *) export NO_PROXY="${REGISTRY_FUNCTIONS_PRODUCTS_URL:-}" ;;
  esac
  exec node --import "${BASH_SOURCE[0]%/*}/egress-fetch.mjs" "$@"
fi
exec node "$@"
