#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" == 2 && "$2" == --version ]]; then
  printf 'functions-host %s\n' "${REGISTRY_FUNCTIONS_VERSION:-development}"
  exit 0
fi

products_url=${REGISTRY_FUNCTIONS_PRODUCTS_URL:-}
if [[ "$products_url" == \[*:*\]* ]]; then
  printf 'REGISTRY_FUNCTIONS_PRODUCTS_URL: use a name or an IPv4 address for the products door.\n' >&2
  exit 1
fi

proxy=${REGISTRY_FUNCTIONS_EGRESS_PROXY:-}
if [[ -n "$proxy" ]]; then
  # Node's native clients and libraries that read proxy variables see these at
  # startup. An HTTP request made over a Unix socket needs no proxy exemption.
  unset http_proxy https_proxy no_proxy
  export NODE_USE_ENV_PROXY=1 HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy"
  case "$products_url" in
  unix:*) export NO_PROXY= ;;
  *) export NO_PROXY="$products_url" ;;
  esac
  exec node --import "${BASH_SOURCE[0]%/*}/egress-fetch.mjs" "$@"
fi
exec node "$@"
