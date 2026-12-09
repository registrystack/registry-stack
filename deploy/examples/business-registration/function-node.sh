#!/usr/bin/env bash
set -euo pipefail

exec node --import "${BASH_SOURCE[0]%/*}/egress-fetch.mjs" "$@"
