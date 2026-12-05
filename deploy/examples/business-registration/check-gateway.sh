#!/usr/bin/env bash
set -euo pipefail
umask 077

reference=$2
input=$3
output=$4
# The BReg module whose product-client route inventory the gateway must carry.
checked_route=${5:-businesses}
session=("$1" --runtime-config "$reference/session.yaml")
"${session[@]}" check --posture production --deny-warnings --identity-receipt "$reference/identity-receipt.json"

staging=$(mktemp -d "$output/.check.XXXXXX")
candidate="$staging/envoy.json"
inventory="$staging/route-inventory.json"
trap 'rm -f -- "$candidate" "$inventory"; rmdir -- "$staging"' EXIT
cp -- "$input" "$candidate"
"${session[@]}" gateway envoy --posture production --verify-assembled "$candidate" \
  --route-inventory-out "$inventory" --checked-route "$checked_route"
if [[ ! -s "$inventory" ]]; then
  printf 'Session did not produce the checked route inventory.\n' >&2
  exit 1
fi
# mv replaces a file but moves into a directory, so refuse a directory there.
# POSIX mv has no -T to say so.
if [[ -d "$output/envoy.json" ]]; then
  printf 'The gateway file path %s is a directory.\n' "$output/envoy.json" >&2
  exit 1
fi
mv -f -- "$candidate" "$output/envoy.json"
