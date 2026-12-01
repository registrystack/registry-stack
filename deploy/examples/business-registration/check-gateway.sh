#!/usr/bin/env bash
set -euo pipefail

session=(/opt/native/registry-session --runtime-config /run/reference/session.yaml)
"${session[@]}" check --posture production --deny-warnings --identity-receipt /run/reference/identity-receipt.json
candidate=$(mktemp /run/gateway/envoy.XXXXXX)
trap 'rm -f -- "$candidate"' EXIT
cp -- /run/gateway-input/envoy.yaml "$candidate"
"${session[@]}" gateway envoy --posture production --verify-assembled "$candidate"
mv -f -- "$candidate" /run/gateway/envoy.yaml
