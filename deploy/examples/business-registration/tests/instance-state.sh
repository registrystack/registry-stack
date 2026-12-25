#!/usr/bin/env bash
# What a restore of the reviewed-notice host must keep. backup-restore.sh and
# online-backup-restore.sh source this file. They set `compose`,
# REFERENCE_CONFIG and `issuer_port` first.
# shellcheck disable=SC2154 # The sourcing script sets the variables.

jwks() {
  curl --disable --silent --fail --noproxy '*' --cacert "$REFERENCE_CONFIG/trust/https-ca.pem" \
    --connect-to "identity.reference.test:9443:127.0.0.1:$issuer_port" \
    https://identity.reference.test:9443/oauth2/jwks >"$1"
}
ledger() {
  "${compose[@]}" run -T --rm breg-admin status --runtime-config /run/breg/runtime.yaml |
    grep -E 'active package digest|activation id|is ready'
}
run_state() {
  "${compose[@]}" run -T --rm --no-deps intake status "$1" | tail -1 | jq -c '{state, outcome}'
}
