#!/usr/bin/env bash
set -euo pipefail

ca=${1:?Pass the HTTPS CA file for the disposable reference stack.}
app=https://127.0.0.1:8443
issuer=https://identity.reference.test:9443
http=(curl --silent --show-error --noproxy '*' --cacert "$ca" --max-time 10)
identity=("${http[@]}" --resolve identity.reference.test:9443:127.0.0.1)

expect_status() {
  local expected=$1 status
  shift
  status=$("$@" --output /dev/null --write-out '%{http_code}')
  if [[ "$status" != "$expected" ]]; then
    printf 'Expected HTTP %s, received %s.\n' "$expected" "$status" >&2
    exit 1
  fi
}

"${identity[@]}" --fail "$issuer/.well-known/openid-configuration" |
  jq -e --arg issuer "$issuer" '.issuer == $issuer' >/dev/null
expect_status 404 "${identity[@]}" "$issuer/applications"
expect_status 403 "${identity[@]}" -H 'X-HTTP-Method-Override: GET' "$issuer/.well-known/openid-configuration"
expect_status 302 "${http[@]}" "$app/apply/"
expect_status 401 "${http[@]}" -H 'Registry-Client: page' "$app/registry/businesses/v1/records/businesses"
function_call=("${http[@]}" -X POST -H 'Registry-Client: page' -H "Origin: $app"
  -H 'Authorization: Bearer synthetic.browser.value' "$app/api/functions/register-business")
expect_status 401 "${function_call[@]}"
"${function_call[@]}" | jq -e '.code == "session.expired"' >/dev/null
expect_status 403 "${http[@]}" -X POST -H 'Registry-Client: page' -H "Origin: $issuer" \
  "$app/api/functions/register-business"
expect_status 404 "${http[@]}" "$app/check/businesses"
expect_status 404 "${http[@]}" -X POST -H 'Registry-Client: page' -H "Origin: $app" \
  "$app/api/functions/undeclared-function"
printf 'HTTPS issuer, private routes, signed-in page redirect, session refusals and undeclared function refusal passed.\n'
