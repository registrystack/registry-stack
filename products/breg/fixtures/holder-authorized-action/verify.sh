#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 5 ]]; then
	printf 'Usage: %s ABSOLUTE_RSTACK ABSOLUTE_BREG ABSOLUTE_BREGCTL ABSOLUTE_MEDICAL_PROJECT ABSOLUTE_NEW_WORK_DIR\n' "$0" >&2
	exit 2
fi

rstack="$1"
export RSTACK_BREG_BIN="$2" RSTACK_BREGCTL_BIN="$3"
donor="$4"
scratch="$5"
for path in "$rstack" "$RSTACK_BREG_BIN" "$RSTACK_BREGCTL_BIN" "$donor" "$scratch"; do
	[[ "$path" = /* ]]
done
fixture="${BASH_SOURCE[0]%/*}"
mkdir -m 700 "$scratch"
cp -R "$donor" "$scratch/project"
cp "$fixture/dev.yaml" "$fixture/dev-journeys.yaml" "$fixture/service.yaml" "$scratch/project/"
unset RSTACK_DEV_DATABASE_URL RSTACK_DEV_DATABASE_CA
export RSTACK_DEV_STATE_DIR="$scratch/state"
dev=("$rstack" --install-root "$scratch/install" --format json dev)
run_id=''

cleanup() {
	if [[ -n "$run_id" ]]; then
		"${dev[@]}" stop "$run_id" --clean >"$scratch/stop.json"
		jq -e '.status == "stopped"' "$scratch/stop.json" >/dev/null
	fi
}
trap cleanup EXIT

"${dev[@]}" start "$scratch/project" --ttl 5m >"$scratch/start.json"
run_id="$(jq -er '.run_id' "$scratch/start.json")"
origin="$(jq -er '.products.breg' "$scratch/start.json")"
[[ "$origin" =~ ^http://127\.0\.0\.1:[0-9]+$ ]]

credential_file() {
	local actor="$1" file
	file="$("${dev[@]}" token "$run_id" --as "$actor" | jq -er '.credentials[0].header_file')" || return
	[[ "$file" = "$scratch/"* && -f "$file" ]] || return
	printf '%s\n' "$file"
}

holder="$(credential_file holder)"
other_holder="$(credential_file other-holder)"
officer="$(credential_file officer)"
response="$scratch/response.json"

http() {
	local credential="$1" method="$2" route="$3" expected="$4" body="${5:-}" key="${6:-}"
	local status
	local -a arguments=(--silent --show-error --noproxy '*' --max-time 10 --request "$method"
		--header "@$credential" --output "$response" --write-out '%{http_code}')
	if [[ -n "$body" ]]; then
		arguments+=(--header 'Content-Type: application/json' --data "$body")
	fi
	if [[ -n "$key" ]]; then
		arguments+=(--header "Idempotency-Key: $key")
	fi
	status="$(curl "${arguments[@]}" "$origin$route")"
	if [[ "$status" != "$expected" ]]; then
		printf 'Expected HTTP %s, received %s\n' "$expected" "$status" >&2
		jq -c '{code, status}' "$response" >&2
		return 1
	fi
}

issue() {
	local number="$1" holder_ref="$2" body
	body="$(jq -cn --arg number "$number" --arg holder "$holder_ref" '
    {input:{licenceNumber:$number,holderRef:$holder,holderName:"Example Holder",
      profession:"doctor",jurisdiction:"north",issuedOn:"2026-07-01",expiresOn:"2027-06-30"}}
  ')"
	http "$officer" POST '/v1/actions/issue?accessProfile=licence-officer' 200 "$body" "issue-$number" || return
	jq -er '.results.licence.recordId' "$response"
}

conditions() {
	local credential="$1" licence="$2" expected="$3" body
	body="$(jq -cn --arg id "$licence" '{input:{licenceId:$id}}')"
	http "$credential" POST '/v1/actions/renew/target-conditions?accessProfile=licence-holder' "$expected" "$body"
}

renewal() {
	jq -cn --arg id "$1" --arg tag "$2" '
    {input:{licenceId:$id,newExpiresOn:"2028-06-30"},preconditions:{licenceId:{ifMatch:$tag}}}
  '
}

own="$(issue MED-2026-001 synthetic-doctor-holder)"
foreign="$(issue MED-2026-002 synthetic-other-holder)"
[[ "$own" != "$foreign" ]]

conditions "$holder" "$own" 200
own_tag="$(jq -er '.preconditions.licenceId.ifMatch' "$response")"
own_body="$(renewal "$own" "$own_tag")"
renew='/v1/actions/renew?accessProfile=licence-holder'
http "$holder" POST "$renew" 200 "$own_body" renew-med-2026-001-to-2028
http "$holder" POST "$renew" 200 "$own_body" renew-med-2026-001-to-2028
http "$holder" GET "/v1/records/licences/$own?accessProfile=licence-holder" 200
jq -e '.data.domainData.expiresOn == "2028-06-30"' "$response" >/dev/null

conditions "$holder" "$foreign" 404
jq -e '.code == "resource.not-found"' "$response" >/dev/null
conditions "$other_holder" "$foreign" 200
foreign_tag="$(jq -er '.preconditions.licenceId.ifMatch' "$response")"
foreign_body="$(renewal "$foreign" "$foreign_tag")"
http "$holder" POST "$renew" 412 "$foreign_body" holder-crossed-record
jq -e '.code == "precondition.failed"' "$response" >/dev/null
http "$officer" POST "$renew" 403 "$foreign_body" officer-crossed-profile
jq -e '.code == "profile.not-authorized"' "$response" >/dev/null

conditions "$other_holder" "$foreign" 200
jq -e --arg original "$foreign_tag" '.preconditions.licenceId.ifMatch == $original' "$response" >/dev/null
http "$other_holder" GET "/v1/records/licences/$foreign?accessProfile=licence-holder" 200
jq -e '.data.domainData.expiresOn == "2027-06-30"' "$response" >/dev/null

printf '%s\n' 'Holder renewal and replay succeeded. Crossed target and profile refused. Foreign expiry and condition unchanged.'
