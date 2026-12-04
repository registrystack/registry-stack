#!/usr/bin/env bash
set -euo pipefail

ATTACHMENT_COMPOSE_ACTIVE=0
ATTACHMENT_COMPOSE_PROJECT=''
ATTACHMENT_HOOK_KEY=''
ATTACHMENT_DB_PASSWORD=''
ATTACHMENT_FIXTURE_KEY=''
ATTACHMENT_RECEIPTS=''

attachment_compose() {
	RSTACK_JOURNEY_RECEIVER_USER="$(id -u):$(id -g)" \
	RSTACK_JOURNEY_RECEIVER_SCRIPT="$JOURNEY_LIB_DIR/projects/hook-receiver.py" \
	RSTACK_JOURNEY_RECEIVER_RECEIPTS="$ATTACHMENT_RECEIPTS" \
	RSTACK_JOURNEY_DB_PASSWORD_FILE="$ATTACHMENT_DB_PASSWORD" \
	RSTACK_JOURNEY_HOOK_KEY_FILE="$ATTACHMENT_HOOK_KEY" \
		docker compose --env-file /dev/null --project-name "$ATTACHMENT_COMPOSE_PROJECT" \
		--file "$JOURNEY_LIB_DIR/projects/rstack-attachments.compose.yaml" "$@"
}

stop_compose_attachments() {
	local status=0
	if [[ "$ATTACHMENT_COMPOSE_ACTIVE" == 1 ]]; then
		attachment_compose down || status=1
	fi
	if [[ -n "$ATTACHMENT_FIXTURE_KEY" && -e "$ATTACHMENT_FIXTURE_KEY" ]]; then
		rm -- "$ATTACHMENT_FIXTURE_KEY" || status=1
	fi
	return "$status"
}

prepare_compose_attachments() {
	local project=$1 work=$2 origin existing
	ATTACHMENT_COMPOSE_PROJECT="$JOURNEY_CONTAINER_PREFIX-attachments-$JOURNEY_RUN_ID"
	ATTACHMENT_RECEIPTS=$work/receiver
	mkdir -m 700 -- "$ATTACHMENT_RECEIPTS" "$project/fixture"
	journey_secret_new compose-hook-key 32
	journey_secret_new compose-db-password 24
	journey_secret_path compose-hook-key ATTACHMENT_HOOK_KEY
	journey_secret_path compose-db-password ATTACHMENT_DB_PASSWORD
	ATTACHMENT_FIXTURE_KEY=$project/fixture/contact-hmac
	install -m 600 -- "$ATTACHMENT_HOOK_KEY" "$ATTACHMENT_FIXTURE_KEY"

	existing=$(docker ps -aq --filter "label=com.docker.compose.project=$ATTACHMENT_COMPOSE_PROJECT") ||
		journey_harness_failure "cannot check ownership of the disposable Compose project"
	[[ -z "$existing" ]] || journey_harness_failure "the Compose project name already exists"
	existing=$(docker network ls -q --filter "name=^${ATTACHMENT_COMPOSE_PROJECT}_default$") ||
		journey_harness_failure "cannot check ownership of the disposable Compose network"
	[[ -z "$existing" ]] || journey_harness_failure "the Compose network name already exists"
	ATTACHMENT_COMPOSE_ACTIVE=1
	attachment_compose up --wait --wait-timeout 60 || journey_harness_failure "the disposable Compose services did not start"
	origin=$(attachment_compose port receiver 8109) || journey_harness_failure "the sibling hook receiver has no port"
	[[ "$origin" =~ ^127\.0\.0\.1:[0-9]+$ ]] || journey_harness_failure "the sibling receiver must publish loopback only"
	journey_poll 30 -- curl --silent --fail --max-time 2 --output /dev/null "http://$origin/ready" ||
		journey_harness_failure "the sibling hook receiver did not become ready"
	local unsigned
	unsigned=$(curl --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' \
		--json '{}' "http://$origin/events") || journey_harness_failure "the unsigned hook control could not reach the receiver"
	[[ "$unsigned" == 403 && ! -e "$ATTACHMENT_RECEIPTS/event.json" ]] ||
		journey_harness_failure "the sibling receiver did not refuse the unsigned control without a capture"
	printf '%s\n' 'The sibling receiver refused the unsigned hook with HTTP 403.'
	cat >>"$project/dev.yaml" <<PLAN

externalBreg:
  hooks:
    contact-sink:
      origin: "http://$origin"
      path: /events
      keyRef: secret:file/contact-hmac
PLAN
}

verify_sibling_hook() {
	local expected=$1 phase=$2 event report
	report=$ATTACHMENT_RECEIPTS/$phase-acceptance.jsonl
	jq -e '.bregHookSink == null' "$START_FILE" >/dev/null ||
		journey_harness_failure "the sibling hook run unexpectedly started an internal BReg sink"
	# shellcheck disable=SC2016 # jq binds $id.
	journey_poll 45 -- jq -e --arg id "$expected" '
		.type == "contact-created" and .data.recordId == $id and .data.values.name == "A retained contact"' \
		"$ATTACHMENT_RECEIPTS/event.json" >/dev/null ||
		journey_harness_failure "the sibling receiver did not capture the signed event for the exact contact"
	jq -e --arg id "$expected" 'select(.data.recordId == $id)' "$ATTACHMENT_RECEIPTS/event.json" \
		>"$ATTACHMENT_RECEIPTS/$phase-event.json" || journey_harness_failure "the sibling receiver capture changed before readback"
	event=$(jq -er '.id | strings | select(length > 0)' "$ATTACHMENT_RECEIPTS/$phase-event.json") ||
		journey_harness_failure "the sibling receiver capture has no event ID"
	attachment_compose logs --no-color --no-log-prefix receiver |
		jq -Rc --arg id "$event" 'fromjson? | select(.eventId == $id)' >"$report" ||
		journey_harness_failure "cannot read the sibling receiver acceptance log"
	assert_signed_hook_acceptance "$report" /events contact-created ||
		journey_harness_failure "the sibling receiver did not confirm signature verification without caller credentials"
}

verify_compose_services_running() {
	local service
	for service in db receiver; do
		[[ -n "$(attachment_compose ps --status running --quiet "$service")" ]] ||
			journey_harness_failure "stopping rstack also stopped the developer-owned Compose $service"
	done
	printf '%s\n' 'Both developer-owned Compose services remained running after rstack stopped.'
}

private_compose_database_address() {
	local container=$1 network=$2
	docker inspect "$container" | jq -er --arg network "$network" '
		.[0] | select((.NetworkSettings.Networks | keys) == [$network])
		| select([(.HostConfig.PortBindings // {})[]? | .[]?] == [])
		| select([(.NetworkSettings.Ports // {})[]? | .[]?] == [])
		| .NetworkSettings.Networks[$network].IPAddress
		| select(test("^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)[0-9.]+$"))'
}

expect_implicit_compose_refusal() {
	local project=$1 reply status=0 run
	reply=$(rstack_dev start "$project") || status=$?
	if [[ "$status" == 0 ]]; then
		run=$(jq -er '.run_id' <<<"$reply") || return 1
		rstack_dev stop "$run" >/dev/null || return 1
		printf '%s\n' 'Private plaintext unexpectedly started without an explicit transport selector.' >&2
		return 1
	fi
	printf '%s\n' "$reply"
	[[ "$status" == 1 ]] && jq -e '
		.error.class == "domain" and (.error.message | contains("numeric loopback"))' <<<"$reply" >/dev/null
}

attach_compose_database() {
	# shellcheck disable=SC2034 # issue_token and --bearer read token by name.
	local project=$1 work=$2 container address password admin_base origin token='' contact=''
	stop_live_runs || journey_harness_failure "cannot stop the managed run before Compose attachment"
	container=$(attachment_compose ps --quiet db) || journey_harness_failure "cannot locate the Compose database"
	[[ "$container" =~ ^[0-9a-f]{64}$ ]] || journey_harness_failure "expected one disposable Compose database"
	address=$(private_compose_database_address "$container" "${ATTACHMENT_COMPOSE_PROJECT}_default") ||
		journey_harness_failure "the Compose database must have one numeric private address and no published port"
	IFS= read -r password <"$ATTACHMENT_DB_PASSWORD"
	admin_base="postgresql://postgres:$password@$address:5432/postgres"
	RSTACK_DEV_DATABASE_URL="$admin_base?sslmode=disable" \
		journey_step attach --typed 'rstack dev start with implicit private plaintext' -- \
		expect_implicit_compose_refusal "$project" ||
		journey_harness_failure "implicit private plaintext did not return the expected loopback refusal"
	RSTACK_DEV_DATABASE_URL="$admin_base?transport=private-network-plaintext" start_run attach "$project" ||
		journey_harness_failure "explicit private Compose attachment did not start; see $JOURNEY_STEP_STDOUT"
	local config
	config=$(jq -er '.runtimeConfigs.breg' "$START_FILE") || journey_harness_failure "the attached run names no BReg config"
	journey_step attach -- uv run --no-project --with PyYAML==6.0.2 python3 \
		"$JOURNEY_LIB_DIR/projects/check-private-postgres.py" "$config" "$address" ||
		journey_harness_failure "BReg did not pin the private Compose address for both database roles"
	origin=$(run_url breg)
	issue_token attach "$RUN" editor token || journey_harness_failure "cannot issue the attached BReg editor credential"
	journey_http attach --expect-status 201 --bearer token --header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-compose-attached-contact' --data-file "$work/keep-body.json" \
		--capture .data.recordId contact POST "$origin/v1/records/contacts" || unexpected_answer attach
	verify_sibling_hook "$contact" attached
	journey_http attach --expect-status 200 --bearer token GET "$origin/v1/records/contacts/$contact" || unexpected_answer attach
	jq -e --arg id "$contact" '.data.recordId == $id' "$JOURNEY_STEP_STDOUT" >/dev/null ||
		journey_harness_failure "the attached BReg read did not return the contact written on the Compose database"
	journey_pass attach
}
