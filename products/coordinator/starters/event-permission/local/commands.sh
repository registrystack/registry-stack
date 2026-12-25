#!/usr/bin/env bash
# Functions for the README of this starter. Read them with `. local/commands.sh`
# in the copy of the starter. They are for a trial on one computer only.

casework_url=http://127.0.0.1:8100
coordinator_url=http://127.0.0.1:8108

# replace FROM TO FILE... An empty value means that a command before it failed.
replace() {
	local from="$1" to="$2"
	[[ -n "$from" && -n "$to" ]] || {
		printf 'replace: a value is empty, so nothing was written.\n' >&2
		return 1
	}
	shift 2
	FROM="$from" TO="$to" perl -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/g' "$@"
}

# The digest of the decision policy that service.yaml names.
pinned_digest() {
	sed -n 's/.*id: event-decision,.*digest: \(sha256:[0-9a-f]*\).*/\1/p' packs/events/service.yaml
}

# The digest that Casework gives this policy.
policy_digest() {
	caseworkctl --format json check casework |
		jq -er '.policyBindings[] | select(.id == "event-decision") | .digest'
}

# Keys, passwords and database addresses. An existing directory is refused.
make_secrets() (
	set -euo pipefail
	umask 077
	mkdir -p run/audit
	mkdir run/secrets
	jwks_uri="$(jq -er .jwks_uri issuer.json)"
	client_key="$(jq -er .clients.procedures.key_file issuer.json)"
	cd run/secrets
	for name in casework-audit-key coordinator-audit-key coordinator-state-key \
		coordinator-admission-key event-key postgres-password \
		casework-runtime-password casework-migration-password \
		coordinator-runtime-password coordinator-migration-password; do
		openssl rand -hex 16 | tr -d '\n' >"$name"
	done
	curl -fsS "$jwks_uri" >jwks
	cp "$client_key" procedures-client-key
	printf 'postgresql://postgres:%s@127.0.0.1:55432/postgres' \
		"$(cat postgres-password)" >admin-url
	for product in casework coordinator; do
		for role in runtime migration; do
			printf 'postgresql://%s_%s:%s@127.0.0.1:55432/event_%s' "$product" "$role" \
				"$(cat "$product-$role-password")" "$product" >"$product-$role-url"
		done
	done
)

# wait_for_database: wait up to one minute until PostgreSQL answers.
wait_for_database() {
	local try
	for try in {1..60}; do
		docker exec event-permission-db pg_isready -q -h 127.0.0.1 2>/dev/null && return
		[[ "$try" == 60 ]] || sleep 1
	done
	printf 'The database did not start. Look at docker ps and docker logs event-permission-db.\n' >&2
	return 1
}

# as PERSON METHOD PATH [curl arguments]: one call to Casework.
as() {
	local person="$1" method="$2" path="$3" headers
	shift 3
	headers="$(rstack --format json dev token "$(jq -er .run_id issuer.json)" --as "$person" |
		jq -er '.credentials[0].header_file')" || return
	curl -sS --fail-with-body --request "$method" --header "@$headers" \
		--header 'Content-Type: application/json' "$@" "$casework_url$path"
}

# seat REVISION TEAM QUEUE PERSON: put one person into a team.
seat() {
	jq -n --arg team "$2" --arg queue "$3" --arg person "$4" \
		--arg issuer "$(jq -er .issuer issuer.json)" \
		'{teamId: $team, queueId: $queue, supervisors: [],
      staff: [{issuer: $issuer, subject: $person}]}' >run/team.json
	as administrator POST /v1/directory/bootstrap --header "If-Match: \"$1\"" \
		--header "Idempotency-Key: seat-$2" --data @run/team.json >/dev/null &&
		printf '%s is in %s\n' "$4" "$2"
}

# apply_for APPLICATION EVENT: send a synthetic application as a signed event.
apply_for() {
	local id now seal key signature
	id="$(openssl rand -hex 16 |
		sed -E 's/(.{8})(.{4}).(.{3}).(.{3})(.{12})/\1-\2-4\3-8\4-\5/')"
	now="$(date +%s)"
	seal="sha256:$(printf '%s' "$1 $2" | openssl dgst -sha256 -r | cut -d' ' -f1)"
	jq -jcnS --arg id "$id" --argjson now "$now" --arg application "$1" --arg event "$2" \
		--arg seal "$seal" '
    {id: $id, type: "event-application-submitted-v1",
     source: "urn:example:event-applications", time: ($now | todate),
     dataschema: "urn:example:events:application-submitted:v1",
     subject: {recordReference: $application, recordRevision: 1},
     causation: {root: $id, hop: 0},
     data: {version: "1", contentDigest: $seal, event: $event,
       place: "Harbour square", date: "2027-05-08"}}' >run/event.json
	key="$(od -An -tx1 -v run/secrets/event-key | tr -d ' \n')"
	signature="$({
		printf '%s.%s.' "$id" "$now"
		cat run/event.json
	} | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$key" -binary | base64)"
	curl -sS --fail-with-body --header 'Content-Type: application/json' \
		--header 'Accept: application/json' --header "webhook-id: $id" \
		--header "webhook-timestamp: $now" --header "webhook-signature: v1,$signature" \
		--data-binary @run/event.json \
		"$coordinator_url/v1/events/event-permission/start" &&
		printf 'Application %s is sent\n' "$1"
}

# wait_for_task PERSON QUEUE: wait up to two minutes and show what is asked.
wait_for_task() {
	local try
	for try in {1..24}; do
		as "$1" GET "/v1/review-tasks?queue=$2" >run/tasks.json || return
		if jq -e '.items[0]' run/tasks.json >run/task.json; then
			as "$1" GET "/v1/review-tasks/$(jq -r .taskId run/task.json)/context" |
				jq .context.snapshot
			return
		fi
		[[ "$try" == 24 ]] || sleep 5
	done
	printf 'No task came. Look at run/coordinator.log.\n' >&2
	return 1
}

# decide PERSON DECISION: take the task that wait_for_task showed, and decide.
decide() {
	local task revision
	task="$(jq -er .taskId run/task.json)" || return
	revision="$(as "$1" POST "/v1/review-tasks/$task/claim" \
		--header "If-Match: \"$(jq -r .revision run/task.json)\"" \
		--header "Idempotency-Key: claim-$task" | jq -er .revision)" || return
	as "$1" POST "/v1/review-tasks/$task/decisions" \
		--header "If-Match: \"$revision\"" --header "Idempotency-Key: decide-$task" \
		--data "$2" && printf '%s decided\n' "$1"
}

# decision_result: what Casework tells Coordinator about that task.
decision_result() {
	as procedures GET "/v1/review-requests/$(jq -er .requestId run/task.json)/result" |
		jq '{status, outcome}'
}
