#!/usr/bin/env bash
# What the tests that follow the reviewed-notice README share: they read its
# commands by their markers, and look at one running instance.
# online-backup-restore.sh and rehearse-upgrade.sh source this file. They
# define `refuse` and set `recipe`, `compose`, `evidence`, `app_port`,
# `issuer_port` and REFERENCE_CONFIG first. `coordinator_namespace` is the schema
# that Coordinator uses now.
# shellcheck disable=SC2154 # The sourcing script sets the variables.
coordinator_namespace=coordinator_review

step() {
  printf '[%4ss] %s\n' "$SECONDS" "$1" >&2
}

# page_block NAME: the commands of the page behind its marker for the backup, the
# upgrade or the operation. Each name exists once.
page_block() {
  local block
  block=$(awk -v backup="<!-- online-backup: $1 -->" -v upgrade="<!-- upgrade: $1 -->" -v operations="<!-- operations: $1 -->" '
    { line = $0; sub(/^ */, "", line) }
    line == backup || line == upgrade || line == operations { found = 1; indent = length($0) - length(line); next }
    found && line == "```bash" { inside = 1; next }
    inside && line == "```" { exit }
    inside { print substr($0, indent + 1) }' "$recipe/reviewed-notice/README.md" "$recipe/README.md")
  [[ -n "$block" ]] || refuse "The page has no command block $1."
  printf '%s\n' "$block"
}
# run_page NAME: run a block in this shell. The exit holds inside $(...) too,
# where a failed assignment alone would go on with an empty block.
run_page() {
  local page_commands
  page_commands=$(page_block "$1") || exit 1
  eval "$page_commands"
}
# operate ARGS...: coordinatorctl as the operations client, as the page defines it.
run_page coordinatorctl
# must_fail MESSAGE LOG COMMAND...: the command fails and its output has MESSAGE.
# It runs outside a condition, because a condition would switch off the block's own set -e,
# and without the options of this script, which an operator's shell does not have.
must_fail() {
  local message=$1 log=$2 code
  shift 2
  set +e
  (
    set +euo pipefail
    "$@"
  ) >"$log" 2>&1
  code=$?
  set -e
  ((code != 0)) || refuse "The page went on. Expected: $message"
  grep -qF -- "$message" "$log" || refuse "The page stopped for another reason. Expected: $message"
}

# sql DATABASE STATEMENT
sql() {
  "${compose[@]}" exec -T --user postgres postgres psql --username postgres --dbname "$1" --tuples-only --no-align \
    --set ON_ERROR_STOP=1 --command "$2" </dev/null
}
# await SECONDS MESSAGE COMMAND...: repeat a check until it holds.
await() {
  local deadline=$((SECONDS + $1)) message=$2
  shift 2
  until "$@"; do
    ((SECONDS < deadline)) || refuse "$message"
    sleep 1
  done
}
# The files run-NAME.json in `evidence` hold the identifiers of each case.
field() { jq -er ".$2" "$evidence/run-$1.json"; }
step_of() { sql review_coordinator "SELECT step FROM $coordinator_namespace.runs WHERE run_id = '$(field "$1" runId)'"; }
at_step() { [[ "$(step_of "$1")" == "$2" ]]; }
review_of() { sql review_casework "SELECT lifecycle FROM casework_review_requests WHERE subject_id = '$(field "$1" applicationId)'"; }
approve() { node "$recipe/tests/online-backup-approve.mjs" "$REFERENCE_CONFIG" "$app_port" "$issuer_port" "$(field "$1" applicationId)"; }
# mails NAME: how many notices the sink of the running instance holds for NAME.
mails() {
  "${compose[@]}" exec -T mail-relay wget -q -O - http://127.0.0.1:8025/api/v1/messages </dev/null |
    jq --arg to "$1@example.invalid" '[.messages[] | select(any(.To[]; .Address == $to))] | length'
}
# recipients: every recipient in that sink, sorted, once for each notice.
recipients() {
  "${compose[@]}" exec -T mail-relay wget -q -O - http://127.0.0.1:8025/api/v1/messages </dev/null |
    jq -c '[.messages[].To[].Address] | sort'
}
has_mails() { [[ "$(mails "$1")" == "$2" ]]; }
# notice_id NAME: the message identifier of the notice for NAME.
notice_id() { sql notice_messaging "SELECT message_id FROM messaging_message_payloads WHERE recipient = '$1@example.invalid'"; }
# notice_state NAME: the state of the dispatch job of the notice for NAME.
notice_state() {
  sql notice_messaging "SELECT state FROM messaging_dispatch_jobs JOIN messaging_message_payloads USING (message_id) WHERE recipient = '$1@example.invalid' ORDER BY updated_at DESC LIMIT 1"
}
notice_waits() { [[ "$(notice_state "$1")" == pending ]]; }
# ready [PORT...]: every product answers, or those on the given ports. Compose
# shows the shared container as running also when one product in it is refused,
# so ask each of them.
ready() {
  local -a namespace
  local image
  (($# > 0)) || set -- 8100 8500 8108 8107
  mapfile -t namespace < <("${compose[@]}" ps --quiet upstreams)
  [[ "${#namespace[@]}" == 1 ]] || return 1
  image=$("${compose[@]}" --profile setup config --format json | jq -er .services.intake.image) || return 1
  docker run --rm --pull never --network "container:${namespace[0]}" --read-only --cap-drop ALL "$image" node -e '
    Promise.all(process.argv.slice(1).map(port =>
      fetch("http://127.0.0.1:" + port + "/ready", { signal: AbortSignal.timeout(2000) }).then(answer => answer.ok, () => false)))
      .then(answers => process.exit(answers.every(Boolean) ? 0 : 1))' "$@" </dev/null >/dev/null 2>&1
}
