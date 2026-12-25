#!/usr/bin/env bash
# Run the online backup and the restore drill of the reviewed-notice README on a
# running host with one shared process, after its journey. Every command of the
# page comes from the page: page_block reads it by its marker, and this script
# only adds what surrounds it. It takes the backup under load, with one run in
# each state, then restores it under a new project name from the backup folder
# alone.
#
#   online-backup-restore.sh PROJECT REFERENCE_CONFIG SCRATCH APP_PORT ISSUER_PORT docker compose ARGS...
#
# The original instance is gone afterwards. REFERENCE_CONFIG then holds the
# restored one, and its Compose project is removed again. Linux only, as the
# page is for a server.
set -euo pipefail

refuse() {
  printf 'Online backup check refused. %s\n' "$1" >&2
  exit 1
}
step() {
  printf '[%4ss] %s\n' "$SECONDS" "$1" >&2
}

original=$1 REFERENCE_CONFIG=$2 scratch=$3 app_port=$4 issuer_port=$5
shift 5
given=("$@")
recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ "$(uname -s)" == Linux ]] || refuse 'Use a Linux host.'
[[ "${REFERENCE_ARTIFACTS:-}" == /* && -n "${REFERENCE_COMPACT_IMAGE:-}" ]] ||
  refuse 'Export REFERENCE_ARTIFACTS as an absolute path and REFERENCE_COMPACT_IMAGE.'
# shellcheck source=deploy/examples/business-registration/tests/instance-state.sh
source "$recipe/tests/instance-state.sh"

page_block() {
  local block
  block=$(awk -v marker="<!-- online-backup: $1 -->" '
    { line = $0; sub(/^ */, "", line) }
    line == marker { found = 1; indent = length($0) - length(line); next }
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

# The page's variables, as an operator sets them. The page exports five of them.
# Compose reads the others from the environment file alone.
evidence="$scratch/online-backup"
outside="$evidence/outside"
load="$evidence/load"
install -d -m 0700 "$evidence" "$load" "$outside" "$outside/releases/current"
export -n REFERENCE_COMPACT_IMAGE REFERENCE_APP_PORT REFERENCE_ISSUER_PORT REGISTRY_FUNCTIONS_BUNDLE \
  REGISTRY_FUNCTIONS_BUNDLE_SHA256
for path in "$REFERENCE_ARTIFACTS"/*; do
  if [[ -f "$path" && -x "$path" ]]; then cp -p -- "$path" "$outside/releases/current/"; fi
done
ln -s releases/current "$outside/artifacts"
REFERENCE_ARTIFACTS="$outside/artifacts"
REFERENCE_ENV="$outside/reference.env"
WORK="$outside/work"
REFERENCE_CA="$outside/ca"
# shellcheck disable=SC2034 # The page's blocks read these.
REPO=$(cd -- "$recipe/../../.." && pwd -P) BACKUPS="$evidence/backups" CHECKPOINT=fast PROJECT=$original
install -d -m 0700 "$WORK" "$REFERENCE_CA"
cp -R "$scratch/projects" "$WORK/projects"
cp -p "$scratch"/reference-ca.{key,pem} "$REFERENCE_CA/"
cat >"$REFERENCE_ENV" <<ENV
REFERENCE_CONFIG=$REFERENCE_CONFIG
REFERENCE_ARTIFACTS=$REFERENCE_ARTIFACTS
REFERENCE_SESSION_DIGEST=${REFERENCE_SESSION_DIGEST:?}
REFERENCE_UID=${REFERENCE_UID:?}
REFERENCE_GID=${REFERENCE_GID:?}
REFERENCE_COMPACT_IMAGE=$REFERENCE_COMPACT_IMAGE
REFERENCE_APP_PORT=$app_port
REFERENCE_ISSUER_PORT=$issuer_port
REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused
REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
ENV
# compose_for PROJECT: the given command with that project and the environment file.
compose_for() {
  local index
  compose=("${given[@]}")
  for index in "${!compose[@]}"; do
    case "${compose[index]}" in
      --project-name) compose[index + 1]=$1 ;;
      --env-file) compose[index + 1]=$REFERENCE_ENV ;;
    esac
  done
}
export REFERENCE_CONFIG REFERENCE_ARTIFACTS REFERENCE_SESSION_DIGEST REFERENCE_UID REFERENCE_GID
compose_for "$original"
restored=$original-drill

cleanup() {
  local status=$? copy
  trap - EXIT
  touch "$load/stop"
  if docker container inspect "$original-load" >/dev/null 2>&1; then docker rm --force "$original-load" >/dev/null || status=1; fi
  compose_for "$restored"
  if [[ -f "$REFERENCE_ENV" ]]; then
    if ((status != 0)); then
      "${compose[@]}" logs --no-color --timestamps --tail 200 >"$evidence/drill-services.log" 2>&1 || true
    fi
    "${compose[@]}" --profile setup down --volumes --remove-orphans >"$evidence/down.log" 2>&1 || status=1
  fi
  # The copies hold several GB and private keys. Also a failed run keeps only its logs.
  for copy in "$evidence"/{backups,broken,set-aside,outside}; do
    if [[ -e "$copy" ]]; then command sudo -n rm -r -- "$copy" || status=1; fi
  done
  exit "$status"
}
trap cleanup EXIT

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
# start_run NAME: file an application of NAME@example.invalid and start its run.
start_run() {
  "${compose[@]}" run -T --rm --no-deps intake start "Run $1" "$1@example.invalid" 300 </dev/null | tail -1 >"$evidence/run-$1.json"
  jq -e '.runId and .applicationId' "$evidence/run-$1.json" >/dev/null || refuse "Run $1 did not start."
}
field() { jq -er ".$2" "$evidence/run-$1.json"; }
step_of() { sql review_coordinator "SELECT step FROM coordinator_review.runs WHERE run_id = '$(field "$1" runId)'"; }
at_step() { [[ "$(step_of "$1")" == "$2" ]]; }
review_of() { sql review_casework "SELECT lifecycle FROM casework_review_requests WHERE subject_id = '$(field "$1" applicationId)'"; }
approve() { node "$recipe/tests/online-backup-approve.mjs" "$REFERENCE_CONFIG" "$app_port" "$issuer_port" "$(field "$1" applicationId)"; }
# signed_in save|accepted|refused: keep one sign-in, and say what the running instance must answer it.
signed_in() { node "$recipe/tests/online-backup-signin.mjs" "$1" "$REFERENCE_CONFIG" "$app_port" "$issuer_port" "$evidence/signin.json"; }
timeline() { sql postgres 'SELECT timeline_id FROM pg_control_checkpoint()'; }
# mails NAME: how many notices the sink of the running instance holds for NAME.
mails() {
  "${compose[@]}" exec -T mail-relay wget -q -O - http://127.0.0.1:8025/api/v1/messages </dev/null |
    jq --arg to "$1@example.invalid" '[.messages[] | select(any(.To[]; .Address == $to))] | length'
}
has_mails() { [[ "$(mails "$1")" == "$2" ]]; }
# notice_state NAME: the state of the dispatch job of the notice for NAME.
notice_state() {
  sql notice_messaging "SELECT state FROM messaging_dispatch_jobs JOIN messaging_message_payloads USING (message_id) WHERE recipient = '$1@example.invalid' ORDER BY updated_at DESC LIMIT 1"
}
notice_waits() { [[ "$(notice_state "$1")" == pending ]]; }
sealed_files() { find "$REFERENCE_CONFIG/breg/audit" -name 'audit.jsonl.[0-9]*' | wc -l; }
more_sealed_than() { (($(sealed_files) > $1)); }
ready() {
  local port
  for port in 8100 8500 8108 8107; do
    "${compose[@]}" exec -T mail-relay wget -q -T 2 -O /dev/null "http://127.0.0.1:$port/ready" </dev/null 2>/dev/null || return 1
  done
}
containers() {
  local -a ids
  mapfile -t ids < <(docker ps --no-trunc --filter "label=com.docker.compose.project=$original" \
    --filter label=com.docker.compose.oneoff=False --format '{{.ID}} {{.Label "com.docker.compose.service"}}' |
    grep -v ' mail-relay$' | cut -d' ' -f1 | sort)
  docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' "${ids[@]}"
}

# The journey's run is finished, and its notice left before the backup.
cp "$scratch/journey.json" "$evidence/run-delivered.json"

step 'rotate the BReg journal at the smallest size'
for runtime in "$REFERENCE_CONFIG"/breg/{admin,runtime}/runtime.yaml; do
  grep -q '^  rotateBytes: 1048576$' "$runtime" || sed -i 's/^  retentionDays: 90$/&\n  rotateBytes: 1048576/' "$runtime"
  grep -q '^  rotateBytes: 1048576$' "$runtime" || refuse 'The BReg runtime file has no retention line.'
done
"${compose[@]}" restart compact
await 90 'The products do not serve after the restart.' ready

step 'leave one run waiting for its review and one notice waiting in the queue'
start_run waiting
start_run queued
await 60 'The run did not reach its review.' at_step waiting await-review
await 60 'The run did not reach its review.' at_step queued await-review
"${compose[@]}" stop mail-relay
approve queued
await 60 'The approved run did not finish.' at_step queued notice-accepted
await 30 'The notice does not wait in the queue.' notice_waits queued

step 'stop a backup that names another instance or fails half way'
other_backup() {
  # shellcheck disable=SC2030 # Only this subshell has the wrong name.
  PROJECT=$original-other
  run_page backup
}
must_fail 'No backup: the compose array is not for the project' "$evidence/backup-other.log" other_backup
other_volumes() {
  # shellcheck disable=SC2030,SC2031
  PROJECT=$original-other
  compose_for "$PROJECT"
  run_page backup
}
must_fail "$original-other_postgres-data" "$evidence/backup-volumes.log" other_volumes
[[ ! -e "$BACKUPS" ]] || refuse 'A backup with a wrong project wrote a file.'
[[ -z "$(command docker volume ls --quiet --filter "name=$original-other")" ]] || refuse 'A backup with a wrong project made a volume.'
# The step does its work and then reports a failure, so only the exit code can stop the backup.
failing_backup() {
  local at=$1
  # shellcheck disable=SC2329 # The page's block calls it.
  docker() {
    command docker "$@" || return
    if [[ " $* " == *" $at "* ]]; then
      printf 'Injected failure of %s.\n' "$at" >&2
      return 1
    fi
  }
  run_page backup
}
for at in pg_basebackup pg_verifybackup; do
  must_fail "Injected failure of $at." "$evidence/backup-$at.log" failing_backup "$at"
  if grep -q 'Backup complete:' "$evidence/backup-$at.log"; then refuse "A backup is complete without $at."; fi
  mapfile -t left < <(command sudo -n ls -A "$BACKUPS")
  [[ "${#left[@]}" == 1 && "${left[0]}" == *.partial ]] || refuse "A failed $at did not leave one .partial folder."
  command sudo -n rm -r -- "${BACKUPS:?}/${left[0]}"
done

step 'write without a pause'
cp "$recipe/tests/online-backup-load.mjs" "$load/load.mjs"
"${compose[@]}" run --detach --name "$original-load" --no-deps --entrypoint node --volume "$load:/run/load" intake /run/load/load.mjs >/dev/null
await 60 'The BReg journal did not rotate before the backup.' more_sealed_than 0

before_ledger=$(ledger)
before_run=$(run_state "$(field delivered runId)")
jwks "$evidence/jwks-before.json"
before_containers=$(containers)
before_timeline=$(timeline)
signed_in save
signed_in accepted

# The page's commands run through these two functions. They let the test act at
# exact points of the backup and change no command.
# shellcheck disable=SC2329 # The page's block calls both.
docker() {
  if [[ " $* " != *' pg_basebackup '* ]]; then
    command docker "$@"
    return
  fi
  date +%s%3N >"$evidence/started"
  start_run during &
  command docker "$@" || return
  wait
  node "$recipe/tests/online-backup-journals.mjs" mark "$REFERENCE_CONFIG" >"$evidence/marks.json"
}
# shellcheck disable=SC2329
sudo() {
  local before
  command sudo -n "$@" || return
  # Between the first BReg journal file and the next one, the journal rotates.
  if [[ "$1 $2 ${3-}" == "cp -p $REFERENCE_CONFIG/breg/audit/audit.jsonl"* && ! -e "$evidence/rotated" ]]; then
    before=$(sealed_files)
    await 90 'The BReg journal did not rotate during the backup.' more_sealed_than "$before"
    touch "$evidence/rotated"
  fi
}

step 'run the backup of the page'
backup_started=$SECONDS
run_page backup >"$evidence/backup.out"
backup_seconds=$((SECONDS - backup_started))
unset -f docker
sudo() { command sudo -n "$@"; }
backup=$(sed -n 's/^Backup complete: //p' "$evidence/backup.out")
[[ -n "$backup" && "$backup" != *.partial ]] || refuse 'The backup did not complete.'
[[ -e "$evidence/rotated" ]] || refuse 'The journal did not rotate between the active file and the sealed files.'
[[ "$before_containers" == "$(containers)" ]] || refuse 'A container restarted during the backup.'
touch "$load/stop"
[[ "$(docker wait "$original-load")" == 0 ]] || {
  docker logs "$original-load" >&2
  refuse 'BReg refused a write during the backup.'
}
docker rm "$original-load" >/dev/null
printf 'Backup: %s seconds, %s.\n' "$backup_seconds" \
  "$(sudo du -sh "$backup/data/postgres" "$backup/data/audit" "$backup/data/images.tar" "$backup/keys" | awk '{ sub(".*/", "", $2); printf "%s%s %s", separator, $2, $1; separator = ", " }')" >&2

step 'send the waiting notice after the backup'
"${compose[@]}" up --detach --no-deps mail-relay
# Do not wait for the next attempt, which is up to two minutes away.
sql notice_messaging "UPDATE messaging_dispatch_jobs SET next_attempt_at = now() WHERE state = 'pending'" >/dev/null
await 180 'The waiting notice did not leave after the backup.' has_mails queued 1

step 'find every image in the archive'
# This Docker still has all images, so the restore alone would not miss one.
sudo cat "$backup/data/images.tar" | tar -tf - >"$evidence/images.list"
mapfile -t images < <(sudo jq -r '[.services[].image] | unique[]' "$backup/data/images.json")
((${#images[@]} > 1)) || refuse 'The backup names fewer than two images.'
for image in "${images[@]}"; do
  grep -qE "(^|/)${image#sha256:}(\.json)?$" "$evidence/images.list" || refuse "The archive has no image $image."
done
sudo test -f "$backup/keys/recipe.diff" || refuse 'The backup has no list of local changes to the recipe.'

step 'dump each product of the page'
postgres=$(sudo jq -er '.services.postgres.image' "$backup/data/images.json")
run_page dump
# shellcheck disable=SC2154 # The page's block sets dumps.
sudo bash -c 'cd "$1" && sha256sum --check --strict --quiet SHA256SUMS' bash "$dumps"
for database in applications review_casework review_coordinator notice_messaging; do
  docker run --rm --network none --volume "$dumps:/dumps:ro" "$postgres" pg_restore --list "/dumps/$database.dump" >"$evidence/$database.list"
  grep -q 'TABLE DATA' "$evidence/$database.list" || refuse "The dump of $database holds no table data."
done

step 'read where the restored copy would send'
run_page sink >"$evidence/sink.out"
grep -qxF '    host: 127.0.0.1' "$evidence/sink.out" || refuse 'The page does not show the sink.'

step 'retire the original and set aside all that is not in the backup folder'
run_page retire
# shellcheck disable=SC2154 # The page's block sets stopped.
retired="$REFERENCE_CONFIG.retired-$stopped"
[[ -d "$retired" && ! -e "$REFERENCE_CONFIG" && ! -e "$REFERENCE_ENV" ]] || refuse 'The page did not move the original aside.'
mv "$outside" "$evidence/set-aside"

# A broken backup must be found, or the checks prove nothing.
step 'find a changed byte in the database copy'
broken="$evidence/broken"
# Links instead of a second copy of the images. Only the changed file is its own.
sudo cp -al "$backup" "$broken"
table=$(sudo find "$broken/data/postgres/base" -type f -size +100k -name '[0-9]*' | sort | head -n 1)
sudo cp -p --remove-destination "$backup${table#"$broken"}" "$table"
printf '\377' | sudo dd of="$table" bs=1 seek=9000 conv=notrunc status=none
cmp_status=0
sudo cmp -s "$table" "$backup${table#"$broken"}" || cmp_status=$?
[[ "$cmp_status" == 1 ]] || refuse 'The test did not change a byte.'
if docker run --rm --network none --user 999:999 --volume "$broken/data/postgres:/backup:ro" "$postgres" \
  pg_verifybackup /backup >"$evidence/broken-verify.log" 2>&1; then
  refuse 'pg_verifybackup accepted a changed byte.'
fi
grep -q 'checksum mismatch' "$evidence/broken-verify.log" || refuse 'pg_verifybackup failed for another reason.'
check_commands=$(page_block check)
if backup=$broken bash -c "$check_commands" >"$evidence/broken-check.log" 2>&1; then
  refuse 'The check of the page passed a broken backup.'
fi
grep -q FAILED "$evidence/broken-check.log" || refuse 'The check of the page accepted a changed byte.'
sudo rm -r -- "$broken"

step 'refuse to write over the original'
wrong_put_back() {
  # shellcheck disable=SC2031
  PROJECT=$1
  compose_for "$2"
  run_page put-back
}
must_fail 'Nothing restored: the compose array is not for the project' "$evidence/put-back-name.log" wrong_put_back "$original" "$restored"
must_fail 'already has volumes' "$evidence/put-back-volumes.log" wrong_put_back "$original" "$original"
mkdir "$REFERENCE_CONFIG"
touch "$REFERENCE_CONFIG/in-use"
must_fail 'is not empty' "$evidence/put-back-files.log" wrong_put_back "$restored" "$restored"
rm -- "$REFERENCE_CONFIG/in-use"
rmdir -- "$REFERENCE_CONFIG"

step 'check the backup and put it back'
# shellcheck disable=SC2034 # The page's blocks read it.
PROJECT=$restored
compose_for "$restored"
compose+=(--file "$WORK/images.json")
run_page check >"$evidence/check.out"
[[ "$(grep -c 'Certificate will not expire' "$evidence/check.out")" == 5 ]] || refuse 'The page did not check five certificates.'
run_page put-back >"$evidence/put-back.out"
for input in artifacts work ca; do
  diff -r --exclude images.json "$evidence/set-aside/$input" "$outside/$input" >&2 || refuse "The backup did not bring back $input."
done
node "$recipe/tests/online-backup-journals.mjs" compare "$retired" "$REFERENCE_CONFIG" "$evidence/marks.json" >"$evidence/journals.json" ||
  refuse 'The audit journals of the backup are not complete.'
# The same comparison must miss a whole journal, and the file that a rotation
# sealed during the copy.
for lost in casework/audit/audit.jsonl "breg/audit/$(basename "$(find "$REFERENCE_CONFIG/breg/audit" -name 'audit.jsonl.[0-9]*' | sort | tail -n 1)")"; do
  mv "$REFERENCE_CONFIG/$lost" "$evidence/lost"
  if [[ "$lost" == breg/* ]]; then mv "$REFERENCE_CONFIG/breg/audit/audit.jsonl" "$evidence/lost-active"; fi
  if node "$recipe/tests/online-backup-journals.mjs" compare "$retired" "$REFERENCE_CONFIG" "$evidence/marks.json" >/dev/null 2>&1; then
    refuse "The comparison did not miss $lost."
  fi
  mv "$evidence/lost" "$REFERENCE_CONFIG/$lost"
  if [[ -e "$evidence/lost-active" ]]; then mv "$evidence/lost-active" "$REFERENCE_CONFIG/breg/audit/audit.jsonl"; fi
done

step 'adopt the BReg copy'
run_page adopt
after_timeline=$(timeline)
((after_timeline > before_timeline)) || refuse "The restored database is still on timeline $after_timeline."
jq -es 'any(.record.operationId == "breg.instance_claim.adopt")' \
  "$REFERENCE_CONFIG/breg/audit/audit.bregctl.jsonl" >/dev/null || refuse 'The adoption left no audit entry.'

step 'compare the stored writes'
table=$(sql applications "SELECT schemaname || '.' || tablename FROM pg_tables WHERE tablename LIKE 'breg_e_application_%'")
sql applications "SELECT record_id FROM $table" | sort >"$evidence/stored"
awk -v started="$(<"$evidence/started")" '$1 < started { print $2 }' "$load/writes" | sort >"$evidence/expected"
[[ -s "$evidence/expected" ]] || refuse 'No write finished before the backup.'
[[ -z "$(comm -23 "$evidence/expected" "$evidence/stored")" ]] || refuse 'The backup lost a write that finished before it began.'

step 'check the text sorting'
sorting=$(run_page sorting)
[[ -z "$sorting" ]] || refuse 'The page reports a sorting change on an unchanged image.'
sql postgres "UPDATE pg_database SET datcollversion = '0' WHERE datname = 'applications'" >/dev/null
sorting=$(run_page sorting)
[[ "$sorting" == applications* ]] || refuse 'The page does not report a sorting change.'
sql applications 'ALTER DATABASE applications REFRESH COLLATION VERSION' >/dev/null

step 'start the restored instance'
run_page sign-out
run_page queue >"$evidence/queue.out"
grep -q ' queued ' "$evidence/queue.out" || refuse 'The page did not show the waiting notice.'
run_page start >"$evidence/start.out"
[[ -z "$("${compose[@]}" ps --quiet gateway)" ]] || refuse 'The gateway started before it was opened.'
await 90 'The restored products do not serve.' ready
run_page open
signed_in refused

jwks "$evidence/jwks-after.json"
node "$recipe/tests/jwks-diff.mjs" "$evidence/jwks-before.json" "$evidence/jwks-after.json" || refuse 'The issuer keys changed.'
[[ "$before_ledger" == "$(ledger)" ]] || refuse 'The BReg activation ledger changed.'
[[ "$before_run" == "$(run_state "$(field delivered runId)")" ]] || refuse 'The finished run changed.'

step 'compare each run between the products'
agrees() {
  local at review
  at=$(step_of "$1") review=$(review_of "$1")
  case "$at" in
    '') [[ -z "$review" ]] ;;
    await-review) [[ "$review" == reviewing ]] ;;
    notice-accepted) [[ "$review" == approved ]] ;;
    *) return 1 ;;
  esac
}
for run in delivered queued waiting during; do
  await 60 "The application, the review and the run of $run do not agree." agrees "$run"
  if [[ -n "$(step_of "$run")" ]]; then
    grep -qxF "$(field "$run" applicationId)" "$evidence/stored" || refuse "The run of $run has no application."
  fi
  printf 'Run %s: step %s, review %s.\n' "$run" "$(step_of "$run")" "$(review_of "$run")" >&2
done
if ! { at_step delivered notice-accepted && at_step queued notice-accepted && at_step waiting await-review; }; then
  refuse 'A run is not where it was at the backup.'
fi

step 'finish the waiting run on the restored instance'
approve waiting
await 60 'The waiting run did not finish.' at_step waiting notice-accepted
await 90 'The restored instance did not send the notice of the waiting run.' has_mails waiting 1
await 90 'The queued notice did not leave again. If a held start now stops it, change this check and the page.' has_mails queued 1
[[ "$("${compose[@]}" exec -T mail-relay wget -q -O - http://127.0.0.1:8025/api/v1/messages |
  jq '[.messages[].To[].Address] | sort == ["queued@example.invalid", "waiting@example.invalid"]')" == true ]] ||
  refuse 'The restored instance sent another notice.'
start_run after
printf 'Timeline: %s before the restore, %s after it.\n' "$before_timeline" "$after_timeline" >&2
printf 'Journals up to the backup, by events and doubles: %s\n' "$(<"$evidence/journals.json")" >&2
printf 'KNOWN GAP: the notice that waited in the queue at the backup was sent twice, before and after the restore. The recipe cannot start the products on hold.\n' >&2
printf 'Online backup and restore drill passed, except for the known gap above. %s seconds.\n' "$SECONDS" >&2
