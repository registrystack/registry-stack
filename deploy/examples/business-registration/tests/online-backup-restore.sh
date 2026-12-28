#!/usr/bin/env bash
# Run the online backup and the restore drill of the reviewed-notice README on a
# running host with one shared process, after its journey. Every command of the
# page comes from the page: page_block reads it by its marker, and this script
# only adds what surrounds it. It takes the backup under load, with one run in
# each state, then restores it under a new project name from the backup folder
# alone. It serves the copy again in stages, lets a person release Coordinator
# there, and then starts everything as the drill of the page does.
#
#   online-backup-restore.sh PROJECT REFERENCE_CONFIG SCRATCH APP_PORT ISSUER_PORT docker compose ARGS...
#
# Without ONLINE_DRILL_PART it runs the whole drill. CI runs the two parts at
# once, each on its own host: `held` proves the backup, the copy and what stays
# quiet up to the hold of Coordinator, and `released` goes on from there. Both
# make a backup and restore it. Only a guard `in_part` leaves something out.
#
# The original instance is gone afterwards. REFERENCE_CONFIG then holds the
# restored one, and its Compose project is removed again. Linux only, as the
# page is for a server.
set -euo pipefail

refuse() {
  printf 'Online backup check refused. %s\n' "$1" >&2
  exit 1
}
original=$1 REFERENCE_CONFIG=$2 scratch=$3 app_port=$4 issuer_port=$5
shift 5
given=("$@")
drill_part=${ONLINE_DRILL_PART-all}
case "$drill_part" in all | held | released) ;; *) refuse 'Set ONLINE_DRILL_PART to held or released, or leave it out.' ;; esac
in_part() { [[ "$drill_part" == all || "$drill_part" == "$1" ]]; }
recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ "$(uname -s)" == Linux ]] || refuse 'Use a Linux host.'
[[ "${REFERENCE_ARTIFACTS:-}" == /* && -n "${REFERENCE_COMPACT_IMAGE:-}" ]] ||
  refuse 'Export REFERENCE_ARTIFACTS as an absolute path and REFERENCE_COMPACT_IMAGE.'
# shellcheck source=deploy/examples/business-registration/tests/instance-state.sh
source "$recipe/tests/instance-state.sh"
# shellcheck source=deploy/examples/business-registration/tests/reviewed-notice-steps.sh
source "$recipe/tests/reviewed-notice-steps.sh"

# The page's variables, as an operator sets them. The page exports five of them.
# Compose reads the others from the environment file alone.
evidence="$scratch/online-backup"
outside="$evidence/outside"
load="$evidence/load"
install -d -m 0700 "$evidence" "$load" "$outside" "$outside/releases/current"
export -n REFERENCE_COMPACT_IMAGE REFERENCE_APP_PORT REFERENCE_ISSUER_PORT REGISTRY_FUNCTIONS_BUNDLE \
  REGISTRY_FUNCTIONS_BUNDLE_SHA256
# The ten executables of the page. Other files beside them stay out of the backup.
for path in "$REFERENCE_ARTIFACTS"/{rstack,registry-session,breg,bregctl,casework,caseworkctl,coordinator,coordinatorctl,messaging,messagingctl}; do
  if [[ -f "$path" && -x "$path" ]]; then cp -p -- "$path" "$outside/releases/current/"; fi
done
ln -s releases/current "$outside/artifacts"
REFERENCE_ARTIFACTS="$outside/artifacts"
REFERENCE_ENV="$outside/reference.env"
WORK="$outside/work"
REFERENCE_CA="$outside/ca"
# shellcheck disable=SC2034 # The page's blocks read these.
REPO=$(cd -- "$recipe/../../.." && pwd -P) RECIPE=$recipe BACKUPS="$evidence/backups" CHECKPOINT=fast PROJECT=$original
install -d -m 0700 "$WORK" "$REFERENCE_CA"
cp -R "$scratch/projects" "$WORK/projects"
cp -p "$scratch"/reference-ca.{key,pem} "$REFERENCE_CA/"
cat >"$REFERENCE_ENV" <<ENV
PROJECT=$PROJECT
REPO=$REPO
WORK=$WORK
REFERENCE_CA=$REFERENCE_CA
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
run_page same-instance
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

# start_run NAME: file an application of NAME@example.invalid and start its run.
start_run() {
  "${compose[@]}" run -T --rm --no-deps intake start "Run $1" "$1@example.invalid" 300 </dev/null | tail -1 >"$evidence/run-$1.json"
  jq -e '.runId and .applicationId' "$evidence/run-$1.json" >/dev/null || refuse "Run $1 did not start."
}
# start_runs NAME...: start several runs at once.
start_runs() {
  local name pid
  local -a pids=()
  for name in "$@"; do
    start_run "$name" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || refuse 'A run did not start.'; done
}
# signed_in save|accepted|refused: keep one sign-in, and say what the running instance must answer it.
signed_in() { node "$recipe/tests/online-backup-signin.mjs" "$1" "$REFERENCE_CONFIG" "$app_port" "$issuer_port" "$evidence/signin.json"; }
# reviewer remove|return: take the reviewer out of the queue as its administrator, or put the reviewer back.
reviewer() { node "$recipe/tests/online-backup-staff.mjs" "$1" "$REFERENCE_CONFIG" "$app_port" "$issuer_port"; }
timeline() { sql postgres 'SELECT timeline_id FROM pg_control_checkpoint()'; }
sealed_files() { find "$REFERENCE_CONFIG/breg/audit" -name 'audit.jsonl.[0-9]*' | wc -l; }
more_sealed_than() { (($(sealed_files) > $1)); }
containers() {
  local -a ids
  mapfile -t ids < <(docker ps --no-trunc --filter "label=com.docker.compose.project=$original" \
    --filter label=com.docker.compose.oneoff=False --format '{{.ID}} {{.Label "com.docker.compose.service"}}' |
    grep -v ' mail-relay$' | cut -d' ' -f1 | sort)
  docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' "${ids[@]}"
}

# timed_page NAME: run a block of the page and add its time to page_ms.
page_ms=0
timed_page() {
  local from
  from=$(date +%s%3N)
  run_page "$1"
  page_ms=$((page_ms + $(date +%s%3N) - from))
}
# new_shell NAME: run a block in a shell that knows only REFERENCE_ENV, as after a break of some days.
new_shell() {
  local values commands extra=
  values=$(page_block shell && page_block same-instance) || exit 1
  commands=$(page_block "$1") || exit 1
  # Only a test host has this file, so the page does not know it.
  if [[ -n "${REFERENCE_EXTRA_COMPOSE_FILE:-}" ]]; then printf -v extra 'compose+=(--file %q)' "$REFERENCE_EXTRA_COMPOSE_FILE"; fi
  env -i HOME="$HOME" PATH="$PATH" REFERENCE_ENV="$REFERENCE_ENV" bash -c "$values"$'\n'"$extra"$'\n'"$commands" </dev/null
}
# coordinator_answers PATH: the HTTP status of Coordinator.
coordinator_answers() {
  local namespace image
  namespace=$("${compose[@]}" ps --quiet upstreams)
  image=$("${compose[@]}" --profile setup config --format json | jq -er .services.intake.image)
  docker run --rm --pull never --network "container:$namespace" --read-only --cap-drop ALL "$image" node -e '
    fetch("http://127.0.0.1:8108" + process.argv[1], { signal: AbortSignal.timeout(2000) }).then(answer => console.log(answer.status))' "$1" </dev/null
}
# coordinator_steps: how often Coordinator tried each step of each case, and with which result.
coordinator_steps() { sql review_coordinator "SELECT run_id, step, state, attempt FROM $coordinator_namespace.jobs ORDER BY run_id, step"; }
# coordinator_holds: whether the holds on open cases and on new cases stand, as the operations client reads them.
coordinator_holds() { operate doctor --format json | jq -er 'first(.. | objects | select(has("restoreHold"))) | "\(.restoreHold) \(.admissionsHold)"'; }
# withdrawn NAME: whether the case of NAME ended as the workflow ends a cancel during an open review.
withdrawn() { [[ "$(run_state "$(field "$1" runId)")" == '{"state":"finished","outcome":"review-operator-withdrawn"}' ]]; }
# held_cases: each case that the recovery of Coordinator left to a person.
held_cases() { sql review_coordinator "SELECT run_id FROM $coordinator_namespace.runs WHERE failure_code LIKE 'restore-%' ORDER BY run_id"; }
# result_of NAME: the state of the result for NAME, its attempts and its identifier.
result_of() {
  sql review_casework "SELECT outbox.state, outbox.attempt, outbox.event_id FROM casework_review_completion_outbox AS outbox
    JOIN casework_review_requests USING (request_id) WHERE subject_id = '$(field "$1" applicationId)'"
}
result_delivered() { [[ "$(result_of "$1")" == 'delivered|'* ]]; }
held_products() {
  local container started
  container=$("${compose[@]}" ps --quiet compact)
  started=$(docker container inspect --format '{{.State.StartedAt}}' "$container")
  docker logs --since "$started" "$container" 2>&1 | grep -F 'HELD AFTER A RESTORE' | tail -n 1 | grep -oE '(breg|casework|coordinator|messaging)' | sort -u | paste -sd ' '
}
holds() { [[ "$(held_products)" == "$1" ]]; }
# Longer than any interval at which a product looks for work or tries again. The
# longest is the 30 seconds of the Casework results.
hold_seconds=45
# watched FROM LEAST: wait until hold_seconds have passed since FROM, a value of
# SECONDS, and at least LEAST seconds from now.
watched() {
  local left=$(($1 + hold_seconds - SECONDS))
  if ((left < $2)); then left=$2; fi
  sleep "$left"
}

# The journey's run is finished, and its notice left before the backup.
cp "$scratch/journey.json" "$evidence/run-delivered.json"

if in_part held; then
  step 'rotate the BReg journal at the smallest size'
  for runtime in "$REFERENCE_CONFIG"/breg/{admin,runtime}/runtime.yaml; do
    grep -q '^  rotateBytes: 1048576$' "$runtime" || sed -i 's/^  retentionDays: 90$/&\n  rotateBytes: 1048576/' "$runtime"
    grep -q '^  rotateBytes: 1048576$' "$runtime" || refuse 'The BReg runtime file has no retention line.'
  done
  "${compose[@]}" restart compact
  await 90 'The products do not serve after the restart.' ready

  # The writes begin here, so that the journal has rotated once when the backup starts.
  step 'write without a pause'
  cp "$recipe/tests/online-backup-load.mjs" "$load/load.mjs"
  "${compose[@]}" run --detach --name "$original-load" --no-deps --entrypoint node --volume "$load:/run/load" intake /run/load/load.mjs >/dev/null
fi

step 'leave four runs waiting for their review and two notices waiting in the queue'
start_runs waiting decided dropped ended queued held
for run in waiting decided dropped ended; do await 60 'The run did not reach its review.' at_step "$run" await-review; done
"${compose[@]}" stop mail-relay
for run in queued held; do
  await 60 'The run did not reach its review.' at_step "$run" await-review
  approve "$run"
done

if in_part held; then
  step 'stop a backup that names another instance or fails half way'
  other_backup() {
    # shellcheck disable=SC2030 # Only this subshell has the wrong name.
    PROJECT=$original-other
    run_page backup
  }
  must_fail 'Stopped: the compose array is not for the project' "$evidence/backup-other.log" other_backup
  other_values() {
    # shellcheck disable=SC2030,SC2031
    PROJECT=$original-other
    compose_for "$PROJECT"
    run_page backup
  }
  must_fail 'Stopped: PROJECT in this shell is not the one in' "$evidence/backup-values.log" other_values
  sed "s|^PROJECT=.*|PROJECT=$original-other|" "$REFERENCE_ENV" >"$evidence/other.env"
  other_volumes() {
    # shellcheck disable=SC2030,SC2031
    REFERENCE_ENV=$evidence/other.env
    run_page shell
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
fi

step 'wait for the two approved runs'
# Coordinator reads a review again 30 seconds after its last read, so the failed
# backups above run in the meantime.
for run in queued held; do
  await 60 'The approved run did not finish.' at_step "$run" notice-accepted
  await 30 'The notice does not wait in the queue.' notice_waits "$run"
done

step 'read the state before the backup'
if in_part held; then await 60 'The BReg journal did not rotate before the backup.' more_sealed_than 0; fi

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
  # The copy cannot end before its reader takes all of it. So this case starts
  # during the copy and is at its review when the copy ends. A copy that ends
  # inside a step holds a lease, and that lapses in stage 2 as a changed step.
  command docker "$@" | {
    head -c 1048576 &&
      start_run during >&2 &&
      await 60 'The run during the copy did not reach its review.' at_step during await-review </dev/null >&2 &&
      cat
  } || return
  node "$recipe/tests/online-backup-journals.mjs" mark "$REFERENCE_CONFIG" >"$evidence/marks.json"
}
# The fast level of gzip packs the programs of the test in a fifth of the time.
# shellcheck disable=SC2329
sudo() {
  local before
  command sudo -n GZIP=-1 "$@" || return
  # Between the first BReg journal file and the next one, the journal rotates.
  if in_part held && [[ "$1 $2 ${3-}" == "cp -p $REFERENCE_CONFIG/breg/audit/audit.jsonl"* && ! -e "$evidence/rotated" ]]; then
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
[[ "$before_containers" == "$(containers)" ]] || refuse 'A container restarted during the backup.'
if in_part held; then
  [[ -e "$evidence/rotated" ]] || refuse 'The journal did not rotate between the active file and the sealed files.'
  touch "$load/stop"
  [[ "$(docker wait "$original-load")" == 0 ]] || {
    docker logs "$original-load" >&2
    refuse 'BReg refused a write during the backup.'
  }
  docker rm "$original-load" >/dev/null
fi
printf 'Backup: %s seconds, %s.\n' "$backup_seconds" \
  "$(sudo du -sh "$backup/data/postgres" "$backup/data/audit" "$backup/data/images.tar" "$backup/keys" | awk '{ sub(".*/", "", $2); printf "%s%s %s", separator, $2, $1; separator = ", " }')" >&2

step 'send one of the waiting notices after the backup'
# The other one keeps waiting on this instance until it is stopped.
held_id=$(notice_id held)
defer_held_notice() {
  local result
  result=$(sql notice_messaging "UPDATE messaging_dispatch_jobs SET next_attempt_at = now() + interval '1 hour' WHERE message_id = '$held_id' AND state = 'pending'") ||
    refuse 'Could not defer the notice.'
  [[ "$result" == 'UPDATE 1' ]]
}
await 30 'The second notice did not return to the queue before the relay started.' defer_held_notice
"${compose[@]}" up --detach --no-deps mail-relay
# Do not wait for the next attempt, which is up to two minutes away.
queued_id=$(notice_id queued)
wake_queued_notice() {
  sql notice_messaging "UPDATE messaging_dispatch_jobs SET next_attempt_at = now() WHERE message_id = '$queued_id' AND state = 'pending'"
}
wake_queued_notice >/dev/null
await 180 'The waiting notice did not leave after the backup.' has_mails queued 1
# Exercise the same order as a fast relay that took the notice before the wake-up.
wake_result=$(wake_queued_notice) || refuse 'Could not verify the queued notice.'
[[ "$wake_result" == 'UPDATE 0' ]] || refuse 'The drill rescheduled a notice the relay already took.'
# What this mail service took is the evidence for the decisions on the copy.
recipients >"$evidence/provider.json"
[[ "$(<"$evidence/provider.json")" == *'"queued@example.invalid"'* && "$(<"$evidence/provider.json")" != *'"held@example.invalid"'* ]] ||
  refuse 'The mail service of the original did not take exactly one of the two notices.'

if in_part held; then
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
fi

step 'retire the original and set aside all that is not in the backup folder'
run_page retire
# shellcheck disable=SC2154 # The page's block sets stopped.
retired="$REFERENCE_CONFIG.retired-$stopped"
[[ -d "$retired" && ! -e "$REFERENCE_CONFIG" && ! -e "$REFERENCE_ENV" ]] || refuse 'The page did not move the original aside.'
mv "$outside" "$evidence/set-aside"

if in_part held; then
  # A broken backup must be found, or the checks prove nothing.
  step 'find a changed byte in the database copy'
  broken="$evidence/broken"
  # Links instead of a second copy of the images. Only the changed file is its own.
  sudo cp -al "$backup" "$broken"
  # sed reads the whole list. head can end before sort has written it, and that fails the drill.
  table=$(sudo find "$broken/data/postgres/base" -type f -size +100k -name '[0-9]*' | sort | sed -n 1p)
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
fi

step 'check the backup and put it back'
# shellcheck disable=SC2034 # The page's blocks read it.
PROJECT=$restored
compose_for "$restored"
compose+=(--file "$WORK/images.json")
timed_page check >"$evidence/check.out"
[[ "$(grep -c 'Certificate will not expire' "$evidence/check.out")" == 5 ]] || refuse 'The page did not check five certificates.'
timed_page put-back >"$evidence/put-back.out"
# The copy has another name than the original, so its line changes as the page says.
sed -i "s|^PROJECT=.*|PROJECT=$restored|" "$REFERENCE_ENV"
if in_part held; then
  for input in artifacts work ca; do
    diff -r --exclude images.json "$evidence/set-aside/$input" "$outside/$input" >&2 || refuse "The backup did not bring back $input."
  done
  node "$recipe/tests/online-backup-journals.mjs" compare "$retired" "$REFERENCE_CONFIG" "$evidence/marks.json" >"$evidence/journals.json" ||
    refuse 'The audit journals of the backup are not complete.'
  # The same comparison must miss a whole journal, and the file that a rotation
  # sealed during the copy. That file holds the event marked before the copy. A
  # later one, from a second rotation, holds only events that a backup may lack.
  sealed=''
  while IFS= read -r file; do
    sealed=$file
    if jq -es --arg id "$(jq -er '."breg/audit.jsonl"' "$evidence/marks.json")" 'any(.eventId == $id)' "$file" >/dev/null; then break; fi
  done < <(find "$REFERENCE_CONFIG/breg/audit" -name 'audit.jsonl.[0-9]*' | sort)
  [[ -n "$sealed" ]] || refuse 'No rotation sealed a BReg journal.'
  for lost in casework/audit/audit.jsonl "breg/audit/$(basename "$sealed")"; do
    mv "$REFERENCE_CONFIG/$lost" "$evidence/lost"
    if [[ "$lost" == breg/* ]]; then mv "$REFERENCE_CONFIG/breg/audit/audit.jsonl" "$evidence/lost-active"; fi
    if node "$recipe/tests/online-backup-journals.mjs" compare "$retired" "$REFERENCE_CONFIG" "$evidence/marks.json" >/dev/null 2>&1; then
      refuse "The comparison did not miss $lost."
    fi
    mv "$evidence/lost" "$REFERENCE_CONFIG/$lost"
    if [[ -e "$evidence/lost-active" ]]; then mv "$evidence/lost-active" "$REFERENCE_CONFIG/breg/audit/audit.jsonl"; fi
  done
fi

step 'adopt the BReg copy'
timed_page adopt
after_timeline=$(timeline)
((after_timeline > before_timeline)) || refuse "The restored database is still on timeline $after_timeline."
jq -es 'any(.record.operationId == "breg.instance_claim.adopt")' \
  "$REFERENCE_CONFIG/breg/audit/audit.bregctl.jsonl" >/dev/null || refuse 'The adoption left no audit entry.'

step 'compare the stored writes'
table=$(sql applications "SELECT schemaname || '.' || tablename FROM pg_tables WHERE tablename LIKE 'breg_e_application_%'")
sql applications "SELECT record_id FROM $table" | sort >"$evidence/stored"
if in_part held; then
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
fi

step 'mark the notices that may have left, and settle each one'
timed_page sign-out
timed_page park-check >"$evidence/park-check.out"
timed_page park >"$evidence/park.out"
for report in park-check park; do
  [[ "$(sed -n '2s/.*: //p' "$evidence/$report.out") $(tail -n 1 "$evidence/$report.out" | sed 's/.*: //')" == '2 0' ]] ||
    refuse "The page did not count two queued notices and no later one: $report."
done
timed_page unknown >"$evidence/unknown.out"
[[ "$(wc -l <"$evidence/unknown.out")" == 2 ]] || refuse 'The page did not list the two marked notices.'
while read -r message _; do
  recipient=$(sql notice_messaging "SELECT recipient FROM messaging_message_payloads WHERE message_id = '$message'")
  if jq -e --arg to "$recipient" 'index($to)' "$evidence/provider.json" >/dev/null; then
    timed_page settle-sent
  else
    timed_page settle-not-sent
  fi </dev/null >>"$evidence/settle.out"
done <"$evidence/unknown.out"
[[ "$(run_page unknown)" == 'no messages' ]] || refuse 'A marked notice has no decision.'

step 'serve again with everything held'
# Without a hold, Coordinator would do this work at once.
due=$(sql review_coordinator "WITH due AS (UPDATE $coordinator_namespace.jobs SET next_attempt_at = now() WHERE state = 'pending' RETURNING 1) SELECT count(*) FROM due")
((due >= 4)) || refuse 'Coordinator has no work that is due.'
steps_at_backup=$(coordinator_steps)
if in_part held; then
  # A line that names no product stops the start. It never means a start without a hold.
  for value in nobody ''; do
    mapfile -t command < <(REFERENCE_RESTORE_HOLD=$value "${compose[@]}" config --format json | jq -r '.services.compact.command[]')
    must_fail "$([[ -n "$value" ]] && printf -- '--restore-hold takes all, breg' || printf 'missing product')" \
      "$evidence/wrong-hold.log" docker run --rm --pull never --network none "$REFERENCE_COMPACT_IMAGE" "${command[@]}"
  done
fi
timed_page hold-all >"$evidence/hold-all.out"
from=$(date +%s%3N)
await 90 'The held products do not serve.' ready 8100 8500 8107
page_ms=$((page_ms + $(date +%s%3N) - from))
if in_part held; then
  await 30 'The log does not name the four held products.' holds 'breg casework coordinator messaging'
  [[ -z "$("${compose[@]}" ps --quiet gateway)" ]] || refuse 'The gateway started before it was opened.'
  [[ "$(coordinator_answers /health) $(coordinator_answers /ready)" == '200 503' ]] || refuse 'Coordinator does not say that it is held.'
  [[ "$(coordinator_holds)" == 'true true' ]] || refuse 'The start did not place the holds of Coordinator.'
fi
run_page hold-open
if in_part held; then
  signed_in refused
  reviewer remove
  reviewer return
fi
# The reviewer decides during the hold, so that one result waits in Casework.
approve decided
approve dropped
[[ "$(result_of decided)" == 'pending|0|'* ]] || refuse 'The result of a decision does not wait.'
if in_part held; then
  sleep "$hold_seconds"
  [[ "$(result_of decided)" == 'pending|0|'* ]] || refuse 'Casework tried to send a result during the hold.'
  [[ "$(coordinator_steps)" == "$steps_at_backup" ]] || refuse 'Coordinator worked on a case during the hold.'
  [[ "$(recipients)" == '[]' ]] || refuse 'A notice left during the hold.'
  [[ "$(notice_state held)" == pending && "$(notice_state queued)" != pending ]] || refuse 'The queue changed during the hold.'
fi

step 'serve again with only Messaging held'
new_shell hold-messaging >"$evidence/hold-messaging.out"
await 90 'The products do not serve in stage 2.' ready 8100 8500 8107
await 30 'The log does not name Messaging alone.' holds messaging
[[ -z "$("${compose[@]}" ps --quiet gateway)" ]] || refuse 'The gateway stayed open in stage 2.'
if in_part held; then
  from=$SECONDS
  await "$hold_seconds" 'Coordinator did not take the waiting result in stage 2.' result_delivered decided
  result_seconds=$((SECONDS - from))
  "${compose[@]}" logs --no-log-prefix compact | grep -F 'The restore hold stands in the database.' >/dev/null || refuse 'Coordinator does not warn about its hold.'
  [[ "$(coordinator_answers /ready)" == 503 ]] || refuse 'Coordinator is ready while its hold stands.'
  must_fail 'Intake could not start the run (HTTP 409).' "$evidence/refused-case.log" start_run refused
  # Stage 2 is watched as a whole. Coordinator looks for due work every 100 ms, so
  # the least time covers what the result and the refused case could start.
  watched "$from" 15
  [[ "$(coordinator_steps)" == "$steps_at_backup" ]] || refuse 'Coordinator worked on a case while its hold stood.'
  printf 'Online backup drill, holds: nothing left in %s seconds. After the hold the result came in %s seconds.\n' "$hold_seconds" "$result_seconds" >&2
fi
if ! in_part released; then
  printf 'Online backup and restore drill, part %s, passed. %s seconds.\n' "$drill_part" "$SECONDS" >&2
  exit 0
fi

step 'release Coordinator as a person'
# This test knows everything that happened after the backup, so it may say so.
person=(--reason-code database-restore --operator-reference restore-drill)
# The backup can hold a case in the middle of a call. Then its receiver is asked first.
reviewed() {
  local run doubts
  doubts=$(sql review_coordinator "SELECT run_id FROM $coordinator_namespace.jobs WHERE uncertain") || return
  for run in $doubts; do operate reconcile --run "$run" "${person[@]}" || return; done
  operate complete-execution-recovery "${person[@]}" --execution-history-complete --prior-deployment-fenced || return
  [[ "$(sql review_coordinator "SELECT count(*) FROM $coordinator_namespace.runs WHERE restore_review_required")" == 0 ]]
}
await 60 'A case of Coordinator still needs its review.' reviewed >"$evidence/release.out"
operate release-restore-hold "${person[@]}" >>"$evidence/release.out"
operate release-admission-hold "${person[@]}" --admission-history-complete --prior-deployment-fenced >>"$evidence/release.out"
[[ "$(coordinator_holds)" == 'false false' ]] || refuse 'The holds of Coordinator still stand.'
await 30 'Coordinator is not ready after the release.' ready
# The result is there, so only the missing decision of a person keeps the case.
await "$hold_seconds" 'Coordinator did not take the waiting result.' result_delivered decided
sleep 10
at_step decided await-review || refuse 'A case went on before a person repeated it.'
mapfile -t held < <(held_cases)
((${#held[@]} >= 4)) || refuse 'Coordinator held fewer open cases than the backup has.'
ended=$(field ended runId)
operate cancel --run "$ended" --reason-code settled-out-of-band --operator-reference restore-drill >>"$evidence/release.out"
for run in "${held[@]}"; do
  if [[ "$run" != "$ended" ]]; then operate retry-same --run "$run" "${person[@]}" >>"$evidence/release.out"; fi
done
await 60 'The decided case did not go on after the release.' at_step decided notice-accepted
await 60 'The second decided case did not go on after the release.' at_step dropped notice-accepted
await 60 'The review of the case that a person ended is not withdrawn.' withdrawn ended
[[ -z "$(notice_id ended)" ]] || refuse 'The case that a person ended asked for a notice.'
# shellcheck disable=SC2034 # The page's block reads it.
message=$(notice_id dropped)
run_page cancel >"$evidence/cancel.out"
run_page queued >"$evidence/queued.out"
[[ "$(cut -d' ' -f1 "$evidence/queued.out" | sort)" == "$(printf '%s\n' "$(notice_id held)" "$(notice_id decided)" | sort)" ]] ||
  refuse 'The page did not list the two queued notices.'
[[ "$(recipients)" == '[]' ]] || refuse 'A notice left while Messaging was held.'

step 'renew the certificates while Messaging is held'
new_shell renew-certificates >"$evidence/renew.out" 2>"$evidence/renew.log"
grep -q '^Certificates renewed until ' "$evidence/renew.out" || refuse 'The page did not finish the renewal.'
await 90 'The products do not serve with the new certificates.' ready
await 30 'The start of the renewal does not hold Messaging alone.' holds messaging
sleep "$hold_seconds"
[[ "$(recipients)" == '[]' ]] || refuse 'A notice left after the renewal, while Messaging was held.'

step 'serve again without a hold'
must_fail 'A product is still held' "$evidence/still-held.log" run_page hold-ended
must_fail 'separate containers cannot hold anything back' "$evidence/separate.log" run_page separate
from=$SECONDS
new_shell release >"$evidence/release-hold.out"
new_shell hold-ended >"$evidence/hold-ended.out"
await "$hold_seconds" 'Messaging did not send the waiting notice after the hold.' has_mails held 1
await "$hold_seconds" 'Messaging did not send the notice of the decided case after the hold.' has_mails decided 1
notice_seconds=$((SECONDS - from))
await 90 'The products do not serve in stage 3.' ready
[[ -z "$(held_products)" ]] || refuse 'A product is still held in stage 3.'
[[ -n "$("${compose[@]}" ps --quiet gateway)" ]] || refuse 'The gateway is closed in stage 3.'
sent=$SECONDS
printf 'Online backup drill, serve again: %s seconds of commands from the empty folders to stage 1.\n' "$((page_ms / 1000))" >&2
printf 'Online backup drill, holds: the notices left %s seconds after the hold.\n' "$notice_seconds" >&2

step 'start the restored instance with all products'
# The drill of the page goes on from here. The hold has ended.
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
for run in delivered queued held waiting decided during; do
  await 60 "The application, the review and the run of $run do not agree." agrees "$run"
  if [[ -n "$(step_of "$run")" ]]; then
    grep -qxF "$(field "$run" applicationId)" "$evidence/stored" || refuse "The run of $run has no application."
  fi
  printf 'Run %s: step %s, review %s.\n' "$run" "$(step_of "$run")" "$(review_of "$run")" >&2
done
if ! { at_step delivered notice-accepted && at_step queued notice-accepted && at_step held notice-accepted && at_step decided notice-accepted && at_step waiting await-review; }; then
  refuse 'A run is not where it was at the backup.'
fi

step 'look for a second notice'
# The steps since stage 3 ask for no notice, so they are part of the time watched.
watched "$sent" 0
[[ "$(recipients)" == '["decided@example.invalid","held@example.invalid"]' ]] || refuse 'Stage 3 did not send each waiting notice once.'

step 'finish the waiting run on the restored instance'
approve waiting
await 60 'The waiting run did not finish.' at_step waiting notice-accepted
await 90 'The restored instance did not send the notice of the waiting run.' has_mails waiting 1
[[ "$(sql notice_messaging "SELECT count(*) FROM messaging_dispatch_jobs WHERE state IN ('pending', 'leased')")" == 0 ]] ||
  refuse 'A notice still waits on the restored instance.'
has_mails queued 0 || refuse 'The notice that had left before the restore was sent a second time.'
[[ "$(recipients)" == '["decided@example.invalid","held@example.invalid","waiting@example.invalid"]' ]] || refuse 'The restored instance sent another notice, or one of them twice.'
start_run after
printf 'Timeline: %s before the restore, %s after it.\n' "$before_timeline" "$after_timeline" >&2
if in_part held; then printf 'Journals up to the backup, by events and doubles: %s\n' "$(<"$evidence/journals.json")" >&2; fi
printf 'Not covered: hooks of BReg, and Coordinator with a gap in its history. It then takes no new case.\n' >&2
printf 'Online backup and restore drill%s passed. %s seconds.\n' "${ONLINE_DRILL_PART:+, part $drill_part,}" "$SECONDS" >&2
