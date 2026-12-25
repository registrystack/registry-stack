#!/usr/bin/env bash
# Rehearse the upgrade of the reviewed-notice host with one shared process, from
# a published release to this checkout, on a disposable instance.
#
#   rehearse-upgrade.sh TAG OLD_PROGRAMS OLD_IMAGE NEW_PROGRAMS NEW_IMAGE YAML_MODULE REPORT
#
# TAG is the published release. Its recipe and its own runner, both from the tag
# in this repository, install the old instance. OLD_PROGRAMS and OLD_IMAGE come
# from `release/scripts/rehearse-upgrade.py --fetch-only --compact-set`, which
# checks their signature. NEW_PROGRAMS holds the ten executables of this source,
# and NEW_IMAGE is the local ID of its registry-compact image. All paths are absolute. REPORT must not exist.
# NEW_PROGRAMS_COMMIT in the environment names the commit of NEW_PROGRAMS and
# NEW_IMAGE for the report. Neither names it itself, so it is not checked.
#
# Each step of the upgrade and of the way back is a command block of
# reviewed-notice/README.md, read by its marker. The order:
#   1. Install the old release and stop its mail relay, so that notices wait.
#   2. Approve case M. Its notice waits. File case R, which waits for its review.
#   3. Upgrade up to the new packages, then go back to the old release. The BReg
#      project has one changed line here, so a person has to apply the package.
#   4. Upgrade again, start it, and let the notices go out once. The service is
#      unchanged here, so the run follows what `plan` answers. From the release in
#      `unattended_from` on, a "no" for an unchanged service fails the run.
# When the new Coordinator cannot use the old database, case R is finished before
# the stop, as the page says, and the report says `drained`. Linux only.
set -euo pipefail

refuse() {
  printf 'Upgrade rehearsal refused. %s\n' "$1" >&2
  exit 1
}

[[ $# == 7 ]] || refuse 'Pass the tag, both program folders, both images, the YAML module and the report.'
upgrade_tag=$1 old_programs=$2 old_image=$3 new_programs=$4 new_image=$5 YAML_MODULE=$6 upgrade_report=$7
[[ "$(uname -s)" == Linux ]] || refuse 'Use a Linux host.'
[[ "$upgrade_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || refuse 'Name a published release, such as v0.61.0.'
for path in "$old_programs" "$new_programs" "$YAML_MODULE" "$upgrade_report"; do
  [[ "$path" == /* ]] || refuse "Pass an absolute path instead of $path."
done
[[ ! -e "$upgrade_report" && ! -L "$upgrade_report" ]] || refuse 'The report already exists.'
[[ "$new_image" =~ ^sha256:[0-9a-f]{64}$ ]] || refuse 'Pass the new image as a full local image ID.'
for program in bregctl caseworkctl coordinatorctl messagingctl registry-session rstack; do
  [[ -x "$new_programs/$program" ]] || refuse "The new programs have no $program."
done
[[ "$("$old_programs/bregctl" --version)" == "bregctl ${upgrade_tag#v}" ]] || refuse "The old programs are not $upgrade_tag."
# BReg plans a package of another release, also without a change. It refuses an unchanged one of its own version.
new_version=$("$new_programs/bregctl" --version)
[[ "${new_version%-dev}" != "bregctl ${upgrade_tag#v}" ]] ||
  refuse "Both packages would come from version ${upgrade_tag#v}. Build the programs from a source with a newer version."
# The first release from which BReg applies the package of an unchanged service without a person.
unattended_from=v0.63.0
new_recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
NEW_REPO=$(cd -- "$new_recipe/../../.." && pwd -P)
old_commit=$(git -C "$NEW_REPO" rev-parse --verify --quiet "refs/tags/$upgrade_tag^{commit}") || refuse "This repository has no tag $upgrade_tag."
new_commit=$(git -C "$NEW_REPO" rev-parse HEAD)
programs_commit=
if [[ -n "${NEW_PROGRAMS_COMMIT-}" ]]; then
  programs_commit=$(git -C "$NEW_REPO" rev-parse --verify --quiet "$NEW_PROGRAMS_COMMIT^{commit}") ||
    refuse 'NEW_PROGRAMS_COMMIT names no commit of this repository.'
fi
new_changes=$(git -C "$NEW_REPO" status --porcelain | wc -l)

# The runner of the old release installs it: everything before its journey. The
# rest of that file stays out, and its cleanup stays in force. That cleanup reads
# the Compose files of the clone, so the clone goes last.
end_old_release() {
  local status=$?
  trap - EXIT
  set +e
  (
    (exit "$status")
    cleanup
  )
  status=$?
  python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$source_parent" || status=1
  exit "$status"
}
source_parent=$(mktemp -d "${TMPDIR:-/tmp}/upgrade-source.XXXXXX")
trap 'python3 -c "import shutil, sys; shutil.rmtree(sys.argv[1])" "$source_parent"' EXIT
OLD_REPO="$source_parent/$upgrade_tag"
# The containers of the old release read files of this clone under other user IDs.
umask 022
git clone --quiet --shared --no-checkout --sparse "$NEW_REPO" "$OLD_REPO"
git -C "$OLD_REPO" sparse-checkout set deploy/examples/business-registration products/coordinator/examples
git -C "$OLD_REPO" -c advice.detachedHead=false checkout --quiet "$old_commit"
umask 077
old_recipe="$OLD_REPO/deploy/examples/business-registration"
installer="$old_recipe/tests/install-only.sh"
journey_line="phase 'drive the journey'"
[[ "$(grep -cxF "$journey_line" "$old_recipe/tests/run-reviewed-notice.sh")" == 1 ]] ||
  refuse "The runner of $upgrade_tag has no single start of its journey."
awk -v end="$journey_line" '$0 == end { exit } $0 == "trap cleanup EXIT" { $0 = "trap end_old_release EXIT" } { print }' "$old_recipe/tests/run-reviewed-notice.sh" >"$installer"
export REFERENCE_COMPACT_IMAGE=$old_image
unset REFERENCE_COMPACT_ROLLBACK REFERENCE_SERVICE_RUNTIME_IMAGE REFERENCE_SERVICE_RUNTIME_ROLLBACK
set -- "$old_programs" "$YAML_MODULE" "$upgrade_report"
# shellcheck disable=SC1090 # The file comes from the tag.
source "$installer"

# From here on, the page and the helpers are those of this checkout.
# shellcheck disable=SC2154 # The runner of the old release sets project and scratch.
first_project=$project
second_project=$project-2
# shellcheck disable=SC2154
evidence="$scratch/upgrade"
recipe=$new_recipe
app_port=$REFERENCE_APP_PORT issuer_port=$REFERENCE_ISSUER_PORT
refuse() {
  printf 'Upgrade rehearsal refused. %s\n' "$1" >&2
  exit 1
}
# shellcheck source=deploy/examples/business-registration/tests/instance-state.sh
source "$recipe/tests/instance-state.sh"
# shellcheck source=deploy/examples/business-registration/tests/reviewed-notice-steps.sh
source "$recipe/tests/reviewed-notice-steps.sh"
sudo() { command sudo -n "$@"; }

finish() {
  local status=$? copy
  trap - EXIT
  set +e
  if ((status != 0)); then
    "${compose[@]}" logs --no-color --timestamps --tail 200 >"$evidence/services.log" 2>&1
  fi
  # The cleanup of the old runner knows the first project alone.
  docker compose --project-name "$second_project" --profile setup down --volumes --remove-orphans >"$evidence/down.log" 2>&1 || status=1
  if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$second_project")$(docker volume ls -q --filter "label=com.docker.compose.project=$second_project")" ]]; then
    printf 'Compose project %s still has resources.\n' "$second_project" >&2
    status=1
  fi
  # The copies hold several GB and private keys. Also a failed run keeps only its logs.
  for copy in "$evidence"/{backups,outside,work,new-work-first,new-work-second,ca}; do
    if [[ -e "$copy" ]]; then command sudo -n rm -r -- "$copy" || status=1; fi
  done
  export REFERENCE_CONFIG REFERENCE_SESSION_DIGEST REFERENCE_UID REFERENCE_GID
  export REFERENCE_ARTIFACTS=$old_programs REFERENCE_COMPACT_IMAGE=$old_image REFERENCE_APP_PORT=$app_port \
    REFERENCE_ISSUER_PORT=$issuer_port REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
  # `cleanup` removes the first project, and writes the report only after a success.
  (exit "$status")
  end_old_release
}
trap finish EXIT
# A command of the page that fails says nothing about where it stands. An
# expected failure runs without errexit and stays silent.
set -E
trap 'if [[ $- == *e* ]]; then printf "Stopped at line %s: %s\n" "$LINENO" "${BASH_COMMAND%%$'"'"'\n'"'"'*}" >&2; fi' ERR

# The page's variables, as the operator of the old release has them.
install -d -m 0700 "$evidence" "$evidence/outside" "$evidence/outside/old-programs" "$evidence/work" "$evidence/ca"
cp -p -- "$old_programs"/* "$evidence/outside/old-programs/"
cp -R "$scratch/projects" "$evidence/work/projects"
cp -p "$scratch"/reference-ca.{key,pem} "$evidence/ca/"
REFERENCE_ENV="$evidence/outside/reference.env"
# shellcheck disable=SC2034 # The page's blocks read these.
BACKUPS="$evidence/backups" CHECKPOINT=fast
# shellcheck disable=SC2034
NEW_ARTIFACTS=$new_programs NEW_SESSION_DIGEST=$REFERENCE_SESSION_DIGEST NEW_COMPACT_IMAGE=$new_image OPERATOR_REFERENCE=upgrade-rehearsal
export -n REFERENCE_COMPACT_IMAGE REFERENCE_APP_PORT REFERENCE_ISSUER_PORT REGISTRY_FUNCTIONS_BUNDLE \
  REGISTRY_FUNCTIONS_BUNDLE_SHA256
# Without its relay, Messaging keeps each notice in its queue.
printf 'services:\n  mail-relay:\n    scale: 0\n' >"$evidence/no-relay.yaml"

export COMPOSE_PROGRESS=quiet
yaml_module=$YAML_MODULE
# new_shell [FILE...]: every value and array as the page sets them in a new
# shell, with FILE as a last Compose file. The checkouts here have no Node
# packages, so the YAML module stays the one of this run.
new_shell() {
  local file
  run_page shell
  YAML_MODULE=$yaml_module
  for file in "$@"; do compose+=(--file "$file"); done
  run=("${compose[@]}" run -T --rm)
}
# The environment file as the page of the old release writes it.
cat >"$REFERENCE_ENV" <<ENV
REFERENCE_CONFIG=$REFERENCE_CONFIG
REFERENCE_ARTIFACTS=$evidence/outside/old-programs
REFERENCE_SESSION_DIGEST=$REFERENCE_SESSION_DIGEST
REFERENCE_UID=$REFERENCE_UID
REFERENCE_GID=$REFERENCE_GID
REFERENCE_COMPACT_IMAGE=$old_image
REFERENCE_APP_PORT=$app_port
REFERENCE_ISSUER_PORT=$issuer_port
REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused
REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
ENV
must_fail 'has no line for WORK' "$evidence/shell-incomplete.log" run_page shell
# shellcheck disable=SC2034 # The page's block reads them.
PROJECT=$first_project REPO=$OLD_REPO WORK="$evidence/work" REFERENCE_CA="$evidence/ca"
run_page env-lines
cp "$REFERENCE_ENV" "$evidence/complete.env"
run_page env-lines
cmp "$evidence/complete.env" "$REFERENCE_ENV" || refuse 'The page added the lines twice.'
new_shell
run_page same-instance

# intake ARGS...: the machine client of this checkout, on the running instance.
intake() {
  "${run[@]}" --no-deps --entrypoint node --volume "$recipe/reviewed-notice/intake.mjs:/run/reference/intake.mjs:ro" \
    --volume "$recipe/tests/upgrade-intake.mjs:/run/reference/upgrade-intake.mjs:ro" \
    intake /run/reference/upgrade-intake.mjs "$@" </dev/null | tail -n 1
}
start_case() {
  intake start "$1" >"$evidence/run-$1.json"
  jq -e '.runId and .applicationId and .workflowRevision' "$evidence/run-$1.json" >/dev/null || refuse "Case $1 did not start."
}
# open_cases: the numbers of the page as one line.
open_cases() {
  run_page open-cases >"$evidence/open-cases.out"
  sed '/^}/q' "$evidence/open-cases.out" | jq -c .
}
people() { node "$recipe/tests/upgrade-people.mjs" "$1" "$REFERENCE_CONFIG" "$app_port" "$issuer_port" "${@:2}"; }
probes() { people probes "$(field m applicationId)" "${compose[@]:1}" >"$evidence/probes-$1.json"; }
same_probes() { diff -u "$evidence/probes-before.json" "$evidence/probes-$1.json" >&2 || refuse "People get other answers $2."; }
state() { python3 "$recipe/tests/upgrade_state.py" "$@"; }
record() { state record "$REFERENCE_CONFIG" "${compose[@]}" >"$evidence/state-$1.json"; }
keeps() { state compare "$evidence/state-$1.json" "$evidence/state-$2.json" "${@:3}" || refuse "The upgrade lost something: $1 to $2."; }
all_mails() {
  "${compose[@]}" exec -T mail-relay wget -q -O - http://127.0.0.1:8025/api/v1/messages </dev/null |
    jq -c '[.messages[].To[].Address] | sort'
}
gateway_answers() {
  [[ "$(curl --disable --silent --noproxy '*' --max-time 3 --cacert "$REFERENCE_CONFIG/trust/https-ca.pem" --output /dev/null \
    --write-out '%{http_code}' --header 'Host: 127.0.0.1:8443' --header 'Registry-Client: page' \
    "https://127.0.0.1:$app_port/casework/v1/review-tasks?queue=applications&accessProfile=staff")" == 401 ]]
}
images() {
  local -a ids
  mapfile -t ids < <("${compose[@]}" ps --quiet)
  docker inspect "${ids[@]}" | jq -S 'map({key: .Config.Labels["com.docker.compose.service"], value: .Image}) | from_entries'
}
serves_image() { [[ "$(images | jq -r .compact)" == "$1" ]]; }
notices_wait() {
  local case
  for case in "${waiting_notices[@]}"; do
    notice_waits "$case" || refuse "The notice of case $case does not wait in the queue: $(notice_state "$case")."
  done
}

back_up_other_project() {
  # shellcheck disable=SC2030 # Only the subshell of must_fail has the wrong name.
  PROJECT=$PROJECT-other
  run_page stopped-backup
}
# stop_and_back_up NAME: step 3 of the page. The backup of an old recipe without
# the replication line is the one of a stopped instance.
stop_and_back_up() {
  notices_wait
  must_fail 'Stopped: the compose array is not for the project' "$evidence/other-project-$1.log" back_up_other_project
  stopped_at=$(date +%s)
  run_page stop
  NEW_WORK="$evidence/new-work-$1"
  run_page breg-check >"$evidence/breg-check-stopped-$1.log" 2>&1
  same_breg_answer "$1" "$evidence/breg-check-stopped-$1.log"
  record "$1"
  if [[ "$backup_kind" == online ]]; then
    run_page backup >"$evidence/backup-$1.out"
    backup=$(sed -n 's/^Backup complete: //p' "$evidence/backup-$1.out")
    [[ -n "$backup" ]] || refuse 'The backup did not complete.'
  else
    backup="$BACKUPS/$PROJECT-stopped-$1"
    run_page stopped-backup
    "${compose[@]}" up --detach --wait postgres
  fi
  run_page dump >"$evidence/dump-$1.out"
  [[ "$(grep -c '^Dump complete: ' "$evidence/dump-$1.out")" == 4 ]] || refuse 'The page did not dump four databases.'
}
# breg_answer LOG: `yes` or `no`, as the plan in LOG says if the package applies without a person.
breg_answer() {
  local answer
  answer=$(sed -nE 's/^ *applies unattended +(yes|no)$/\1/p' "$1")
  [[ "$answer" == yes || "$answer" == no ]] || refuse "BReg gives no answer in $1."
  printf '%s\n' "$answer"
}
# The answer of step 2 for the `first` upgrade, with one changed line, and for the `second`, with none.
declare -A breg_says
# check_breg_answer NAME LOG: a changed project always needs a person. An unchanged service needs one only
# in an upgrade from a release before `unattended_from`.
check_breg_answer() {
  if [[ "$1" == first ]]; then
    [[ "${breg_says[first]}" == no ]] || refuse 'BReg does not ask for a person although the project has a changed line.'
    grep -qF 'breg.unattended.package-file-changed' "$2" || refuse 'BReg does not name the changed file.'
  elif [[ "${breg_says[$1]}" == no ]]; then
    [[ "$upgrade_tag" != "$unattended_from" && "$(printf '%s\n' "$upgrade_tag" "$unattended_from" | sort -V | head -n 1)" == "$upgrade_tag" ]] ||
      refuse "BReg asks for a person although the service is unchanged. Read the reasons in $2."
    printf 'BReg asks for a person for the unchanged service, in an upgrade from %s before %s.\n' "$upgrade_tag" "$unattended_from"
  fi
}
# same_breg_answer NAME LOG: nothing happened since step 2, so BReg answers the same again.
same_breg_answer() {
  local answer
  answer=$(breg_answer "$2")
  [[ "$answer" == "${breg_says[$1]}" ]] || refuse "BReg answered ${breg_says[$1]} in step 2, and $answer in $2."
}
# build_for NAME: the packages of step 1 and the question of step 2, from the projects that the instance has now.
build_for() {
  NEW_WORK="$evidence/new-work-$1"
  run_page schema-test
  run_page build >"$evidence/build-$1.log"
  run_page breg-check >"$evidence/breg-check-$1.log" 2>&1
  breg_says[$1]=$(breg_answer "$evidence/breg-check-$1.log")
  check_breg_answer "$1" "$evidence/breg-check-$1.log"
}
# apply_page: the block with the options of this script, so that the refusal of another product stops it first.
apply_page() {
  set -e
  run_page apply
}
# breg_state NAME: the active package, the rows and the journals of BReg.
breg_state() {
  record "$1"
  jq -S '{rows: (.rows | with_entries(select(.key | startswith("applications: ")))),
    audit: (.audit | with_entries(select(.key | startswith("breg/"))))}' "$evidence/state-$1.json"
  sql applications 'SELECT * FROM registry_internal.registry_state'
}
# reference_recorded: the last activation in the journal of bregctl is the new package, and holds the hash of the reference.
reference_recorded() {
  local journal="$REFERENCE_CONFIG/breg/audit/audit.bregctl.jsonl"
  jq -s -e --arg digest "$(jq -r .packageDigest "$NEW_WORK/breg-package.json")" '
    [.[] | select(.record.operationId == "breg.activation" and .phase == "response")] | last | .record |
    .outcome == "applied" and .packageDigest == $digest and (.operatorReference | type == "string")' "$journal" >/dev/null ||
    refuse 'The journal of BReg does not hold the reference of the operator.'
  ! grep -qF -- "$OPERATOR_REFERENCE" "$journal" || refuse 'The journal of BReg holds the reference as plain text.'
}
# apply_new_release NAME: steps 4 to 6 of the page, with the block for the answer of BReg.
apply_new_release() {
  NEW_WORK="$evidence/new-work-$1"
  run_page switch
  must_fail 'in this shell is not the one in' "$evidence/old-shell-$1.log" run_page stopped-backup
  new_shell
  # shellcheck disable=SC2153 # The page sets RECIPE.
  [[ "$RECIPE" == "$new_recipe" ]] || refuse 'The page did not switch to the new recipe.'
  run_page packages
  if [[ "$1" == first ]]; then
    # The new package in the place of the active one must be found, or the plan proves nothing.
    mv "$REFERENCE_CONFIG/breg/admin/package" "$evidence/active-package"
    cp -R "$REFERENCE_CONFIG/breg/admin/successor" "$REFERENCE_CONFIG/breg/admin/package"
    must_fail 'apply.package.active-mismatch' "$evidence/plan-uncorrected.log" "${run[@]}" breg-admin plan --posture production \
      --runtime-config /run/breg/runtime.yaml --package /run/breg/package
    rm -r -- "$REFERENCE_CONFIG/breg/admin/package"
    mv "$evidence/active-package" "$REFERENCE_CONFIG/breg/admin/package"
  fi
  run_page plan >"$evidence/plan-$1.log" 2>&1
  grep -q 'Planned a successor activation' "$evidence/plan-$1.log" || refuse 'BReg planned no successor.'
  same_breg_answer "$1" "$evidence/plan-$1.log"
  if [[ "${breg_says[$1]}" == yes ]]; then
    run_page apply >"$evidence/apply-$1.log" 2>&1
  else
    breg_state "asked-$1" >"$evidence/breg-asked-$1"
    must_fail 'this package does not apply unattended, and nothing was changed' "$evidence/refused-$1.log" apply_page
    breg_state "refused-$1" | diff -u "$evidence/breg-asked-$1" - >&2 || refuse 'The refused package changed something in BReg.'
    run_page apply-as-a-person >"$evidence/apply-$1.log" 2>&1
  fi
  reference_recorded
  run_page activate
  coordinator_namespace=${NEW_COORDINATOR_NAMESPACE:-$old_namespace}
  record "applied-$1"
}

old_namespace=$coordinator_namespace
waiting_notices=(m)

step "case M is approved and case R waits on $upgrade_tag"
await 90 'The old products do not serve.' ready
old_image_id=$(docker image inspect --format '{{.Id}}' "$old_image")
serves_image "$old_image_id" || refuse 'The old instance runs another image.'
people staff
"${compose[@]}" stop mail-relay
start_case m
start_case r
for case in m r; do await 90 "Case $case did not reach its review." at_step "$case" await-review; done
approve m
await 90 'Case M did not finish.' at_step m notice-accepted
await 30 'The notice of case M does not wait in the queue.' notice_waits m
probes before
images >"$evidence/images-before.json"
activation_before=$(ledger)

step 'steps 1 and 2 of the page, while the old release serves'
run_page tool
[[ "$(open_cases)" == '{"openCases":1,"officeWork":0,"unconfirmedMessages":0}' ]] || refuse 'The page does not count the one open case.'
grep -q "^$(field r runId) running await-review$" "$evidence/open-cases.out" || refuse 'The page does not name the open case.'
# An instance is older than the test tokens of its installation.
node "$recipe/tests/expire-schema-test.mjs" "$REFERENCE_CONFIG/breg/rehearsal"
breg_project="$REFERENCE_CONFIG/compact/workspace/reviewed-notice-service/breg/registry.yaml"
cp -p "$breg_project" "$evidence/registry.yaml"
printf '# One changed line.\n' >>"$breg_project"
build_for first
cp -p "$evidence/registry.yaml" "$breg_project"
build_for second
# The plan runs with the options of an operator's shell, and its exit code decides.
plan_code=0
(run_page coordinator-check) >"$evidence/coordinator-plan.log" 2>&1 || plan_code=$?
coordinator_layout=$(state coordinator-mode "$plan_code" "$evidence/coordinator-plan.log")
NEW_COORDINATOR_NAMESPACE=
if [[ "$coordinator_layout" == new-layout ]]; then
  step 'Coordinator needs a new namespace, so case R is finished first'
  # shellcheck disable=SC2034 # The page's block reads it.
  NEW_COORDINATOR_NAMESPACE=${old_namespace}_2
  approve r
  await 90 'Case R did not finish.' at_step r notice-accepted
  await 30 'The notice of case R does not wait in the queue.' notice_waits r
  waiting_notices=(m r)
  [[ "$(open_cases)" == '{"openCases":0,"officeWork":0,"unconfirmedMessages":0}' ]] || refuse 'The old Coordinator still has open cases.'
  # The page takes the time in whole seconds.
  sleep 2
  run_page retain-check >"$evidence/retain-check.out" 2>&1
  run_page retain >"$evidence/retain.out"
  grep -qx 'Erased: 2' "$evidence/retain.out" || refuse 'The page did not erase the two ended cases.'
  # shellcheck disable=SC2154 # The page sets `before`.
  [[ "$(operate retain --before "$before" --limit 100 --format json | jq .eligible)" == 0 ]] || refuse 'The page left ended cases.'
fi
await 10 'The old release stopped serving during the preparation.' ready
[[ "$activation_before" == "$(ledger)" ]] || refuse 'The preparation changed the active BReg package.'

if grep -Eq '^local +replication ' "$old_recipe/pg_hba.conf"; then backup_kind=online; else backup_kind=stopped; fi
step "stop, back up ($backup_kind) and apply the new release, without a start"
stop_and_back_up first
apply_new_release first
keeps first applied-first

step "go back to $upgrade_tag"
run_page retire
# shellcheck disable=SC2034 # The page's block reads it.
NEW_PROJECT=$second_project
run_page previous
new_shell "$evidence/no-relay.yaml"
[[ "$PROJECT" == "$second_project" && "$REPO" == "$OLD_REPO" ]] || refuse 'The page did not go back to the values of the old release.'
coordinator_namespace=$old_namespace
if [[ "$backup_kind" == online ]]; then
  compose+=(--file "$WORK/images.json")
  run_page check
  run_page put-back
  run_page previous
  new_shell "$evidence/no-relay.yaml"
  run_page adopt
  run_page start
  run_page open
else
  install -d -m 0700 "$REFERENCE_CONFIG"
  run_page stopped-restore
  run_page previous
  new_shell "$evidence/no-relay.yaml"
fi
await 90 'The old products do not serve after the way back.' ready
serves_image "$old_image_id" || refuse 'The way back started another image.'
[[ -z "$("${compose[@]}" ps --quiet mail-relay)" ]] || refuse 'The relay runs during the way back.'
[[ "$activation_before" == "$(ledger)" ]] || refuse 'The way back has another active BReg package.'
record back
keeps first back
notices_wait
at_step m notice-accepted || refuse 'Case M is not where it was.'
if [[ "$coordinator_layout" == new-layout ]]; then at_step r notice-accepted; else at_step r await-review; fi ||
  refuse 'Case R is not where it was.'
probes back
same_probes back 'after the way back'

step 'upgrade again, from step 3 of the page'
stop_and_back_up second
apply_new_release second
keeps second applied-second
run_page stage
run_page serve >"$evidence/serve.log"
await 90 'The new release does not answer.' gateway_answers
await 90 'The new products do not serve.' ready
downtime=$(($(date +%s) - stopped_at))
serves_image "$new_image" || refuse 'The new instance runs another image.'
images >"$evidence/images-after.json"
probes after
same_probes after 'after the upgrade'

step 'send each notice once'
if [[ "$coordinator_layout" == same-layout ]]; then
  at_step r await-review || refuse 'Case R did not continue.'
  approve r
  await 90 'Case R did not finish on the new release.' at_step r notice-accepted
fi
# The wait of case R ends after the upgrade, or no case waited at all.
ended_waits=$([[ "$coordinator_layout" == same-layout ]] && printf 1 || printf 0)
# Do not wait for the next attempt, which can be minutes away.
sql notice_messaging "UPDATE messaging_dispatch_jobs SET next_attempt_at = now() WHERE state = 'pending'" >/dev/null
for case in m r; do await 180 "The notice of case $case did not leave." has_mails "$case" 1; done
if [[ "$coordinator_layout" == same-layout ]]; then
  # In a new namespace a repeated start opens a second case, so the page forbids it.
  for case in m r; do
    [[ "$(intake start "$case" "$(field "$case" workflowRevision)" | jq -r .runId)" == "$(field "$case" runId)" ]] ||
      refuse "The repeated start of case $case opened another run."
  done
fi
start_case n
await 90 'The new case did not reach its review.' at_step n await-review
approve n
await 90 'The new case did not finish.' at_step n notice-accepted
await 90 'The notice of the new case did not leave.' has_mails n 1
[[ "$(all_mails)" == '["m@example.invalid","n@example.invalid","r@example.invalid"]' ]] || refuse 'The relay holds other notices.'
record after
keeps second after --written --ended-waits "$ended_waits"

step 'let every certificate end, renew them and file one more case'
[[ "$(run_page certificate-dates | grep -c '^Renew now: ')" == 5 ]] || refuse 'The page does not warn about certificates that end in two days.'
owners() { sudo find "$REFERENCE_CONFIG" -type f ! -path '*/audit/*' -printf '%P %U:%G %m\n' | sort; }
owners >"$evidence/owners-before"
bash "$recipe/tests/end-certificates.sh" "$REFERENCE_CONFIG" "$REFERENCE_CA" "$PROJECT"
"${compose[@]}" restart postgres edge
certificate_ended() {
  local answer
  answer=$(curl --silent --show-error --cacert "$REFERENCE_CA/reference-ca.pem" --output /dev/null \
    "https://$("${compose[@]}" port edge 8080)/" 2>&1)
  [[ "$answer" == *'certificate has expired'* ]]
}
await 60 'The gateway does not show an ended certificate.' certificate_ended
run_page renew-certificates >"$evidence/renew.out" 2>"$evidence/renew.log"
grep -q '^Certificates renewed until ' "$evidence/renew.out" || refuse 'The page did not finish the renewal.'
owners | diff "$evidence/owners-before" - >&2 || refuse 'The renewal changed an owner, a mode or the list of the files.'
run_page certificate-dates >"$evidence/certificate-dates.out"
[[ "$(grep -c '^Renew now: ' "$evidence/certificate-dates.out")" == 0 ]] || refuse 'A certificate still ends soon.'
# The renewal does not touch the issuer's signing certificates. The last case shows that everybody still signs in.
[[ "$(run_page issuer-dates | grep -c '^Ends within 90 days')" == 2 ]] || refuse 'The page does not warn about the ended certificates of the issuer.'
await 90 'The products do not serve with the new certificates.' ready
await 90 'The gateway does not answer with the new certificate.' gateway_answers
probes renewed
same_probes renewed 'after the renewal'
start_case c
await 90 'The case after the renewal did not reach its review.' at_step c await-review
approve c
await 90 'The notice after the renewal did not leave.' has_mails c 1

digests() { (cd "$1" && sha256sum -- *) | jq -Rn '[inputs | capture("^(?<value>[0-9a-f]{64})  (?<key>.+)$")] | from_entries'; }
# shellcheck disable=SC2154 # The runner of the old release sets proof, breg_digest and coordinator_digest.
jq -n --arg tag "$upgrade_tag" --arg old_commit "$old_commit" --arg new_commit "$new_commit" --arg programs_commit "$programs_commit" --argjson new_changes "$new_changes" \
  --arg new_version "$new_version" --arg old_image "$old_image" --arg new_image "$new_image" \
  --argjson old_programs "$(digests "$old_programs")" --argjson new_programs "$(digests "$new_programs")" \
  --slurpfile old_images "$evidence/images-before.json" --slurpfile new_images "$evidence/images-after.json" \
  --arg old_breg "$breg_digest" --arg new_breg "$(jq -r .packageDigest "$NEW_WORK/breg-package.json")" \
  --arg old_workflow "$coordinator_digest" --arg new_workflow "$(jq -r .packageDigest "$NEW_WORK/coordinator-package.json")" \
  --arg layout "$coordinator_layout" --arg unattended "${breg_says[second]}" --arg backup "$backup_kind" --argjson downtime "$downtime" \
  --arg applies 'BReg applies the package of the unchanged service without a person.' \
  --slurpfile probes "$evidence/probes-after.json" '{
    from: {release: $tag, commit: $old_commit, compactImage: $old_image, images: $old_images[0], programs: $old_programs,
      packages: {breg: $old_breg, coordinator: $old_workflow}},
    to: {version: $new_version, programsCommit: (if $programs_commit == "" then null else $programs_commit end),
      recipeCommit: $new_commit, uncommittedFiles: $new_changes, compactImage: $new_image, images: $new_images[0],
      programs: $new_programs, packages: {breg: $new_breg, coordinator: $new_workflow}},
    coordinator: (if $layout == "new-layout" then "drained" else "continued" end),
    unchangedService: (if $unattended == "yes" then "applied without a person" else "applied by a person" end),
    backup: $backup, downtimeSeconds: $downtime, probes: $probes[0],
    shows: (["Every step is a command block of the page.",
      "The BReg package is built although the test tokens of the installation have ended.",
      "The page counts and names the open case on the old release.",
      "BReg refuses the package of a changed project without a person and changes nothing. The block for a person applies it.",
      "The audit journal of BReg holds a hash of the reference of the operator.",
      "The values of the instance come from its environment file alone, also after the way back.",
      "The certificates are renewed after they and their CA ended, and the instance takes one more case.",
      "People and machine clients sign in although the two signing certificates of the issuer have ended.",
      "The old release serves again from the backup after the new packages were applied.",
      "Notices that waited in the queue leave once, after the upgrade.",
      "No table of the four products lost rows, and no audit journal lost entries.",
      "People and callers without a sign-in get the same answers before and after.",
      "The upgrade needs no new PostgreSQL role."]
      + (if $unattended == "yes" then [$applies] else [] end)),
    doesNotShow: (["Whether something is sent twice after a restore when mail went out after the backup. The relay stayed stopped until the last start.",
      "A way back after the new release has served.",
      "The downtime with real data, or with a person who reads each plan.",
      "The commit of the new programs and image. programsCommit is what the caller gave, or null.",
      "The signature of the old programs and image. release/scripts/rehearse-upgrade.py checks it before this run.",
      "Separate containers, a changed register model, record timers, hooks, calendars and other mail services.",
      "The block that creates a missing PostgreSQL role.",
      "An open event of a hook that can answer with a change, and the start of the old release in step 3 that lets it end."]
      + (if $unattended == "yes" then [] else [$applies + " BReg asked for a person in this upgrade."] end)
      + (if $layout == "new-layout" then ["An open case that continues over the upgrade. This Coordinator needs a new namespace, so every case was finished first."] else [] end))
  }' >"$proof"
step "passed: $upgrade_tag to $new_commit, $downtime seconds without service, coordinator $coordinator_layout, unattended BReg ${breg_says[second]}"
