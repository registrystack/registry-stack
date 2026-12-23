#!/usr/bin/env bash
# Check the reviewed-notice README's backup and restore commands on a running
# host after its journey: back up a stopped instance, destroy it and its outside
# inputs, restore it, and compare the issuer's keys, BReg's activation ledger
# and the journey's run. Then file one application on the restored instance.
# On a key difference it names the key IDs and fields that differ, never key
# material.
#
#   backup-restore.sh PROJECT REFERENCE_CONFIG SCRATCH ISSUER_PORT docker compose ARGS...
#
# REFERENCE_ARTIFACTS names the executables, as for the runner.
set -euo pipefail

refuse() {
  printf 'Backup and restore check refused. %s\n' "$1" >&2
  exit 1
}

PROJECT=$1 REFERENCE_CONFIG=$2 scratch=$3 issuer_port=$4
shift 4
compose=("$@")
recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ "${REFERENCE_ARTIFACTS:-}" == /* ]] || refuse 'Export REFERENCE_ARTIFACTS as an absolute path.'
ubuntu=ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
evidence="$scratch/backup-restore"
install -d -m 0700 "$evidence"

# On Linux the private inputs belong to the services' users, so the operator
# archives and restores them as root, as the README does. OrbStack ignores host
# ownership.
as_root_tar() {
  if [[ "$(uname -s)" == Linux ]]; then sudo -n tar "$@"; else tar "$@"; fi
}
as_root() {
  if [[ "$(uname -s)" == Linux ]]; then sudo -n "$@"; else "$@"; fi
}
# Each input that is a link, with the digest of the contents the instance
# reads through it.
linked_inputs() {
  local path
  while IFS= read -r -d '' path; do
    printf '%s %s\n' "${path#"$REFERENCE_CONFIG"/}" "$(as_root cat "$path" | sha256sum | cut -d' ' -f1)"
  done < <(as_root find "$REFERENCE_CONFIG" -path "$REFERENCE_CONFIG/relay" -prune -o -type l -print0 | sort -z)
}

# The digest of each file under an outside input, read through any link.
outside_digests() {
  local path
  while IFS= read -r -d '' path; do
    printf '%s %s\n' "${path#"$outside"/}" "$(as_root cat "$path" | sha256sum | cut -d' ' -f1)"
  done < <(as_root find -L "$REFERENCE_ARTIFACTS" "$REFERENCE_ENV" -type f -print0 | sort -z)
}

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

run_id=$(jq -er '.runId' "$scratch/journey.json")
jwks "$evidence/jwks-before.json"
before_ledger=$(ledger)
before_run=$(run_state "$run_id")
before_links=$(linked_inputs)

# The outside inputs as a host keeps them: REFERENCE_ARTIFACTS links to a
# release directory, beside the Compose environment file. The restored instance
# serves the executables the restore puts back at this path.
outside="$scratch/outside"
install -d -m 0700 "$outside/releases/current"
for path in "$REFERENCE_ARTIFACTS"/*; do
  if [[ -f "$path" && -x "$path" ]]; then cp -p -- "$path" "$outside/releases/current/"; fi
done
ln -s releases/current "$outside/artifacts"
export REFERENCE_ARTIFACTS="$outside/artifacts"
REFERENCE_ENV="$outside/reference.env"
install -m 0600 /dev/null "$REFERENCE_ENV"
cat >"$REFERENCE_ENV" <<EOF
REFERENCE_CONFIG=$REFERENCE_CONFIG
REFERENCE_ARTIFACTS=$REFERENCE_ARTIFACTS
REFERENCE_SESSION_DIGEST=${REFERENCE_SESSION_DIGEST:?}
REFERENCE_UID=${REFERENCE_UID:?}
REFERENCE_GID=${REFERENCE_GID:?}
REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused
REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
EOF
before_outside=$(outside_digests)
[[ "$before_outside" == *'artifacts/registry-session '* ]] || refuse 'The outside inputs hold no executables.'

# The README's backup, from a stopped instance.
backup="$scratch/backup"
install -d -m 0700 "$backup"
"${compose[@]}" stop
for volume in postgres-data issuer-certs issuer-secrets; do
  docker run --rm --network none --volume "${PROJECT}_${volume}:/from:ro" --volume "$backup:/to" \
    "$ubuntu" tar -C /from -cpzf "/to/$volume.tgz" .
done
as_root_tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --exclude "./products-relay/*" --exclude "./functions/*" --exclude "./doors/*/*" --dereference --numeric-owner -cpzf "$backup/reference-config.tgz" .
as_root_tar -C / --dereference --numeric-owner -cpzf "$backup/outside-inputs.tgz" "${REFERENCE_ARTIFACTS#/}" "${REFERENCE_ENV#/}"
as_root chmod 0600 "$backup"/{postgres-data,issuer-certs,issuer-secrets,reference-config,outside-inputs}.tgz

# Destroy the instance as the README removes it, locally built images included,
# and keep the replaced configuration aside.
if [[ ${REFERENCE_SERVICE_RUNTIME_IMAGE+x} || ${REFERENCE_COMPACT_IMAGE+x} ]]; then
  # The shared image belongs to the operator and must survive the restore.
  "${compose[@]}" --profile setup down --volumes --remove-orphans
else
  "${compose[@]}" --profile setup down --volumes --remove-orphans --rmi local
fi
[[ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]] ||
  refuse 'The project volumes survived teardown.'
mv "$REFERENCE_CONFIG" "$scratch/replaced-config"
install -d -m 0700 "$REFERENCE_CONFIG"
# A new host has neither the outside inputs nor the link's release directory.
mv "$outside" "$scratch/replaced-outside"

# The README's restore, into parents that do not exist yet.
for dir in "${REFERENCE_ARTIFACTS%/*}" "${REFERENCE_ENV%/*}"; do
  [[ -d "$dir" ]] || as_root install -d -m 0700 -o "${REFERENCE_UID:-1000}" -g "${REFERENCE_GID:-1000}" "$dir"
done
as_root_tar -C / --numeric-owner -xpzf "$backup/outside-inputs.tgz"
if as_root test -L "$REFERENCE_ARTIFACTS" || ! as_root test -d "$REFERENCE_ARTIFACTS"; then
  refuse 'The backup kept REFERENCE_ARTIFACTS as a link, not its contents.'
fi
[[ "$before_outside" == "$(outside_digests)" ]] || refuse 'The restored outside inputs differ from what the instance read.'
# The operator, not root, reads the environment file and runs the executables.
[[ -O "$outside" && -r "$REFERENCE_ENV" && -x "$REFERENCE_ARTIFACTS/bregctl" ]] ||
  refuse 'The operator cannot read the restored outside inputs without root.'
as_root_tar -C "$REFERENCE_CONFIG" --numeric-owner -xpzf "$backup/reference-config.tgz"
# A linked input comes back as a file holding what the link pointed at.
while read -r path digest; do
  [[ -n "$path" ]] || continue
  if as_root test -L "$REFERENCE_CONFIG/$path" || ! as_root test -f "$REFERENCE_CONFIG/$path"; then
    refuse "The backup kept $path as a link, not its contents."
  fi
  [[ "$(as_root cat "$REFERENCE_CONFIG/$path" | sha256sum | cut -d' ' -f1)" == "$digest" ]] ||
    refuse "The restored $path differs from what the instance read."
done <<<"$before_links"
[[ -n "$before_links" ]] || refuse 'The instance had no linked input to check.'
"${compose[@]}" create
for volume in postgres-data issuer-certs issuer-secrets; do
  docker run --rm --network none --volume "${PROJECT}_${volume}:/to" --volume "$backup:/from:ro" \
    "$ubuntu" tar -C /to -xpzf "/from/$volume.tgz"
done
"${compose[@]}" up --detach --wait --no-build

jwks "$evidence/jwks-after.json"
node "$recipe/tests/jwks-diff.mjs" "$evidence/jwks-before.json" "$evidence/jwks-after.json" ||
  refuse 'The issuer keys changed across the restore.'
[[ "$before_ledger" == "$(ledger)" ]] || refuse 'The BReg activation ledger changed across the restore.'
[[ "$before_run" == "$(run_state "$run_id")" ]] || refuse 'The journey run changed across the restore.'
started=$("${compose[@]}" run -T --rm --no-deps intake start 'Restored Example' restored@example.invalid 300 | tail -1)
jq -e '.runId and .applicationId' <<<"$started" >/dev/null || refuse 'The restored instance did not file an application.'
printf 'Backup and restore kept the issuer keys, the BReg ledger and run %s.\n' "$before_run" >&2
