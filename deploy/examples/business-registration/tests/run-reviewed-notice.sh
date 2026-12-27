#!/usr/bin/env bash
# Run the reviewed-notice workflow on a disposable reference host in
# production posture and drive its journey end to end. Every Registry Stack
# tool runs as a Linux executable in a container, so the host needs only
# Docker with Compose, Node.js 24, OpenSSL and jq.
#
#   run-reviewed-notice.sh ARTIFACTS YAML_MODULE RECEIPT
#   run-reviewed-notice.sh --candidate STAGE RECEIPT [--with-deps]
#
# ARTIFACTS holds rstack, breg, bregctl, casework, caseworkctl, coordinator,
# coordinatorctl, messaging, messagingctl and registry-session for the
# container architecture. With --candidate, STAGE is the directory
# candidate_host_inputs.py verify wrote for the workflow profile; the products
# then serve from their verified candidate images. --with-deps is accepted for
# the shared candidate smoke entry point; this proof drives no browser.
#
# REFERENCE_SERVICE_RUNTIME_IMAGE serves each product from the common service
# image, REFERENCE_COMPACT_IMAGE serves them all from one shared process.
#
# After the journey the runner stops, backs up, destroys and restores the
# instance. With the compact image it then also backs up without a stop and runs
# the restore drill. REFERENCE_RECOVERY=stopped or REFERENCE_RECOVERY=online
# runs only the first or the second of the two. online-held and online-released
# run one part of that drill each, so that CI can run all three at once.
set -euo pipefail

refuse() {
  printf 'Reviewed-notice host proof refused. %s\n' "$1" >&2
  exit 1
}

phase() {
  printf 'Reviewed-notice phase: %s\n' "$1" >&2
}

candidate=false
if [[ ${REFERENCE_SERVICE_RUNTIME_ROLLBACK+x} ]]; then
  [[ "$REFERENCE_SERVICE_RUNTIME_ROLLBACK" == 1 && -n ${REFERENCE_SERVICE_RUNTIME_IMAGE:-} && ${1:-} != --candidate ]] ||
    refuse 'Use rollback only with REFERENCE_SERVICE_RUNTIME_ROLLBACK=1 and a verified local service runtime image.'
fi
if [[ ${REFERENCE_COMPACT_ROLLBACK+x} ]]; then
  [[ "$REFERENCE_COMPACT_ROLLBACK" == 1 && -n ${REFERENCE_COMPACT_IMAGE:-} && ${1:-} != --candidate ]] ||
    refuse 'Use rollback only with REFERENCE_COMPACT_ROLLBACK=1 and a verified local compact image.'
fi
[[ ! ${REFERENCE_SERVICE_RUNTIME_IMAGE+x} || ! ${REFERENCE_COMPACT_IMAGE+x} ]] ||
  refuse 'Set either the service runtime image or the compact image.'
recovery=both
if [[ ${REFERENCE_RECOVERY+x} ]]; then
  recovery=$REFERENCE_RECOVERY
  [[ "$recovery" =~ ^(stopped|online|online-held|online-released)$ && -n ${REFERENCE_COMPACT_IMAGE:-} && "$(uname -s)" == Linux ]] ||
    refuse 'Set REFERENCE_RECOVERY to stopped, online, online-held or online-released, only with a verified local compact image on Linux.'
fi
if [[ ${1:-} == --candidate ]]; then
  [[ ! ${REFERENCE_SERVICE_RUNTIME_IMAGE+x} && ! ${REFERENCE_COMPACT_IMAGE+x} ]] ||
    refuse 'Use the service runtime or compact image only for the local workflow proof.'
  candidate=true
  [[ $# == 3 || ($# == 4 && $4 == --with-deps) ]] ||
    refuse 'Pass the stage and receipt paths, followed by optional --with-deps.'
  stage=$2
  receipt=$3
  [[ "$stage" == /* ]] || refuse 'Pass an absolute stage path.'
  [[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || refuse 'Use a Linux amd64 host.'
  binding="$stage/inputs.json"
  [[ "$(jq -er .profile "$binding")" == workflow ]] || refuse 'The stage is not for the workflow profile.'
  export REFERENCE_ARTIFACTS="$stage"
  unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
else
  [[ $# == 3 ]] || refuse 'Pass the artifact directory, the YAML module and a receipt path.'
  export REFERENCE_ARTIFACTS=$1
  yaml=$2
  receipt=$3
  [[ "$yaml" == /* ]] || refuse 'Pass an absolute YAML module path.'
fi
[[ "$REFERENCE_ARTIFACTS" == /* && "$receipt" == /* && ! -e "$receipt" && ! -L "$receipt" ]] ||
  refuse 'Use an absolute input directory and a new absolute receipt path.'
[[ "$(node --version)" == v24.* ]] || refuse 'Use Node.js 24.'

runtime_id=
if [[ ${REFERENCE_SERVICE_RUNTIME_IMAGE+x} || ${REFERENCE_COMPACT_IMAGE+x} ]]; then
  ref=${REFERENCE_COMPACT_IMAGE-${REFERENCE_SERVICE_RUNTIME_IMAGE-}}
  shared='service runtime'
  if [[ ${REFERENCE_COMPACT_IMAGE+x} ]]; then shared=compact; fi
  [[ "$ref" =~ ^([a-z0-9][a-z0-9._:/-]*@)?sha256:[0-9a-f]{64}$ ]] ||
    refuse "Set the $shared image to a full local image ID or repository digest."
  runtime_id=$(docker image inspect "$ref" 2>/dev/null | jq -er --arg ref "$ref" '
    select(length == 1) | .[0] | select(.Os == "linux" and (.Id | test("^sha256:[0-9a-f]{64}$"))) |
    select(.Id == $ref or ((.RepoDigests // []) | index($ref))) | .Id') ||
    refuse "The $shared image does not match a local Linux image."
fi
binaries=(rstack bregctl caseworkctl coordinatorctl messagingctl registry-session)
if [[ ! "$runtime_id" || ${REFERENCE_SERVICE_RUNTIME_ROLLBACK:-} == 1 || ${REFERENCE_COMPACT_ROLLBACK:-} == 1 ]]; then
  binaries+=(breg casework coordinator messaging)
fi
for bin in "${binaries[@]}"; do
  [[ -x "$REFERENCE_ARTIFACTS/$bin" ]] || refuse "Missing executable $bin."
done

recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
repo=$(cd -- "$recipe/../../.." && pwd -P)
service="$repo/products/coordinator/examples/reviewed-notice-service"
workflow_project="$repo/products/coordinator/examples/reviewed-notice"
native_image=ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
export REFERENCE_UID REFERENCE_GID
REFERENCE_UID=$(id -u)
REFERENCE_GID=$(id -g)
[[ "$REFERENCE_UID" != 0 ]] || refuse 'Run as a nonroot operator.'
export REFERENCE_APP_PORT=${REFERENCE_APP_PORT:-8443}
export REFERENCE_ISSUER_PORT=${REFERENCE_ISSUER_PORT:-9443}
umask 077

# The image the candidate names, only when its digest, platform and OCI
# provenance match the sealed release.
image_id() {
  local name=$1 ref=$2
  [[ "$ref" =~ ^ghcr\.io/registrystack/${name}-candidate@sha256:[a-f0-9]{64}$ &&
    "${ref##*@sha256:}" != "$(printf '%064d' 0)" ]] ||
    refuse "Expected a real private digest for $name."
  docker image inspect "$ref" |
    jq -er --arg ref "$ref" --arg source "$source" --arg version "$version" '
      .[0] | select(.Os == "linux" and .Architecture == "amd64" and
       (.RepoDigests | index($ref))) |
      .Config.Labels as $labels |
      select($labels["org.opencontainers.image.source"] == "https://github.com/registrystack/registry-stack" and
             $labels["org.opencontainers.image.revision"] == $source and
             $labels["org.opencontainers.image.version"] == $version) | .Id'
}

images=(breg registry-session casework coordinator messaging)
if "$candidate"; then
  version=$(jq -er '.release.version' "$binding")
  source=$(jq -er '.release.source_sha' "$binding")
  for name in "${binaries[@]}"; do
    sha=$(jq -er --arg name "$name" '.assets[$name].sha256 | select(test("^[a-f0-9]{64}$"))' "$binding")
    printf '%s  %s\n' "$sha" "$REFERENCE_ARTIFACTS/$name" | sha256sum --check --strict --quiet
  done
  for name in "${images[@]}"; do
    ref=$(jq -er --arg name "$name" '.images[$name]' "$binding")
    image_id "$name" "$ref" >/dev/null ||
      refuse "The local $name image differs from the candidate digest, platform, or OCI provenance."
    case "$name" in
      breg) export CANDIDATE_BREG_IMAGE="$ref" ;;
      registry-session) export CANDIDATE_SESSION_IMAGE="$ref" ;;
      casework) export CANDIDATE_CASEWORK_IMAGE="$ref" ;;
      coordinator) export CANDIDATE_COORDINATOR_IMAGE="$ref" ;;
      messaging) export CANDIDATE_MESSAGING_IMAGE="$ref" ;;
    esac
  done
  export REFERENCE_SESSION_DIGEST=${CANDIDATE_SESSION_IMAGE##*@}
else
  # The local overlay runs the staged Session executable.
  export REFERENCE_SESSION_DIGEST=sha256:0000000000000000000000000000000000000000000000000000000000000000
fi

scratch_parent=${TMPDIR:-/tmp}
scratch=$(mktemp -d "${scratch_parent%/}/reviewed-notice.XXXXXX")
scratch=$(cd -- "$scratch" && pwd -P)
project=reviewed-notice-$(openssl rand -hex 6)
export REFERENCE_CONFIG="$scratch/input"
# Compose interpolates the base file before the overlay drops its function
# host, so its business inputs carry placeholders that nothing reads.
export REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
unset COMPOSE_PROFILES
if "$candidate"; then
  export REFERENCE_HOST=/nonexistent/unused CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"
  compose_files=("$recipe/compose.yaml" "$repo/release/scripts/candidate-host.compose.yaml"
    "$recipe/casework/compose.yaml" "$repo/release/scripts/candidate-host-casework.compose.yaml"
    "$recipe/reviewed-notice/compose.yaml" "$repo/release/scripts/candidate-host-workflow.compose.yaml")
else
  compose_files=("$recipe/compose.yaml" "$recipe/compose.local.yaml"
    "$recipe/casework/compose.yaml" "$recipe/reviewed-notice/compose.yaml")
fi
# Host-environment overrides only, such as explicit network subnets.
if [[ -n "${REFERENCE_EXTRA_COMPOSE_FILE:-}" ]]; then compose_files+=("$REFERENCE_EXTRA_COMPOSE_FILE"); fi
if [[ ${REFERENCE_SERVICE_RUNTIME_IMAGE+x} ]]; then
  compose_files+=("$recipe/reviewed-notice/compose.service-runtime.yaml")
elif [[ ${REFERENCE_COMPACT_IMAGE+x} ]]; then
  compose_files+=("$recipe/reviewed-notice/compose.compact.yaml")
fi
compose=(docker compose --progress quiet --env-file /dev/null --project-name "$project")
for path in "${compose_files[@]}"; do compose+=(--file "$path"); done
run=("${compose[@]}" run -T --rm)
down=("${compose[@]}" --profile setup down --volumes --remove-orphans)
if "$candidate"; then run+=(--pull never); fi

# One Registry Stack tool, run offline as this user with only the scratch
# directory writable and the source tree readable.
tool() {
  docker run --rm --network none --user "$REFERENCE_UID:$REFERENCE_GID" --read-only --tmpfs /tmp \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --env HOME=/tmp --env RSTACK_BREGCTL_BIN=/opt/native/bregctl --env RSTACK_CASEWORKCTL_BIN=/opt/native/caseworkctl \
    --env RSTACK_COORDINATORCTL_BIN=/opt/native/coordinatorctl --env RSTACK_MESSAGINGCTL_BIN=/opt/native/messagingctl \
    --volume "$REFERENCE_ARTIFACTS:/opt/native:ro" --volume "$scratch:$scratch" --volume "$repo:$repo:ro" \
    --workdir "$scratch" "$native_image" "$@"
}

# OrbStack presents bind mounts as owned by the reading user, so ownership
# changes are needed only on a Linux host.
own() {
  local owner=$1
  shift
  if [[ "$(uname -s)" == Linux ]]; then
    sudo -n chown -R "$owner" "$@"
    sudo -n chmod -R u=rwX,go= "$@"
  fi
}

proof="$scratch/journey-receipt.json"
pulls=
cleanup() {
  local status=$? containers volumes networks name
  trap - EXIT
  phase 'tear down Compose project'
  if [[ -n "$pulls" ]]; then wait "$pulls" || true; fi
  if ((status != 0)); then
    if [[ -s "$scratch/compose.log" ]]; then tail -c 2000 "$scratch/compose.log" >&2; fi
    "${compose[@]}" logs --no-color --timestamps --tail 200 >"$scratch/failure-services.log" 2>&1 ||
      printf 'Could not keep the service logs of the failed run.\n' >&2
  fi
  "${down[@]}" >"$scratch/down.log" 2>&1 || status=1
  # The restore drill runs a second project and removes it itself.
  for name in "$project" "$project-drill"; do
    if ! containers=$(docker ps -aq --filter "label=com.docker.compose.project=$name") ||
      ! volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$name") ||
      ! networks=$(docker network ls -q --filter "label=com.docker.compose.project=$name"); then
      printf 'Could not verify teardown of Compose project %s.\n' "$name" >&2
      status=1
    elif [[ -n "$containers$volumes$networks" ]]; then
      printf 'Compose project %s still has resources.\n' "$name" >&2
      status=1
    fi
  done
  if ((status == 0)); then
    (set -C && cat "$proof" >"$receipt") || status=1
  fi
  if ((status == 0)); then
    if [[ "$(uname -s)" == Linux ]]; then
      sudo -n chown -R --no-dereference "$REFERENCE_UID:$REFERENCE_GID" "$scratch" || status=1
    fi
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$scratch" || status=1
  fi
  if ((status == 0)); then
    phase 'complete'
  else
    printf 'Reviewed-notice host proof failed. Inspect private inputs and logs in %s if retained.\n' "$scratch" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'Reviewed-notice project %s, scratch directory %s\n' "$project" "$scratch" >&2
started=$SECONDS

if ! "$candidate"; then
  # The support images arrive side by side while the inputs are made. A command
  # that needs one earlier pulls it itself, so a refused pull changes nothing.
  "${compose[@]}" --profile setup config --images 2>/dev/null | grep '@sha256:[a-f0-9]\{64\}$' | sort -u |
    xargs -P 4 -n 1 docker pull --quiet >"$scratch/pull.log" 2>&1 &
  pulls=$!
fi

if "$candidate"; then
  yaml_root="$scratch/yaml"
  install -d "$yaml_root"
  cp "$repo/clients/typescript/"{package.json,package-lock.json} "$yaml_root/"
  npm --prefix "$yaml_root" ci --ignore-scripts --no-audit --no-fund >"$scratch/npm.log"
  yaml="$yaml_root/node_modules/yaml/dist/index.js"
  # Every product serves from its verified candidate image; the rendered model
  # may add only public, digest-pinned support images.
  model=$("${compose[@]}" --profile setup config --format json)
  jq -e --arg breg "$CANDIDATE_BREG_IMAGE" --arg session "$CANDIDATE_SESSION_IMAGE" \
    --arg casework "$CANDIDATE_CASEWORK_IMAGE" --arg coordinator "$CANDIDATE_COORDINATOR_IMAGE" \
    --arg messaging "$CANDIDATE_MESSAGING_IMAGE" '
    .services.session.image == $session and
    .services.breg.image == $breg and .services["breg-admin"].image == $breg and
    .services.casework.image == $casework and .services["casework-admin"].image == $casework and
    .services.coordinator.image == $coordinator and .services["coordinator-admin"].image == $coordinator and
    .services.messaging.image == $messaging and .services["messaging-admin"].image == $messaging and
    ([.services[] | has("build") | not] | all) and
    ([.services[].image | test("@sha256:[a-f0-9]{64}$")] | all)' <<<"$model" >/dev/null ||
    refuse 'The rendered model does not serve every product from its verified candidate image.'
  while IFS= read -r image; do
    docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet --platform linux/amd64 "$image" >/dev/null
  done < <(jq -er '.services[].image' <<<"$model" | sort -u)
fi

phase 'issue disposable TLS material'
install -d "$REFERENCE_CONFIG"/{app-tls,issuer-tls,postgres/schema,trust}
ca="$scratch/reference-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=Reviewed notice smoke CA' \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$ca.key" -out "$ca.pem" 2>"$scratch/tls.log"
issue() {
  local directory=$1 name=$2 san=$3
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" -keyout "$directory/$name.key" \
    -out "$scratch/$name.csr" 2>>"$scratch/tls.log"
  openssl x509 -req -in "$scratch/$name.csr" -CA "$ca.pem" -CAkey "$ca.key" -days 2 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' "$san") \
    -out "$directory/$name.crt" 2>>"$scratch/tls.log"
}
issue "$REFERENCE_CONFIG/app-tls" app IP:127.0.0.1
issue "$REFERENCE_CONFIG/issuer-tls" issuer DNS:identity.reference.test
issue "$REFERENCE_CONFIG/postgres" server DNS:postgres
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/https-ca.pem"
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/postgres-ca.pem"
chmod 0755 "$REFERENCE_CONFIG/trust"

phase 'stage private inputs'
node "$recipe/reviewed-notice/prepare-inputs.mjs" "$REFERENCE_CONFIG" "$yaml" "$service"
install -d "$REFERENCE_CONFIG"/{gateway,gateway-checked,session/audit} \
  "$REFERENCE_CONFIG"/{breg,casework,coordinator,messaging}/audit
mkdir -p "$REFERENCE_CONFIG"/{relay,products-relay,functions,doors/functions}

phase 'package the service projects'
projects="$scratch/projects"
install -d "$projects"
cp -R "$service/casework" "$projects/casework"
cp -R "$workflow_project" "$projects/reviewed-notice"
tool /opt/native/messagingctl package "$service/messaging" --output "$REFERENCE_CONFIG/messaging/admin/package" >"$scratch/messaging-package.log"
# Identity generation reads the workflow package before the review policy is
# bound, so it reads a draft package that never serves.
tool /opt/native/coordinatorctl --format json package "$workflow_project" \
  --output "$scratch/coordinator-draft-package" >"$scratch/coordinator-draft-package.json"

phase 'extract issuer schemas and start PostgreSQL'
for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  "${run[@]}" --no-deps --entrypoint cat thunderid-setup "dbscripts/${schema#*:}/postgres.sql" \
    >"$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql" 2>>"$scratch/compose.log"
done
own 999:999 "$REFERENCE_CONFIG/postgres"
"${compose[@]}" up --detach --wait postgres 2>>"$scratch/compose.log"

phase 'test and package the BReg project'
install -d "$scratch/rehearsal" "$REFERENCE_CONFIG/breg/rehearsal/package"
rehearse() (
  local -a command=("${run[@]}")
  if "$candidate"; then
    export CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/rehearsal"
  else
    command+=(--volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro")
  fi
  "${command[@]}" --volume "$scratch/rehearsal:/run/rehearsal" --volume "$service/breg:/run/project:ro" breg-admin "$@"
)
rehearse provision /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url >"$scratch/breg-rehearsal.log"
rehearse test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json >>"$scratch/breg-rehearsal.log"
rehearse package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
  --output /run/rehearsal/build --format json >"$scratch/breg-package.json"
breg_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$scratch/breg-package.json")
cp -R "$scratch/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"

phase 'generate the issuer from the service roles'
for product in breg casework coordinator messaging; do
  sed -e "s|/run/$product/secrets|$REFERENCE_CONFIG/$product/admin/secrets|" \
    -e "s|/run/$product/package|$REFERENCE_CONFIG/$product/admin/package|" \
    "$REFERENCE_CONFIG/$product/admin/runtime.yaml" >"$scratch/$product-identity-runtime.yaml"
done
sed -i.orig -e "s|$REFERENCE_CONFIG/coordinator/admin/package|$scratch/coordinator-draft-package|" \
  "$scratch/coordinator-identity-runtime.yaml"
generated="$scratch/identity"
tool /opt/native/rstack identity generate thunderid --deployment "$REFERENCE_CONFIG/identity/identity-deployment.yaml" \
  --breg-project "$service/breg" --breg-runtime-config "$scratch/breg-identity-runtime.yaml" --breg-production \
  --casework-project "$projects/casework" --casework-runtime-config "$scratch/casework-identity-runtime.yaml" \
  --coordinator-runtime-config "$scratch/coordinator-identity-runtime.yaml" \
  --messaging-runtime-config "$scratch/messaging-identity-runtime.yaml" \
  --expected-issuer https://identity.reference.test:9443 --output "$generated" >"$scratch/identity.log"
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
# The serving issuer keeps the supplied base and takes the generated stores.
node "$recipe/merge-thunderid-deployment.mjs" "$yaml" "$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \
  "$generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"
# Casework trusts and Coordinator admits the generated machine subjects.
node --input-type=module - "$yaml" "$REFERENCE_CONFIG" "$generated" "$projects/casework/casework.yaml" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, config, generated, casework] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const read = path => parse(readFileSync(path, 'utf8'))
const receipt = read(join(generated, 'identity-receipt.json'))
const machine = id => {
  const client = receipt.clients[id]
  if (client?.kind !== 'machine' || typeof client.sub !== 'string' || !client.sub) {
    throw new Error('The identity generator did not bind machine client ' + id + '.')
  }
  return client.sub
}
const policy = read(casework)
Object.assign(policy.trustedProducers.coordinator, { issuer: receipt.issuer, subject: machine('coordinator-review-producer') })
writeFileSync(casework, stringify(policy))
const runtimePath = join(config, 'coordinator/admin/runtime.yaml')
const runtime = read(runtimePath)
runtime.deployment.authentication.accessProfiles['intake-starter'].subjects = [machine('application-intake')]
runtime.deployment.authentication.accessProfiles.operations.subjects = [machine('coordinator-operations')]
writeFileSync(runtimePath, stringify(runtime))
JS
tool /opt/native/caseworkctl package "$projects/casework" --posture production \
  --output "$REFERENCE_CONFIG/casework/admin/package" >"$scratch/casework-package.log"
# The workflow pins the exact review policy the owning Casework project
# compiles, trusted producer included.
tool /opt/native/caseworkctl check "$projects/casework" --format json >"$scratch/casework-check.json"
node "$recipe/reviewed-notice/bind-review-policy.mjs" "$scratch/casework-check.json" "$projects/reviewed-notice"
tool /opt/native/coordinatorctl --format json package "$projects/reviewed-notice" \
  --output "$REFERENCE_CONFIG/coordinator/admin/package" >"$scratch/coordinator-package.json"
coordinator_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$scratch/coordinator-package.json")
node --input-type=module - "$yaml" "$REFERENCE_CONFIG/coordinator/admin/runtime.yaml" "$coordinator_digest" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const [yaml, path, digest] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const runtime = parse(readFileSync(path, 'utf8'))
runtime.deployment.workflows['reviewed-notice'].package.expectedDigest = digest
writeFileSync(path, stringify(runtime))
JS

phase 'assemble and check the gateway'
session=(tool /opt/native/registry-session --runtime-config "$REFERENCE_CONFIG/session.yaml")
"${session[@]}" gateway envoy --posture production \
  --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 --upstream review-tasks=127.0.0.1:8500 \
  --upstream admin-pages=127.0.0.1:8501 \
  --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production --verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
  --route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route applications

phase 'bootstrap the issuer'
thunderid_inputs=("$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets})
own 10001:10001 "${thunderid_inputs[@]}"
"${run[@]}" thunderid-setup >"$scratch/thunderid-setup.log" 2>&1
# The first bootstrap creates the password flow. The second admits only the
# generated machine clients and their exact public keys.
agent_secrets="$REFERENCE_CONFIG/thunderid/agent-secrets"
install -d "$agent_secrets"
# On Linux the issuer's secrets already belong to ThunderID's user, so the copy
# and its glob run in a root shell; this shell cannot list them.
# shellcheck disable=SC2016 # The positional parameters expand in the inner shell.
copy_issuer_secrets='cp -- "$1/bootstrap-secrets/ADMIN_PASSWORD" "$1"/secrets/* "$2/"'
if [[ "$(uname -s)" == Linux ]]; then
  sudo -n sh -c "$copy_issuer_secrets" sh "$REFERENCE_CONFIG/thunderid" "$agent_secrets"
else
  sh -c "$copy_issuer_secrets" sh "$REFERENCE_CONFIG/thunderid" "$agent_secrets"
fi
own 10001:10001 "$agent_secrets"
agent_mounts=(--volume "$generated/registry-schema/agent-type.yaml:/opt/thunderid/bootstrap/70-registry-agent-type.yaml:ro")
index=80
for agent in "$generated/registry-schema/agents/"*.yaml; do
  agent_mounts+=(--volume "$agent:/opt/thunderid/bootstrap/$index-registry-agent.yaml:ro")
  index=$((index + 1))
done
((index == 85)) || refuse 'Expected exactly five generated machine clients.'
own 10001:10001 "$generated/registry-schema"
"${run[@]}" --volume "$REFERENCE_CONFIG/thunderid/deployment.yaml:/opt/thunderid/deployment.yaml:ro" \
  --volume "$REFERENCE_CONFIG/thunderid/resources:/opt/thunderid/config/resources:ro" \
  --volume "$agent_secrets:/run/identity-secrets:ro" "${agent_mounts[@]}" thunderid-setup setup \
  >>"$scratch/thunderid-setup.log" 2>&1
# The agent bootstrap has read the copied issuer secrets; keep no second copy.
if [[ "$(uname -s)" == Linux ]]; then sudo -n rm -r -- "$agent_secrets"; else rm -r -- "$agent_secrets"; fi

phase 'provision and activate the products'
admin() {
  local service=$1
  shift
  "${run[@]}" "$service" "$@" >>"$scratch/activation.log" 2>&1 ||
    refuse "The $service step failed. See activation.log in the scratch directory."
}
admin casework-admin provision --posture production --runtime-config /run/casework/runtime.yaml \
  --admin-url-file /run/casework/secrets/admin-database-url
admin casework-admin apply --posture production --runtime-config /run/casework/runtime.yaml
admin messaging-admin provision --posture production --runtime-config /run/messaging/runtime.yaml \
  --admin-url-file /run/messaging/secrets/admin-database-url
admin messaging-admin apply --posture production --runtime-config /run/messaging/runtime.yaml
admin coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml provision \
  --admin-url-file /run/coordinator/secrets/admin-database-url
admin coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml apply
admin breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package
admin breg-admin apply --posture production --initial --runtime-config /run/breg/runtime.yaml \
  --package /run/breg/package --expected-digest "$breg_digest"

# Serving copies hold the runtime file, the package and only the secrets the
# service reads, never the administrator or migration URLs.
stage_runtime() {
  bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" "$@"
}
stage_runtime breg cursor-key
stage_runtime casework review-completion-key
stage_runtime messaging
stage_runtime coordinator review-completion-key application-reader-jwk review-producer-jwk notices-jwk state-key-1 admission-key
if [[ ${REFERENCE_COMPACT_IMAGE+x} ]]; then
  stage_runtime --workspace reviewed-notice-service/service.yaml="$service/service.yaml" \
    reviewed-notice-service/breg="$service/breg" reviewed-notice-service/casework="$projects/casework" \
    reviewed-notice-service/messaging="$service/messaging" reviewed-notice="$projects/reviewed-notice"
fi

phase 'start the reference host'
if ! "${compose[@]}" up --detach --wait --wait-timeout 120 >"$scratch/up.log" 2>&1; then
  tail -c 4000 "$scratch/up.log" >&2
  "${compose[@]}" ps --all >&2
  exit 1
fi
cmp "$REFERENCE_CONFIG/gateway/envoy.json" "$REFERENCE_CONFIG/gateway-checked/envoy.json"
check_runtime_images() {
  [[ -n "$runtime_id" ]] || return 0
  local name container
  local -a names=(breg casework coordinator messaging)
  if [[ ${REFERENCE_COMPACT_IMAGE+x} ]]; then names=(compact); fi
  for name in "${names[@]}"; do
    container=$("${compose[@]}" ps --status running -q "$name")
    [[ -n "$container" && "$(docker inspect --format '{{.Image}}' "$container")" == "$runtime_id" ]] ||
      refuse "The running $name container differs from the verified shared image."
  done
}
check_runtime_images
setup_seconds=$((SECONDS - started))

phase 'drive the journey'
node "$recipe/tests/reviewed-notice-journey.mjs" "$REFERENCE_CONFIG" "$REFERENCE_APP_PORT" "$REFERENCE_ISSUER_PORT" \
  "${compose[@]:1}" >"$scratch/journey.json"
journey_seconds=$((SECONDS - started - setup_seconds))

phase 'check logs and audit files carry no token'
"${compose[@]}" logs --no-color --no-log-prefix >"$scratch/services.log" 2>&1
node "$recipe/tests/token-scan.mjs" "$scratch/services.log" "$REFERENCE_CONFIG" breg casework coordinator messaging session

if [[ "$recovery" != online* ]]; then
  phase 'back up, destroy and restore the instance'
  if ! bash "$recipe/tests/backup-restore.sh" "$project" "$REFERENCE_CONFIG" "$scratch" "$REFERENCE_ISSUER_PORT" \
    "${compose[@]}" >"$scratch/backup-restore.log" 2>&1; then
    tail -c 4000 "$scratch/backup-restore.log" >&2
    exit 1
  fi
fi
check_runtime_images

if [[ "$recovery" != stopped && ${REFERENCE_COMPACT_IMAGE+x} && "$(uname -s)" == Linux ]]; then
  phase 'back up without a stop and run the restore drill'
  unset ONLINE_DRILL_PART
  if [[ "$recovery" == online-* ]]; then export ONLINE_DRILL_PART=${recovery#online-}; fi
  if ! bash "$recipe/tests/online-backup-restore.sh" "$project" "$REFERENCE_CONFIG" "$scratch" "$REFERENCE_APP_PORT" \
    "$REFERENCE_ISSUER_PORT" "${compose[@]}" >"$scratch/online-backup-restore.log" 2>&1; then
    tail -c 4000 "$scratch/online-backup-restore.log" >&2
    exit 1
  fi
  grep -E '^(\[ *[0-9]+s\] |Backup: |Not covered: |Online backup )' "$scratch/online-backup-restore.log" >&2
fi

node --input-type=module - "$scratch/journey.json" "$breg_digest" "$coordinator_digest" "$setup_seconds" "$journey_seconds" \
  "${version:-local}" "$runtime_id" "${REFERENCE_COMPACT_IMAGE:+compact}" >"$proof" <<'JS'
import { readFileSync } from 'node:fs'
const [journey, breg, coordinator, setup, run, version, image, compact] = process.argv.slice(2)
const shared = image ? { image_id: image, products: ['breg', 'casework', 'coordinator', 'messaging'] } : undefined
console.log(JSON.stringify({
  profile: 'workflow', version, posture: 'production',
  [compact ? 'compact' : 'service_runtime']: shared,
  packages: { breg, coordinator },
  seconds: { setup: Number(setup), journey: Number(run) },
  journey: JSON.parse(readFileSync(journey, 'utf8')),
}, null, 2))
JS
