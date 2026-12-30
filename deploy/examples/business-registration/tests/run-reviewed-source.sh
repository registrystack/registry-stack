#!/usr/bin/env bash
# Run the reviewed-source service on a disposable reference host in
# production posture and drive its journey end to end: Casework reviews a
# BReg proposal while reading live context through Session's review door.
# Every Registry Stack tool runs as a Linux executable in a container, so the host
# needs only Docker with Compose, Node.js 24, OpenSSL and jq.
#
#   run-reviewed-source.sh ARTIFACTS YAML_MODULE RECEIPT
#   run-reviewed-source.sh --candidate STAGE RECEIPT [--with-deps]
#
# ARTIFACTS holds rstack, breg, bregctl, casework, caseworkctl and
# registry-session for the container architecture. With --candidate, STAGE is
# the directory candidate_host_inputs.py verify wrote for the source profile;
# the products then serve from their verified candidate images. --with-deps is
# accepted for the shared candidate smoke entry point; this proof drives no
# browser.
set -euo pipefail

refuse() {
  printf 'Reviewed-source host proof refused. %s\n' "$1" >&2
  exit 1
}

phase() {
  printf 'Reviewed-source phase: %s\n' "$1" >&2
}

candidate=false
if [[ ${1:-} == --candidate ]]; then
  candidate=true
  [[ $# == 3 || ($# == 4 && $4 == --with-deps) ]] ||
    refuse 'Pass the stage and receipt paths, followed by optional --with-deps.'
  stage=$2
  receipt=$3
  [[ "$stage" == /* ]] || refuse 'Pass an absolute stage path.'
  [[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || refuse 'Use a Linux amd64 host.'
  binding="$stage/inputs.json"
  [[ "$(jq -er .profile "$binding")" == source ]] || refuse 'The stage is not for the source profile.'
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

binaries=(rstack breg bregctl casework caseworkctl registry-session)
for bin in "${binaries[@]}"; do
  [[ -x "$REFERENCE_ARTIFACTS/$bin" ]] || refuse "Missing executable $bin."
done

recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
repo=$(cd -- "$recipe/../../.." && pwd -P)
service="$repo/products/breg/acceptance/reviewed-evidence-journey"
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

images=(registry-service-runtime registry-session registry-service-tools)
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
    registry-service-runtime) export CANDIDATE_BREG_IMAGE="$ref" CANDIDATE_CASEWORK_IMAGE="$ref" ;;
    registry-session) export CANDIDATE_SESSION_IMAGE="$ref" ;;
    registry-service-tools) export CANDIDATE_TOOLS_IMAGE="$ref" ;;
    esac
  done
  export REFERENCE_SESSION_DIGEST=${CANDIDATE_SESSION_IMAGE##*@}
else
  # The local overlay runs the staged Session executable.
  export REFERENCE_SESSION_DIGEST=sha256:0000000000000000000000000000000000000000000000000000000000000000
fi

scratch_parent=${TMPDIR:-/tmp}
scratch=$(mktemp -d "${scratch_parent%/}/reviewed-source.XXXXXX")
scratch=$(cd -- "$scratch" && pwd -P)
project=reviewed-source-$(openssl rand -hex 6)
export REFERENCE_CONFIG="$scratch/input"
# Compose interpolates the base file before the overlay drops its function
# host, so its business inputs carry placeholders that nothing reads.
export REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
unset COMPOSE_PROFILES
if "$candidate"; then
  export REFERENCE_HOST=/nonexistent/unused CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"
  compose_files=("$recipe/compose.yaml" "$repo/release/scripts/candidate-host.compose.yaml"
    "$recipe/casework/compose.yaml" "$repo/release/scripts/candidate-host-casework.compose.yaml"
    "$recipe/reviewed-source/compose.yaml")
else
  compose_files=("$recipe/compose.yaml" "$recipe/compose.local.yaml"
    "$recipe/casework/compose.yaml" "$recipe/reviewed-source/compose.yaml")
fi
# Host-environment overrides only, such as explicit network subnets.
if [[ -n "${REFERENCE_EXTRA_COMPOSE_FILE:-}" ]]; then compose_files+=("$REFERENCE_EXTRA_COMPOSE_FILE"); fi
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
cleanup() {
  local status=$? containers volumes networks
  trap - EXIT
  phase 'tear down Compose project'
  if ((status != 0)); then
    if [[ -s "$scratch/compose.log" ]]; then tail -c 2000 "$scratch/compose.log" >&2; fi
    "${compose[@]}" logs --no-color --timestamps --tail 200 >"$scratch/failure-services.log" 2>&1 ||
      printf 'Could not keep the service logs of the failed run.\n' >&2
  fi
  "${down[@]}" >"$scratch/down.log" 2>&1 || status=1
  if ! containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project") ||
    ! volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project") ||
    ! networks=$(docker network ls -q --filter "label=com.docker.compose.project=$project"); then
    printf 'Could not verify teardown of Compose project %s.\n' "$project" >&2
    status=1
  elif [[ -n "$containers$volumes$networks" ]]; then
    printf 'Compose project %s still has resources.\n' "$project" >&2
    status=1
  fi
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
    printf 'Reviewed-source host proof failed. Inspect private inputs and logs in %s if retained.\n' "$scratch" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'Reviewed-source project %s, scratch directory %s\n' "$project" "$scratch" >&2
started=$SECONDS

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
    --arg casework "$CANDIDATE_CASEWORK_IMAGE" --arg tools "$CANDIDATE_TOOLS_IMAGE" '
    .services.session.image == $session and
    .services.breg.image == $breg and .services["breg-admin"].image == $tools and
    .services.casework.image == $casework and .services["casework-admin"].image == $tools and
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
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=Reviewed source smoke CA' \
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
node "$recipe/reviewed-source/prepare-inputs.mjs" "$REFERENCE_CONFIG" "$yaml" "$service"
install -d "$REFERENCE_CONFIG"/{gateway,gateway-checked,session/audit} "$REFERENCE_CONFIG"/{breg,casework}/audit
mkdir -p "$REFERENCE_CONFIG"/{relay,products-relay,functions,doors/functions,doors/review}
# Casework's project is patched with the issuer's machine subject and the
# BReg package's context contract, so it is packaged from a copy.
projects="$scratch/projects"
install -d "$projects"
cp -R "$service/casework" "$projects/casework"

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
  "${command[@]}" --volume "$scratch/rehearsal:/run/rehearsal" --volume "$service/registry:/run/project:ro" breg-admin "$@"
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
for product in breg casework; do
  sed -e "s|/run/$product/secrets|$REFERENCE_CONFIG/$product/admin/secrets|" \
    -e "s|/run/$product/package|$REFERENCE_CONFIG/$product/admin/package|" \
    "$REFERENCE_CONFIG/$product/admin/runtime.yaml" >"$scratch/$product-identity-runtime.yaml"
done
generated="$scratch/identity"
tool /opt/native/rstack identity generate thunderid --deployment "$REFERENCE_CONFIG/identity/identity-deployment.yaml" \
  --breg-project "$service/registry" --breg-runtime-config "$scratch/breg-identity-runtime.yaml" --breg-production \
  --casework-project "$projects/casework" --casework-runtime-config "$scratch/casework-identity-runtime.yaml" \
  --expected-issuer https://identity.reference.test:9443 --output "$generated" >"$scratch/identity.log"
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
# The serving issuer keeps the supplied base and takes the generated stores.
node "$recipe/merge-thunderid-deployment.mjs" "$yaml" "$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \
  "$generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"
# Casework names the producer by the principal its requester profile reads,
# registry_principal, which the deployment sets for BReg's machine client, and
# trusts the generated issuer for it and for each proposal's initiator.
node --input-type=module - "$yaml" "$generated" "$REFERENCE_CONFIG/identity/identity-deployment.yaml" \
  "$projects/casework/casework.yaml" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, generated, deployment, casework] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const read = path => parse(readFileSync(path, 'utf8'))
const receipt = read(join(generated, 'identity-receipt.json'))
if (receipt.clients['registry-producer']?.kind !== 'machine') {
  throw new Error('The identity generator did not bind machine client registry-producer.')
}
const principal = read(deployment).clients.find(client => client.id === 'registry-producer')?.claims?.registry_principal
if (typeof principal !== 'string' || !principal) throw new Error('The deployment names no producer principal.')
const policy = read(casework)
Object.assign(policy.trustedProducers.registry, {
  issuer: receipt.issuer, subject: principal, trustedInitiatorIssuer: receipt.issuer,
})
writeFileSync(casework, stringify(policy))
JS
# The review policy pins the context contract the BReg package compiles.
tool /opt/native/caseworkctl provider pair "$projects/casework" --provider-id registry \
  --breg-package "$REFERENCE_CONFIG/breg/admin/package" --action-id correct-status \
  --bregctl-bin /opt/native/bregctl --apply >"$scratch/context-pair.log"
tool /opt/native/caseworkctl package "$projects/casework" --posture production \
  --output "$REFERENCE_CONFIG/casework/admin/package" >"$scratch/casework-package.log"

phase 'assemble and check the gateway'
session=(tool /opt/native/registry-session --runtime-config "$REFERENCE_CONFIG/session.yaml")
"${session[@]}" gateway envoy --posture production \
  --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 --upstream review-tasks=127.0.0.1:8500 \
  --upstream admin-pages=127.0.0.1:8501 --upstream operator-pages=127.0.0.1:8502 --upstream review-admin=127.0.0.1:8503 \
  --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production --verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
  --route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route registry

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
((index == 82)) || refuse 'Expected exactly two generated machine clients.'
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
admin breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package
admin breg-admin apply --posture production --initial --runtime-config /run/breg/runtime.yaml \
  --package /run/breg/package --expected-digest "$breg_digest"

# Serving copies hold the runtime file, the package and only the secrets the
# service reads, never the administrator or migration URLs.
bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" breg cursor-key ask-hook-key producer-client-id producer-jwk
bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" casework context-client-id context-client-key

phase 'start the reference host'
if ! "${compose[@]}" up --detach --wait --wait-timeout 120 >"$scratch/up.log" 2>&1; then
  tail -c 4000 "$scratch/up.log" >&2
  "${compose[@]}" ps --all >&2
  exit 1
fi
cmp "$REFERENCE_CONFIG/gateway/envoy.json" "$REFERENCE_CONFIG/gateway-checked/envoy.json"
setup_seconds=$((SECONDS - started))

phase 'drive the journey'
node "$recipe/tests/reviewed-source-journey.mjs" "$REFERENCE_CONFIG" "$REFERENCE_APP_PORT" "$REFERENCE_ISSUER_PORT" \
  "${compose[@]:1}" >"$scratch/journey.json"
journey_seconds=$((SECONDS - started - setup_seconds))

phase 'check logs and audit files carry no token'
"${compose[@]}" logs --no-color --no-log-prefix >"$scratch/services.log" 2>&1
node "$recipe/tests/token-scan.mjs" "$scratch/services.log" "$REFERENCE_CONFIG" breg casework session

node --input-type=module - "$scratch/journey.json" "$breg_digest" "$setup_seconds" "$journey_seconds" \
  "${version:-local}" >"$proof" <<'JS'
import { readFileSync } from 'node:fs'
const [journey, breg, setup, run, version] = process.argv.slice(2)
console.log(JSON.stringify({
  profile: 'source', version, posture: 'production',
  packages: { breg },
  seconds: { setup: Number(setup), journey: Number(run) },
  journey: JSON.parse(readFileSync(journey, 'utf8')),
}, null, 2))
JS
