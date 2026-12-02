#!/usr/bin/env bash
set -euo pipefail

profile=${1:?Pass breg or casework}
export REFERENCE_ARTIFACTS=${2:?Pass the absolute directory containing the CI-profile or release-profile binaries}
playwright=${3:?Pass the absolute Playwright module path}
yaml=${4:?Pass the absolute YAML module path}
receipt=${5:?Pass an absolute path for the browser receipt}
case "$profile" in
  breg | casework) ;;
  *)
    printf 'Choose breg or casework.\n' >&2
    exit 2
    ;;
esac
for path in "$REFERENCE_ARTIFACTS" "$playwright" "$yaml" "$receipt"; do
  [[ "$path" == /* ]] || {
    printf 'Pass absolute paths.\n' >&2
    exit 2
  }
done
[[ ! -e "$receipt" ]] || {
  printf 'Choose a new receipt path.\n' >&2
  exit 2
}
for bin in rstack breg bregctl registry-session; do
  [[ -x "$REFERENCE_ARTIFACTS/$bin" ]] || {
    printf 'Missing %s.\n' "$bin" >&2
    exit 2
  }
done
if [[ "$profile" == casework ]]; then
  for bin in casework caseworkctl; do
    [[ -x "$REFERENCE_ARTIFACTS/$bin" ]] || {
      printf 'Missing %s.\n' "$bin" >&2
      exit 2
    }
  done
fi

recipe=$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
repo=$(realpath -- "$recipe/../../..")
client="$repo/clients/typescript"
export REFERENCE_UID REFERENCE_GID
REFERENCE_UID=$(id -u)
REFERENCE_GID=$(id -g)
if [[ "$REFERENCE_UID" == 0 ]]; then
  printf 'Run as a nonroot operator with sudo for the disposable input ownership step.\n' >&2
  exit 2
fi
scratch=$(realpath -- "$(mktemp -d)")
project=reference-${profile}-$(openssl rand -hex 6)
export REFERENCE_CONFIG="$scratch/input"
export REFERENCE_HOST_CLIENT="$scratch/host-client"
export BUSINESS_BUNDLE="$scratch/bundle"
export BUSINESS_BUNDLE_SHA256=building
export RSTACK_BREG_BIN="$REFERENCE_ARTIFACTS/breg"
export RSTACK_BREGCTL_BIN="$REFERENCE_ARTIFACTS/bregctl"
export RSTACK_CASEWORKCTL_BIN="$REFERENCE_ARTIFACTS/caseworkctl"
export RSTACK_DEV_STATE_DIR="$scratch/dev-state"
unset RSTACK_DEV_DATABASE_URL RSTACK_DEV_DATABASE_CA
rstack="$REFERENCE_ARTIFACTS/rstack"
compose_files=("$recipe/compose.yaml")
if [[ "$profile" == casework ]]; then
  compose_files+=("$recipe/casework/compose.yaml")
fi
compose=(docker compose --project-name "$project")
for path in "${compose_files[@]}"; do
  compose+=(--file "$path")
done
preview_run=
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$preview_run" ]]; then
    "$rstack" dev stop --clean "$preview_run" || status=1
  fi
  bash "$recipe/tests/cleanup-preview.sh" "$RSTACK_DEV_STATE_DIR" || status=1
  "${compose[@]}" --profile setup down --volumes --remove-orphans --rmi local || status=1
  local containers volumes networks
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
    sudo -n chown -R --no-dereference "$REFERENCE_UID:$REFERENCE_GID" "$scratch" &&
      python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$scratch" || status=1
  fi
  if ((status != 0)); then
    printf 'Inspect the disposable inputs and logs in %s.\n' "$scratch" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
printf 'Reference project %s, scratch directory %s\n' "$project" "$scratch" >&2

preview="$scratch/preview"
cp -R "$repo/products/platform/examples/service-previews/business-registration" "$preview"
archive=$(npm pack "$client" --ignore-scripts --silent --pack-destination "$scratch")
node --input-type=module - "$repo" "$preview" "$scratch/$archive" <<'JS'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [repo, preview, path] = process.argv.slice(2)
const { previewClientArchive, stagePreviewClient } = await import(pathToFileURL(
  join(repo, 'products/platform/scripts/prepare-service-preview-locks.mjs')))
await stagePreviewClient(preview, await previewClientArchive(path), { pin: true })
JS
npm ci --prefix "$preview" --ignore-scripts --no-audit --no-fund
if ! "$rstack" dev start "$preview" --ttl 10m --format json >"$scratch/preview.json"; then
  jq -r '.error.message // "Preview startup failed."' "$scratch/preview.json" >&2
  exit 1
fi
preview_run=$(jq -er '.run_id' "$scratch/preview.json")
built="$(dirname -- "$(jq -er '.logs' "$scratch/preview.json")")/application-preview"
static=$(jq -er '.staticOutput' "$built/manifest.json")
install -d "$BUSINESS_BUNDLE/functions" "$BUSINESS_BUNDLE/$static"
install -m 0644 "$built/manifest.json" "$BUSINESS_BUNDLE/"
install -m 0644 "$built/functions/register-business.mjs" "$BUSINESS_BUNDLE/functions/"
install -m 0644 "$built/$static/"{index.html,app.js,service.css} "$BUSINESS_BUNDLE/$static/"
"$rstack" dev stop --clean "$preview_run"
preview_run=

install -d "$REFERENCE_CONFIG"/{app-tls,issuer-tls,postgres/schema,trust,browser-passwords}
install -d "$REFERENCE_CONFIG"/{session/secrets,session/audit,breg/audit,breg/runtime,casework/audit,casework/runtime,casework/project}
install -d "$REFERENCE_CONFIG"/{thunderid/bootstrap-secrets,thunderid/secrets,gateway,gateway-checked,relay}
ca="$scratch/reference-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=Business registration smoke CA' -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$ca.key" -out "$ca.pem" 2>"$scratch/tls.log"
issue() {
  local directory=$1 name=$2 san=$3
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" -keyout "$directory/$name.key" -out "$scratch/$name.csr" 2>>"$scratch/tls.log"
  openssl x509 -req -in "$scratch/$name.csr" -CA "$ca.pem" -CAkey "$ca.key" -days 2 -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' "$san") -out "$directory/$name.crt" 2>>"$scratch/tls.log"
}
issue "$REFERENCE_CONFIG/app-tls" app IP:127.0.0.1
issue "$REFERENCE_CONFIG/issuer-tls" issuer DNS:identity.reference.test
issue "$REFERENCE_CONFIG/postgres" server DNS:postgres
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/https-ca.pem"
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/postgres-ca.pem"
node "$recipe/tests/prepare-inputs.mjs" "$profile" "$REFERENCE_CONFIG" "$yaml" "$preview/project"
# The host's register-business client, generated from the sealed project with the same bregctl.
RSTACK_BREGCTL_BIN="$REFERENCE_ARTIFACTS/bregctl" \
  node "$recipe/tests/build-host-client.mjs" "$preview" "$REFERENCE_HOST_CLIENT"
RSTACK_BREGCTL_BIN="$REFERENCE_ARTIFACTS/bregctl" \
  node "$recipe/tests/build-host-client.mjs" --check "$preview" "$REFERENCE_HOST_CLIENT"

"${compose[@]}" build application
BUSINESS_BUNDLE_SHA256=$(docker run --rm --network none --user "$REFERENCE_UID:$REFERENCE_GID" --mount "type=bind,source=$BUSINESS_BUNDLE,target=/run/bundle,readonly" "$project-application" --digest /run/bundle)
export BUSINESS_BUNDLE_SHA256

for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  "${compose[@]}" run -T --rm --no-deps --entrypoint cat thunderid-setup "dbscripts/${schema#*:}/postgres.sql" >"$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql"
done
sudo -n chown -R 999:999 "$REFERENCE_CONFIG/postgres"
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/postgres"
"${compose[@]}" up --wait --wait-timeout 60 postgres
# Build the serving package from a separate TLS-backed schema-test database.
rehearse=("${compose[@]}" run -T --rm
  --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro"
  --volume "$scratch/rehearsal:/run/rehearsal"
  --volume "$preview/project:/run/project:ro" breg-admin)
install -d "$scratch/rehearsal"
"${rehearse[@]}" provision --posture production --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url
"${rehearse[@]}" test /run/project --posture production --runtime-config /run/breg/runtime.yaml --credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json
"${rehearse[@]}" package /run/project --posture production --test-receipt /run/rehearsal/receipt.json --output /run/rehearsal/build --format json >"$scratch/package.json"
digest=$(jq -er '.packageDigest' "$scratch/package.json")
cp -R "$scratch/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"

identity_extra=()
upstreams=(--upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 --upstream functions=127.0.0.1:8300)
if [[ "$profile" == casework ]]; then
  identity_extra=(--casework-project "$REFERENCE_CONFIG/casework/project" --casework-runtime-config "$REFERENCE_CONFIG/casework/identity-runtime.yaml")
  upstreams+=(--upstream reviewer-tasks=127.0.0.1:8500 --upstream admin-pages=127.0.0.1:8501)
fi
generated="$scratch/identity"
"$rstack" identity generate thunderid --deployment "$REFERENCE_CONFIG/identity-deployment.yaml" --breg-project "$preview/project" --breg-runtime-config "$REFERENCE_CONFIG/breg/identity-runtime.yaml" --breg-production --expected-issuer https://identity.reference.test:9443 "${identity_extra[@]}" --output "$generated"
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
node --input-type=module - "$yaml" "$REFERENCE_CONFIG" "$generated" "$profile" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, config, generated, profile] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const read = async path => parse(await readFile(path, 'utf8'))
const base = await read(join(config, 'thunderid/bootstrap.yaml'))
const deployment = await read(join(generated, 'deployment.yaml'))
await writeFile(join(config, 'thunderid/deployment.yaml'), stringify({ ...base, ...deployment, server: { ...base.server, ...deployment.server } }))
if (profile === 'casework') {
  const policyPath = join(config, 'casework/project/casework.yaml')
  const policy = await read(policyPath)
  const receipt = await read(join(generated, 'identity-receipt.json'))
  const producer = receipt.clients['casework-fixture-requester']
  if (producer?.kind !== 'machine' || typeof producer.sub !== 'string' || !producer.sub) {
    throw new Error('The identity generator did not bind the synthetic Casework producer.')
  }
  policy.trustedProducers.requester.subject = producer.sub
  await writeFile(policyPath, stringify(policy))
}
JS
session_file="$recipe/session.yaml"
if [[ "$profile" == casework ]]; then
  session_file="$REFERENCE_CONFIG/session.yaml"
fi
"$REFERENCE_ARTIFACTS/registry-session" --runtime-config "$session_file" gateway envoy --posture production --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 "${upstreams[@]}" --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key

sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets}
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets}
"${compose[@]}" run -T --rm thunderid-setup

if [[ "$profile" == casework ]]; then
  # The stock first bootstrap creates the password flow. A second setup admits
  # only this recipe's generated agent and its exact public key.
  install -d "$REFERENCE_CONFIG/thunderid/agent-secrets"
  sudo -n cp "$REFERENCE_CONFIG/thunderid/bootstrap-secrets/ADMIN_PASSWORD" \
    "$REFERENCE_CONFIG/thunderid/secrets/"{DB_CONFIG_PASSWORD,REGISTRAR_CLIENT_SECRET,REGISTRAR_PASSWORD,SECOND_REGISTRAR_PASSWORD,CASEWORK_ADMIN_CLIENT_SECRET,ADMIN_REVIEW_PASSWORD} \
    "$REFERENCE_CONFIG/thunderid/agent-secrets/"
  sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/agent-secrets"
  sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/thunderid/agent-secrets"
  agents=("$generated/registry-schema/agents/"*.yaml)
  [[ ${#agents[@]} == 1 && -f "${agents[0]}" ]]
  sudo -n chown 10001:10001 "$generated/registry-schema/agent-type.yaml" "${agents[0]}"
  "${compose[@]}" run -T --rm --volume "$REFERENCE_CONFIG/thunderid/deployment.yaml:/opt/thunderid/deployment.yaml:ro" --volume "$REFERENCE_CONFIG/thunderid/resources:/opt/thunderid/config/resources:ro" --volume "$REFERENCE_CONFIG/thunderid/agent-secrets:/run/identity-secrets:ro" --volume "$generated/registry-schema/agent-type.yaml:/opt/thunderid/bootstrap/70-registry-agent-type.yaml:ro" --volume "${agents[0]}:/opt/thunderid/bootstrap/80-registry-agent.yaml:ro" thunderid-setup setup-casework
  "$REFERENCE_ARTIFACTS/caseworkctl" package "$REFERENCE_CONFIG/casework/project" --posture production --output "$REFERENCE_CONFIG/casework/admin/package"
  "${compose[@]}" run -T --rm casework-admin provision --posture production --runtime-config /run/casework/runtime.yaml --admin-url-file /run/casework/secrets/admin-database-url
  "${compose[@]}" run -T --rm casework-admin apply --posture production --runtime-config /run/casework/runtime.yaml
fi
"${compose[@]}" run -T --rm breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url
"${compose[@]}" run -T --rm breg-admin apply --posture production --initial --runtime-config /run/breg/runtime.yaml --package /run/breg/package --expected-digest "$digest"
stage_runtime() {
  local product=$1 root="$REFERENCE_CONFIG/$1"
  install -d "$root/runtime/secrets"
  cp -R "$root/admin/package" "$root/runtime/package"
  install -m 0600 "$root/admin/runtime.yaml" "$root/runtime/"
  for name in runtime-database-url database-ca audit-key; do
    install -m 0600 "$root/admin/secrets/$name" "$root/runtime/secrets/"
  done
  if [[ "$product" == breg ]]; then
    install -m 0600 "$root/admin/secrets/cursor-key" "$root/runtime/secrets/"
  fi
}
stage_runtime breg
if [[ "$profile" == casework ]]; then stage_runtime casework; fi
if ! "${compose[@]}" up --wait --wait-timeout 60 --no-build; then
  "${compose[@]}" ps --all
  "${compose[@]}" logs --no-log-prefix issuer-ready gateway-check
  exit 1
fi
cmp "$REFERENCE_CONFIG/gateway/envoy.json" "$REFERENCE_CONFIG/gateway-checked/envoy.json"
bash "$recipe/tests/smoke.sh" "$REFERENCE_CONFIG/trust/https-ca.pem"
node "$recipe/tests/browser.mjs" "$playwright" "$REFERENCE_CONFIG" "$REFERENCE_CONFIG/browser-passwords" "$BUSINESS_BUNDLE" "$profile" "$project" "${compose_files[@]}" >"$scratch/browser-receipt.json"
node "$recipe/tests/receipt.mjs" "$profile" "$scratch/browser-receipt.json"
install -m 0644 "$scratch/browser-receipt.json" "$receipt"
cat "$receipt"
