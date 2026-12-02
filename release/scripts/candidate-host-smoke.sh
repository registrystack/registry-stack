#!/usr/bin/env bash
set -euo pipefail

stage=${1:?Pass the absolute directory produced by candidate_host_inputs.py verify}
receipt=${2:?Pass an absolute path for the proof receipt}
refuse() {
	printf 'Candidate host proof refused. %s\n' "$1" >&2
	exit 1
}
chromium_options=()
if [[ $# == 3 && $3 == --with-deps ]]; then
	chromium_options+=(--with-deps)
elif [[ $# != 2 ]]; then
	refuse 'Pass the stage and receipt paths, followed by optional --with-deps.'
fi
[[ "$stage" == /* && "$receipt" == /* && ! -e "$receipt" && ! -L "$receipt" ]] ||
	refuse 'Use an absolute stage path and a new absolute receipt path.'
[[ "$(uname -s):$(uname -m)" == Linux:x86_64 && "$(id -u)" != 0 ]] ||
	refuse 'Run as a nonroot operator on a Linux amd64 host.'
[[ "$(node --version)" == v24.* ]] || refuse 'Use Node.js 24.'
umask 077

root="$stage/source"
recipe="$root/deploy/examples/business-registration"
client="$root/clients/typescript"
binding="$stage/inputs.json"
version=$(jq -er '.release.version' "$binding")
source=$(jq -er '.release.source_sha' "$binding")
export REFERENCE_ARTIFACTS="$stage"
export REFERENCE_UID REFERENCE_GID
REFERENCE_UID=$(id -u)
REFERENCE_GID=$(id -g)
export CANDIDATE_BREG_IMAGE CANDIDATE_SESSION_IMAGE REFERENCE_SESSION_DIGEST
CANDIDATE_BREG_IMAGE=$(jq -er '.images.breg' "$binding")
CANDIDATE_SESSION_IMAGE=$(jq -er '.images["registry-session"]' "$binding")
REFERENCE_SESSION_DIGEST=${CANDIDATE_SESSION_IMAGE##*@}

for name in breg bregctl registry-session rstack client.tgz; do
	sha=$(jq -er --arg name "$name" '.assets[$name].sha256 | select(test("^[a-f0-9]{64}$"))' "$binding")
	printf '%s  %s\n' "$sha" "$stage/$name" | sha256sum --check --strict --quiet
done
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
breg_image_id=$(image_id breg "$CANDIDATE_BREG_IMAGE") ||
	refuse 'The local BReg image does not match the candidate digest, platform, or OCI provenance.'
session_image_id=$(image_id registry-session "$CANDIDATE_SESSION_IMAGE") ||
	refuse 'The local Session image does not match the candidate digest, platform, or OCI provenance.'

scratch=$(realpath -- "$(mktemp -d)")
project=candidate-host-$(openssl rand -hex 8)
printf 'Reference project %s, scratch directory %s\n' "$project" "$scratch" >&2
export REFERENCE_CONFIG="$scratch/input"
export CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"
export REFERENCE_HOST="$scratch/host"
export BUSINESS_BUNDLE="$scratch/bundle"
export BUSINESS_BUNDLE_SHA256=preparing
export RSTACK_BREG_BIN="$stage/breg" RSTACK_BREGCTL_BIN="$stage/bregctl"
export RSTACK_DEV_STATE_DIR="$scratch/dev-state"
export PLAYWRIGHT_BROWSERS_PATH="$scratch/chromium"
unset RSTACK_DEV_DATABASE_URL RSTACK_DEV_DATABASE_CA RSTACK_PREVIEW_CONFIG COMPOSE_PROFILES
unset REFERENCE_TEST_CHROMIUM
unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
compose=(docker compose --env-file /dev/null --project-name "$project"
	--file "$recipe/compose.yaml" --file "$root/release/scripts/candidate-host.compose.yaml")
rstack="$stage/rstack"
preview_run=
cleanup() {
	local status=$? containers volumes networks preview_volumes proof
	trap - EXIT
	if [[ -n "$preview_run" ]]; then
		"$rstack" dev stop --clean "$preview_run" || status=1
	fi
	"${compose[@]}" --profile setup down --volumes --remove-orphans || status=1
	containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project") || status=1
	volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project") || status=1
	networks=$(docker network ls -q --filter "label=com.docker.compose.project=$project") || status=1
	preview_volumes=$(docker volume ls -q --filter "label=org.registrystack.rstack.state-root=$RSTACK_DEV_STATE_DIR") || status=1
	if [[ -n "$containers$volumes$networks$preview_volumes" ]]; then
		printf 'Disposable project or preview resources survived cleanup.\n' >&2
		status=1
	fi
	if ((status == 0)); then
		proof=$(<"$scratch/proof.json") &&
			sudo -n chown -R --no-dereference "$REFERENCE_UID:$REFERENCE_GID" "$scratch" &&
			python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$scratch" &&
			(set -C && printf '%s\n' "$proof" >"$receipt") || status=1
	fi
	if ((status != 0)); then
		printf 'Candidate host proof failed. Inspect the private scratch directory %s locally.\n' "$scratch" >&2
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Only public, digest-pinned support images can be pulled here. The exact
# authenticated candidate references were already pulled into the runner.
model=$("${compose[@]}" --profile setup config --format json)
jq -e --arg breg "$CANDIDATE_BREG_IMAGE" --arg session "$CANDIDATE_SESSION_IMAGE" '
  .services.breg.image == $breg and .services["breg-admin"].image == $breg and
  .services.session.image == $session and
  ([.services[] | has("build") | not] | all) and
  ([.services[].image | test("@sha256:[a-f0-9]{64}$")] | all)' <<<"$model" >/dev/null
image_refs=$(jq -er '.services[].image' <<<"$model" | sort -u)
while IFS= read -r image; do
	if [[ "$image" != "$CANDIDATE_BREG_IMAGE" && "$image" != "$CANDIDATE_SESSION_IMAGE" ]]; then
		docker pull --platform linux/amd64 "$image"
	fi
done <<<"$image_refs"

dependencies="$scratch/client"
preview="$scratch/preview"
install -d "$REFERENCE_HOST" "$dependencies"
cp "$recipe/"{package.json,package-lock.json,host.mjs} "$REFERENCE_HOST/"
cp "$client/"{package.json,package-lock.json} "$dependencies/"
cp -R "$root/products/platform/examples/service-previews/business-registration" "$preview"
npm --prefix "$REFERENCE_HOST" ci --omit=dev --ignore-scripts --no-audit --no-fund
npm --prefix "$dependencies" ci --ignore-scripts --no-audit --no-fund
node "$dependencies/node_modules/playwright-core/cli.js" install "${chromium_options[@]}" chromium
yaml="$dependencies/node_modules/yaml/dist/index.js"
node --input-type=module - "$root" "$preview" "$stage/client.tgz" "$version" <<'JS'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [root, preview, path, version] = process.argv.slice(2)
const { previewClientArchive, stagePreviewClient } = await import(pathToFileURL(
  join(root, 'products/platform/scripts/prepare-service-preview-locks.mjs')))
const client = await previewClientArchive(path)
assert.equal(client.version, version)
await stagePreviewClient(preview, client, { pin: true })
JS
npm --prefix "$preview" ci --ignore-scripts --no-audit --no-fund
"$rstack" dev start "$preview" --ttl 10m --format json >"$scratch/preview.json"
preview_run=$(jq -er '.run_id' "$scratch/preview.json")
built="$(dirname -- "$(jq -er '.logs' "$scratch/preview.json")")/application-preview"
static=$(jq -er '.staticOutput | select(type == "string" and length > 0)' "$built/manifest.json")
[[ "$static" != /* && "$static" == "$(realpath --relative-to="$built" -- "$built/$static")" &&
"$static" != "." && "$static" != ".." && "$static" != ../* ]]
install -d "$BUSINESS_BUNDLE/functions" "$BUSINESS_BUNDLE/$static"
install -m 0644 "$built/manifest.json" "$BUSINESS_BUNDLE/"
install -m 0644 "$built/functions/register-business.mjs" "$BUSINESS_BUNDLE/functions/"
install -m 0644 "$built/$static/"{index.html,app.js,service.css} "$BUSINESS_BUNDLE/$static/"
"$rstack" dev stop --clean "$preview_run"
preview_run=

install -d "$REFERENCE_CONFIG"/{app-tls,issuer-tls,postgres/schema,trust,browser-passwords}
install -d "$REFERENCE_CONFIG"/{session/secrets,session/audit,breg/audit,breg/runtime}
install -d "$REFERENCE_CONFIG"/{thunderid/bootstrap-secrets,thunderid/secrets,gateway,gateway-checked,relay}
ca="$scratch/reference-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj '/CN=Business registration smoke CA' -addext basicConstraints=critical,CA:TRUE \
	-addext keyUsage=critical,keyCertSign,cRLSign -keyout "$ca.key" -out "$ca.pem" 2>"$scratch/tls.log"
issue() {
	local directory=$1 name=$2 san=$3
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" \
		-keyout "$directory/$name.key" -out "$scratch/$name.csr" 2>>"$scratch/tls.log"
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
node "$root/release/scripts/prepare-candidate-host.mjs" "$recipe" "$REFERENCE_CONFIG" "$yaml" "$preview/project"

node_image=$(jq -er '.services.application.image' <<<"$model")
BUSINESS_BUNDLE_SHA256=$(docker run --rm --pull never --network none \
	--user "$REFERENCE_UID:$REFERENCE_GID" \
	--mount "type=bind,source=$REFERENCE_HOST,target=/app,readonly" \
	--mount "type=bind,source=$BUSINESS_BUNDLE,target=/run/bundle,readonly" \
	"$node_image" node /app/host.mjs --digest /run/bundle)
[[ "$BUSINESS_BUNDLE_SHA256" =~ ^[a-f0-9]{64}$ ]]

run=("${compose[@]}" run -T --rm --pull never)
for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
	"${run[@]}" --no-deps --entrypoint cat thunderid-setup \
		"dbscripts/${schema#*:}/postgres.sql" >"$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql"
done
sudo -n chown -R 999:999 "$REFERENCE_CONFIG/postgres"
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/postgres"
"${compose[@]}" up --wait --wait-timeout 60 --no-build --pull never postgres

# The receipt comes from a distinct TLS-backed schema-test database. The
# exact candidate operator verifies it and seals the serving package.
rehearse() {
	CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/rehearsal" \
		"${run[@]}" --volume "$scratch/rehearsal:/run/rehearsal" \
		--volume "$preview/project:/run/project:ro" breg-admin "$@"
}
install -d "$scratch/rehearsal"
rehearse provision --posture production --runtime-config /run/breg/runtime.yaml \
	--admin-url-file /run/breg/secrets/admin-database-url
rehearse test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
	--credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json
rehearse package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
	--output /run/rehearsal/build --format json >"$scratch/package.json"
digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$scratch/package.json")
cp -R "$scratch/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"

generated="$scratch/identity"
"$rstack" identity generate thunderid --deployment "$REFERENCE_CONFIG/identity-deployment.yaml" \
	--breg-project "$preview/project" --breg-runtime-config "$REFERENCE_CONFIG/breg/identity-runtime.yaml" \
	--breg-production --expected-issuer https://identity.reference.test:9443 --output "$generated"
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
node --input-type=module - "$yaml" "$REFERENCE_CONFIG" "$generated" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, config, generated] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const read = async path => parse(await readFile(path, 'utf8'))
const base = await read(join(config, 'thunderid/bootstrap.yaml'))
const deployment = await read(join(generated, 'deployment.yaml'))
await writeFile(join(config, 'thunderid/deployment.yaml'),
  stringify({ ...base, ...deployment, server: { ...base.server, ...deployment.server } }))
JS
session=("$stage/registry-session" --runtime-config "$recipe/session.yaml")
"${session[@]}" gateway envoy --posture production \
	--standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
	--upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 \
	--upstream functions=127.0.0.1:8300 --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production \
	--verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
	--route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route businesses

sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets}
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets}
"${run[@]}" thunderid-setup
"${run[@]}" breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
	--admin-url-file /run/breg/secrets/admin-database-url
"${run[@]}" breg-admin apply --posture production --initial --runtime-config /run/breg/runtime.yaml \
	--package /run/breg/package --expected-digest "$digest"
runtime="$REFERENCE_CONFIG/breg/runtime"
admin="$REFERENCE_CONFIG/breg/admin"
install -d "$runtime/secrets"
cp -R "$admin/package" "$runtime/package"
install -m 0600 "$admin/runtime.yaml" "$runtime/"
for name in runtime-database-url database-ca cursor-key audit-key; do
	install -m 0600 "$admin/secrets/$name" "$runtime/secrets/"
done

"${compose[@]}" up --wait --wait-timeout 60 --no-build --pull never
for svc in session breg; do
	container=$("${compose[@]}" ps --status running -q "$svc")
	[[ -n "$container" ]] || refuse "The $svc container is not running."
	expected=$breg_image_id
	if [[ "$svc" == session ]]; then expected=$session_image_id; fi
	[[ "$(docker inspect --format '{{.Image}}' "$container")" == "$expected" ]] ||
		refuse "The running $svc container differs from the verified image."

done
cmp "$REFERENCE_CONFIG/gateway/envoy.json" "$REFERENCE_CONFIG/gateway-checked/envoy.json"

# TLS requests through the published gateway reach both Session listeners.
# The application shares the private loopback used by BReg and both app listeners.
serving_ready() {
	local status
	local -a https=(curl --disable --silent --noproxy '*' --cacert "$REFERENCE_CONFIG/trust/https-ca.pem"
		--max-time 2 --output /dev/null --write-out '%{http_code}')
	status=$("${https[@]}" https://127.0.0.1:8443/session/me) && [[ "$status" == 401 ]] || return 1
	status=$("${https[@]}" https://127.0.0.1:8443/apply/) && [[ "$status" == 302 ]] || return 1
	timeout --kill-after=1s 4s "${compose[@]}" exec -T application node --input-type=module - <<'JS'
const endpoints = [
  ['http://127.0.0.1:8100/ready', 200],
  ['http://127.0.0.1:8200/', 200],
  ['http://127.0.0.1:8300/functions/register-business', 405],
]
const ready = await Promise.all(endpoints.map(async ([url, expected]) => {
  try {
    const response = await fetch(url, {
      method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(1500),
    })
    return response.status === expected
  } catch {
    return false
  }
}))
if (!ready.every(Boolean)) process.exitCode = 1
JS
}
wait_for_serving() {
	local deadline=$((SECONDS + 45))
	while ((SECONDS < deadline)); do
		if serving_ready; then
			return 0
		fi
		sleep 1
	done
	return 1
}
wait_for_serving || refuse 'Gateway, Session, BReg or the application did not become ready.'

bash "$recipe/tests/smoke.sh" "$REFERENCE_CONFIG/trust/https-ca.pem"
node "$recipe/tests/browser.mjs" "$dependencies/node_modules/playwright-core/index.mjs" \
	"$REFERENCE_CONFIG" "$REFERENCE_CONFIG/browser-passwords" "$BUSINESS_BUNDLE" >"$scratch/browser.json"
jq -e '.noBrowserAuthorizationHeader and .distinctSubjects and .separateContexts and
  .owningRecordReads == [200, 200] and .first.staleCookie == 401 and .second.owningRead == 200' \
	"$scratch/browser.json" >/dev/null
gateway=$(sha256sum "$REFERENCE_CONFIG/gateway-checked/envoy.json" | cut -d' ' -f1)
schema_receipt=$(sha256sum "$scratch/rehearsal/receipt.json" | cut -d' ' -f1)
jq --arg digest "$digest" --arg schema_receipt "$schema_receipt" --arg gateway "$gateway" \
	--arg bundle "$BUSINESS_BUNDLE_SHA256" --slurpfile browser "$scratch/browser.json" '
  . + {profile:"breg", package_digest:$digest, schema_test_receipt_sha256:$schema_receipt,
       gateway_sha256:$gateway, preview_bundle_sha256:$bundle, browser:$browser[0]}' \
	"$binding" >"$scratch/proof.json"
