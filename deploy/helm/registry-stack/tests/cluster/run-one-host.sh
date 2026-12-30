#!/usr/bin/env bash
set -euo pipefail

# Serve the business-registration preview from the chart on a throwaway K3s
# cluster (k3d). BReg, Session, its gateway and the page and function host run
# in the cluster. stack_operator.py installs the release, stops it and reopens
# it, and the probes run after the reopen. The issuer and the database are the
# Compose reference host's own ThunderID and PostgreSQL, started from its
# compose.yaml, and the cluster node joins their networks. The Session runtime
# file comes from the Compose recipe with chart door addresses, and the gateway is
# generated from it with the same arguments as the Compose recipe. Linux amd64
# with Docker, Node.js 24, Python 3, kubectl and passwordless sudo.

refuse() {
  printf 'Chart cluster run refused. %s\n' "$1" >&2
  exit 1
}

phase() {
  printf 'Chart cluster phase: %s\n' "$1" >&2
}

artifacts=${1:?Pass the absolute directory holding service-entrypoint, rstack, registry-session, breg, bregctl, casework and caseworkctl}
playwright=${2:?Pass the absolute Playwright module path}
yaml=${3:?Pass the absolute YAML module path}
receipt=${4:?Pass a new absolute path for the receipt}
[[ "$artifacts" == /* && "$playwright" == /* && "$yaml" == /* && "$receipt" == /* ]] ||
  refuse 'Pass absolute paths.'
[[ ! -e "$receipt" && ! -L "$receipt" ]] || refuse 'Pass a new receipt path.'
[[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || refuse 'Use a Linux amd64 host.'
[[ "$(node --version)" == v24.* ]] || refuse 'Use Node.js 24.'
for tool in docker kubectl jq yq openssl curl sha256sum diff; do
  command -v "$tool" >/dev/null || refuse "Install $tool."
done
for bin in service-entrypoint rstack registry-session breg bregctl casework caseworkctl; do
  [[ -x "$artifacts/$bin" ]] || refuse "Missing executable $bin."
done
sudo -n true || refuse 'Run with passwordless sudo for disposable input ownership.'

here=$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")")
timeout 120s node --test --test-timeout=30000 "$here/browser-request.test.mjs"
chart=$(realpath -- "$here/../..")
repo=$(realpath -- "$chart/../../..")
recipe="$repo/deploy/examples/business-registration"
client="$repo/clients/typescript"

# Pinned tools and images. The K3s release is the one deploy/bin/bootstrap-k3s.sh installs.
k3d_version=v5.9.0
k3d_sha256=06d8f25bc3a971c4eb29e0ff08429b180402db0f4dec838c9eac427e296800a0
k3s_image=docker.io/rancher/k3s:v1.37.2-k3s1@sha256:21ea6e0fac4e3930c2ce8aa40ddd41a8b18cb3e9a0222c030dc005e7e88c4332
ubuntu_image=ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
busybox_repository=docker.io/library/busybox
busybox_digest=sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
envoy_repository=docker.io/envoyproxy/envoy
envoy_digest=sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed

export REFERENCE_UID REFERENCE_GID
REFERENCE_UID=$(id -u)
REFERENCE_GID=$(id -g)
[[ "$REFERENCE_UID" != 0 ]] || refuse 'Run as a nonroot operator.'
umask 077

suffix=$(openssl rand -hex 4)
project=chart-one-host-$suffix
cluster=one-host-$suffix
registry=one-host-registry-$suffix
registry_port=5123
namespace=one-host
release=reference
scratch=$(realpath -- "$(mktemp -d)")
export REFERENCE_ARTIFACTS="$artifacts"
export REFERENCE_CONFIG="$scratch/input"
export REGISTRY_FUNCTIONS_BUNDLE="$scratch/bundle"
export REGISTRY_FUNCTIONS_BUNDLE_SHA256=preparing
# Compose interpolates the Session digest. The cluster run never starts the
# Compose Session; the chart runs the CI-profile executable in its own image.
REFERENCE_SESSION_DIGEST="sha256:$(printf '%064d' 0)"
export REFERENCE_SESSION_DIGEST
export RSTACK_BREG_BIN="$artifacts/breg"
export RSTACK_BREGCTL_BIN="$artifacts/bregctl"
export RSTACK_CASEWORKCTL_BIN="$artifacts/caseworkctl"
export RSTACK_DEV_STATE_DIR="$scratch/dev-state"
export KUBECONFIG="$scratch/kubeconfig"
unset RSTACK_DEV_DATABASE_URL RSTACK_DEV_DATABASE_CA RSTACK_PREVIEW_CONFIG COMPOSE_PROFILES
compose=(docker compose --env-file /dev/null --project-name "$project"
  --file "$recipe/compose.yaml" --file "$recipe/compose.local.yaml" --file "$here/identity.compose.yaml")
run=("${compose[@]}" run -T --rm)
tools="$scratch/tools"
k3d="$tools/k3d"
built_images=()
forward_pid=
images_pid=

cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$forward_pid" ]]; then kill "$forward_pid" 2>/dev/null || true; fi
  if ((status != 0)) && [[ -s "$KUBECONFIG" ]]; then
    # Keep logs from the connection journey and Pod termination messages out of failure output.
    kubectl -n "$namespace" get pods -o wide || true
    # Events and waiting reasons say why a pod did not start, without its output.
    kubectl get events --all-namespaces --sort-by=.lastTimestamp || true
    kubectl get pods --all-namespaces -o json | jq -r '.items[] | select(.status.phase != "Succeeded")
      | [(.status.initContainerStatuses // [])[], (.status.containerStatuses // [])[]
        | select(.state.waiting) | .name + "=" + .state.waiting.reason] as $waiting
      | select($waiting | length > 0)
      | .metadata.namespace + "/" + .metadata.name + " " + ($waiting | join(" "))' || true
  fi
  # Let the image builds end, so that no image appears after the removal below.
  if [[ -n "$images_pid" ]]; then wait "$images_pid" || status=1; fi
  phase 'tear down cluster, registry and Compose project'
  if [[ -x "$k3d" ]]; then
    "$k3d" cluster delete "$cluster" || status=1
    "$k3d" registry delete "k3d-$registry" || status=1
  fi
  bash "$recipe/tests/cleanup-preview.sh" "$RSTACK_DEV_STATE_DIR" || status=1
  "${compose[@]}" --profile setup down --volumes --remove-orphans || status=1
  if ((${#built_images[@]})); then docker image rm "${built_images[@]}" || status=1; fi
  if ((status == 0)); then
    sudo -n chown -R --no-dereference "$REFERENCE_UID:$REFERENCE_GID" "$scratch" &&
      python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$scratch" || status=1
    phase 'complete'
  else
    printf 'Chart cluster run failed. Private inputs are in %s.\n' "$scratch" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

phase 'install pinned Helm and k3d'
bash "$repo/deploy/bin/install-helm.sh" "$tools"
helm="$tools/helm"
curl --fail --silent --show-error --location --proto '=https' --output "$k3d" \
  "https://github.com/k3d-io/k3d/releases/download/$k3d_version/k3d-linux-amd64"
printf '%s  %s\n' "$k3d_sha256" "$k3d" | sha256sum --check --strict --quiet
chmod 0755 "$k3d"

phase 'start the image builds'
# The images need only the executables and the recipe, so they build beside the
# issuer and database set-up. The image phase waits for them.
# Use the release selector with only the CI binaries this preview runs.
# The cluster receipt identifies these reduced Ubuntu builds separately.
ci_image() {
  local name=$1 context="$scratch/image-$1" entrypoint=$2 binary
  shift 2
  install -d "$context"
  install -m 0755 "$artifacts/$entrypoint" "$context/$name"
  for binary in "$@"; do
    install -m 0755 "$artifacts/$binary" "$context/$binary"
  done
  docker build --quiet --tag "one-host-$name-$suffix" --file - "$context" >/dev/null <<EOF
FROM $ubuntu_image
COPY . /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/$name"]
EOF
}
built_images+=("one-host-"{registry-service-runtime,registry-service-tools,registry-session,host}"-$suffix")
(
  ci_image registry-service-runtime service-entrypoint breg casework
  ci_image registry-service-tools service-entrypoint bregctl caseworkctl
  ci_image registry-session registry-session
  docker build --quiet --build-arg FUNCTIONS_HOST_VERSION=0.57.0 \
    --tag "one-host-host-$suffix" "$recipe" >/dev/null
  docker pull --quiet "$k3s_image"
) >"$scratch/images.log" 2>&1 &
images_pid=$!

phase 'stage the preview client'
preview="$scratch/preview"
cp -R "$repo/products/platform/examples/service-previews/business-registration" "$preview"
node "$recipe/tests/claim-config.mjs" "$yaml" "$preview"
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
# Postgres.js is an ESM driver bundled into the test handler only.
npm install --prefix "$preview" --save-exact --ignore-scripts --no-audit --no-fund postgres@3.4.9
npm install --prefix "$preview" --save-dev --save-exact --ignore-scripts --no-audit --no-fund @types/node@24.10.1

phase 'prepare synthetic inputs as the Compose recipe does'
install -d "$REFERENCE_CONFIG"/{app-tls,issuer-tls,postgres/schema,trust,browser-passwords,relay}
install -d "$REFERENCE_CONFIG"/{session/secrets,session/audit,breg/audit,breg/runtime,casework/audit,casework/runtime,casework/project}
install -d "$REFERENCE_CONFIG"/{thunderid/bootstrap-secrets,thunderid/secrets,gateway,gateway-checked}
ca="$scratch/reference-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=Chart cluster smoke CA' \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$ca.key" -out "$ca.pem" 2>"$scratch/tls.log"
sign_leaf() {
  local csr=$1 output=$2 san=$3
  openssl x509 -req -in "$csr" -CA "$ca.pem" -CAkey "$ca.key" -days 2 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' "$san") \
    -out "$output" 2>>"$scratch/tls.log"
}
issue() {
  local directory=$1 name=$2 san=$3
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" \
    -keyout "$directory/$name.key" -out "$scratch/$name.csr" 2>>"$scratch/tls.log"
  sign_leaf "$scratch/$name.csr" "$directory/$name.crt" "$san"
}
issue "$REFERENCE_CONFIG/app-tls" app IP:127.0.0.1
issue "$REFERENCE_CONFIG/issuer-tls" issuer DNS:identity.reference.test
issue "$REFERENCE_CONFIG/postgres" server DNS:postgres
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/https-ca.pem"
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/postgres-ca.pem"
chmod 0755 "$REFERENCE_CONFIG/trust"
node "$recipe/tests/prepare-inputs.mjs" casework "$REFERENCE_CONFIG" "$yaml" "$preview/project"
node "$here/prepare-review.mjs" "$yaml" "$recipe" "$repo/products/breg/acceptance/reviewed-evidence-journey" \
  "$preview/project" "$REFERENCE_CONFIG"

node "$here/prepare-connections.mjs" "$yaml" "$preview" "$REFERENCE_CONFIG/session.yaml" "$ca.pem"

phase 'start PostgreSQL and package BReg'
for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  "${run[@]}" --no-deps --entrypoint cat thunderid-setup "dbscripts/${schema#*:}/postgres.sql" \
    >"$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql"
done
sudo -n chown -R 999:999 "$REFERENCE_CONFIG/postgres"
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/postgres"
"${compose[@]}" up --detach --wait --wait-timeout 60 postgres
# Create a dedicated database and role and write the credential without logging it.
"${compose[@]}" exec -T --user postgres postgres psql --no-psqlrc --quiet --tuples-only --no-align \
  --set ON_ERROR_STOP=1 --username postgres --dbname postgres >"$scratch/connection-credentials.json" <<'SQL'
SET log_min_error_statement = panic;
SELECT replace(gen_random_uuid()::text, '-', '') || '@:/%' AS password \gset
CREATE ROLE chart_connection LOGIN PASSWORD :'password';
CREATE DATABASE chart_connection OWNER chart_connection;
SELECT json_build_object('user', 'chart_connection', 'password', :'password');
SQL
rehearse() {
  "${run[@]}" --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro" --volume "$scratch/rehearsal:/run/rehearsal" \
    --volume "$preview/project:/run/project:ro" breg-admin "$@"
}
install -d "$scratch/rehearsal"
rehearse provision /run/project --posture production --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url
rehearse test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json
rehearse package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
  --output /run/rehearsal/build --format json >"$scratch/package.json"
package_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$scratch/package.json")
cp -R "$scratch/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"

phase 'generate the issuer inputs and check the Session functions'
generated="$scratch/identity"
# As the identity guide directs: the generated deployment beside the project's service.yaml.
install -m 0600 "$REFERENCE_CONFIG/identity-deployment.yaml" "$preview/"
cp -R "$REFERENCE_CONFIG/review-keys" "$preview/"
"$artifacts/rstack" identity generate thunderid --deployment "$preview/identity-deployment.yaml" \
  --breg-project "$preview/project" --breg-runtime-config "$REFERENCE_CONFIG/breg/identity-runtime.yaml" \
  --casework-project "$REFERENCE_CONFIG/casework/project" --casework-runtime-config "$REFERENCE_CONFIG/casework/identity-runtime.yaml" \
  --breg-production --expected-issuer https://identity.reference.test:9443 --output "$generated"

phase 'pair the declared Casework project with the BReg package'
node --input-type=module - "$yaml" "$generated/identity-receipt.json" "$preview/casework" \
  "$REFERENCE_CONFIG/breg/admin/package" <<'JS'
import { copyFile, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, receipt, project, bregPackage] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const { clients } = JSON.parse(await readFile(receipt, 'utf8'))
const producer = clients['registry-producer']
if (producer?.kind !== 'machine' || !producer.sub) throw new Error('The Casework fixture has no machine subject.')
const policy = join(project, 'casework.yaml')
const declaration = parse(await readFile(policy, 'utf8'))
declaration.trustedProducers.registry.subject = producer.sub
const exported = JSON.parse(await readFile(join(bregPackage, 'generated/review-context-schemas/index.json'), 'utf8'))
const { id, revision, digest, path } = exported['correct-status']
if (!/^generated\/review-context-schemas\/[a-z0-9-]+[.]schema[.]json$/u.test(path)) {
  throw new Error('The compiled BReg package does not name the review context schema.')
}
await copyFile(join(bregPackage, path), join(project, 'schemas/status.schema.json'))
declaration.reviewPolicies['status-review'].context.contract = { id, revision, schemaDigest: digest }
await writeFile(policy, stringify(declaration))
JS
"$artifacts/caseworkctl" provider pair "$preview/casework" --provider-id registry \
  --breg-package "$REFERENCE_CONFIG/breg/admin/package" --action-id correct-status \
  --bregctl-bin "$artifacts/bregctl" --apply
"$artifacts/caseworkctl" package "$preview/casework" --posture production \
  --output "$REFERENCE_CONFIG/casework/admin/package" --format json >"$scratch/casework-package.json"
casework_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$scratch/casework-package.json")
# Add only the stream fixtures so --check still catches drift in the original Session entries.
"$artifacts/rstack" service session-functions --service "$preview/service.yaml" --session "$REFERENCE_CONFIG/session.yaml" \
  --identity "$generated/identity-receipt.json" |
  node --input-type=module -e '
    import { readFileSync, writeFileSync } from "node:fs"
    import { pathToFileURL } from "node:url"
    const [yaml, bundle, session] = process.argv.slice(1)
    const { parse, stringify } = await import(pathToFileURL(yaml))
    const { businessStreamNames } = await import(pathToFileURL(bundle))
    const runtime = parse(readFileSync(session, "utf8"))
    const generated = parse(readFileSync(0, "utf8")).functions.entries
    const { entries } = runtime.functions
    for (const name of businessStreamNames) {
      if (!Object.hasOwn(entries, name)) entries[name] = generated[name]
    }
    writeFileSync(session, stringify(runtime))
  ' "$yaml" "$recipe/tests/service-bundle.mjs" "$REFERENCE_CONFIG/session.yaml"
"$artifacts/rstack" service session-functions --service "$preview/service.yaml" --session "$REFERENCE_CONFIG/session.yaml" \
  --identity "$generated/identity-receipt.json" --check

phase 'generate the Session runtime file and gateway from the Compose source'
one_host="$scratch/one-host"
# Session's functions door and BReg's runtime paths take the chart addresses.
python3 -I "$repo/deploy/one_host_config.py" --session-bin "$artifacts/registry-session" \
  --source "$REFERENCE_CONFIG/session.yaml" --chart-functions-door --chart-review-door --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 \
  --upstream reviewer-tasks=127.0.0.1:8500 --upstream admin-pages=127.0.0.1:8501 --upstream review-admin=127.0.0.1:8503 \
  --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key \
  --breg-runtime "$REFERENCE_CONFIG/breg/admin/runtime.yaml" \
  --identity-deployment "$REFERENCE_CONFIG/identity-deployment.yaml" --output "$one_host"
cmp "$one_host/identity-deployment.yaml" "$REFERENCE_CONFIG/identity-deployment.yaml" ||
  refuse 'The chart identity deployment differs from the Compose source.'

phase 'export the preview bundle'
if ! "$artifacts/rstack" dev export-preview "$preview" --output "$REGISTRY_FUNCTIONS_BUNDLE" --format json >"$scratch/export.json"; then
  jq -r '.error | if type == "string" then . else .message // "Preview export failed." end' "$scratch/export.json" >&2
  exit 1
fi
REGISTRY_FUNCTIONS_BUNDLE_SHA256=$(jq -er 'select(.status == "exported") | .bundleDigest | select(test("^[0-9a-f]{64}$"))' "$scratch/export.json")

phase 'start the issuer'
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
node "$recipe/merge-thunderid-deployment.mjs" "$yaml" "$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \
  "$generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"
# The same runtime file passes the identity receipt check too.
"$artifacts/registry-session" --runtime-config "$one_host/session.yaml" check --posture production \
  --format json --identity-receipt "$REFERENCE_CONFIG/thunderid/identity-receipt.json" |
  jq -e 'all(.diagnostics[]; .severity == "warning" and (.code == "platform.session-runtime.internal-door-unspecified" or .code == "platform.session-runtime.review-door-unspecified"))' >/dev/null
thunderid_inputs=("$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets})
sudo -n chown -R 10001:10001 "${thunderid_inputs[@]}"
sudo -n chmod -R u=rwX,go= "${thunderid_inputs[@]}"
"${run[@]}" thunderid-setup
install -d -m 0700 "$REFERENCE_CONFIG/thunderid/agent-secrets"
sudo -n cp "$REFERENCE_CONFIG/thunderid/bootstrap-secrets/ADMIN_PASSWORD" "$REFERENCE_CONFIG/thunderid/agent-secrets/"
for secret in DB_CONFIG_PASSWORD REGISTRAR_CLIENT_SECRET REGISTRAR_PASSWORD SECOND_REGISTRAR_PASSWORD CASEWORK_ADMIN_CLIENT_SECRET ADMIN_REVIEW_PASSWORD; do
  sudo -n cp "$REFERENCE_CONFIG/thunderid/secrets/$secret" "$REFERENCE_CONFIG/thunderid/agent-secrets/"
done
agents=("$generated/registry-schema/agents/"*.yaml)
sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/agent-secrets" "$generated/registry-schema/agent-type.yaml" "${agents[@]}"
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/thunderid/agent-secrets"
agent_mounts=()
for agent in "${!agents[@]}"; do
  agent_mounts+=(--volume "${agents[$agent]}:/opt/thunderid/bootstrap/8$agent-registry-agent.yaml:ro")
done
"${run[@]}" --volume "$REFERENCE_CONFIG/thunderid/deployment.yaml:/opt/thunderid/deployment.yaml:ro" \
  --volume "$REFERENCE_CONFIG/thunderid/resources:/opt/thunderid/config/resources:ro" \
  --volume "$REFERENCE_CONFIG/thunderid/agent-secrets:/run/identity-secrets:ro" \
  --volume "$generated/registry-schema/agent-type.yaml:/opt/thunderid/bootstrap/70-registry-agent-type.yaml:ro" \
  "${agent_mounts[@]}" thunderid-setup setup-casework
"${compose[@]}" up --detach --wait --wait-timeout 90 thunderid identity-gateway edge

phase 'provision the BReg database and roles'
"${run[@]}" breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package

phase 'provision and activate Casework'
casework_admin=(docker run --rm --user "$REFERENCE_UID:$REFERENCE_GID" --read-only --cap-drop ALL
  --security-opt no-new-privileges:true --network "${project}_database"
  --volume "$artifacts/caseworkctl:/opt/native/caseworkctl:ro"
  --volume "$REFERENCE_CONFIG/casework/admin:/run/casework:ro"
  --volume "$REFERENCE_CONFIG/casework/audit:/var/lib/casework"
  --entrypoint /opt/native/caseworkctl "$ubuntu_image")
"${casework_admin[@]}" provision --posture production --runtime-config /run/casework/runtime.yaml \
  --admin-url-file /run/casework/secrets/admin-database-url
"${casework_admin[@]}" apply --posture production --runtime-config /run/casework/runtime.yaml

phase 'build the CI-profile images and the host image'
"$k3d" registry create "$registry" --port "127.0.0.1:$registry_port"
# Prints the pushed digest. The caller records the tag for cleanup.
push() {
  local name=$1 reference
  docker tag "$2" "127.0.0.1:$registry_port/one-host/$name:ci"
  docker push --quiet "127.0.0.1:$registry_port/one-host/$name:ci" >/dev/null
  reference=$(docker image inspect "127.0.0.1:$registry_port/one-host/$name:ci" |
    jq -er --arg prefix "127.0.0.1:$registry_port/one-host/$name@" '.[0].RepoDigests[] | select(startswith($prefix))')
  printf '%s\n' "${reference##*@}"
}
wait "$images_pid" || {
  cat "$scratch/images.log" >&2
  refuse 'An image did not build.'
}
images_pid=
test "$(docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges "one-host-host-$suffix" --version)" = "functions-host 0.57.0"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --entrypoint /usr/local/bin/node "one-host-host-$suffix" --input-type=module -e '
    import assert from "node:assert/strict"
    import { existsSync } from "node:fs"
    assert.equal(process.getuid(), 65532)
    assert.equal(process.getgid(), 65532)
    for (const path of ["/bin/sh", "/bin/bash", "/sbin/apk", "/usr/local/bin/npm", "/usr/local/bin/yarn"]) {
      assert.equal(existsSync(path), false, path)
    }
    await import("srvx")
    await import("undici")
  '
host_digest=$(docker run --rm --network none --user "$REFERENCE_UID:$REFERENCE_GID" --mount "type=bind,source=$REGISTRY_FUNCTIONS_BUNDLE,target=/run/bundle,readonly" \
  "one-host-host-$suffix" --digest /run/bundle)
[[ "$host_digest" == "$REGISTRY_FUNCTIONS_BUNDLE_SHA256" ]] || refuse 'The host bundle digest differs from the preview export.'
runtime_digest=$(push registry-service-runtime "one-host-registry-service-runtime-$suffix")
tools_digest=$(push registry-service-tools "one-host-registry-service-tools-$suffix")
runtime_image="k3d-$registry:$registry_port/one-host/registry-service-runtime@$runtime_digest"
tools_image="k3d-$registry:$registry_port/one-host/registry-service-tools@$tools_digest"
session_digest=$(push session "one-host-registry-session-$suffix")
host_image_digest=$(push host "one-host-host-$suffix")
built_images+=("127.0.0.1:$registry_port/one-host/"{registry-service-runtime,registry-service-tools,session,host}:ci)

phase 'create the cluster on the issuer and database networks'
"$k3d" cluster create "$cluster" --image "$k3s_image" --network "${project}_ingress" --no-lb \
  --registry-use "k3d-$registry:$registry_port" --k3s-arg '--disable=traefik@server:0' --wait --timeout 180s \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false
"$k3d" kubeconfig get "$cluster" >"$KUBECONFIG"
# A pod starts only once the node has the pause image and pod networking; the CoreDNS pod
# proves both. It exists only after k3s deploys it, and kubectl wait fails at once before then.
deadline=$((SECONDS + 60))
until [[ -n "$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o name 2>/dev/null)" ]]; do
  ((SECONDS < deadline)) || refuse 'The cluster did not start CoreDNS.'
  sleep 1
done
kubectl -n kube-system wait --for=condition=Ready pod -l k8s-app=kube-dns --timeout=180s ||
  refuse 'The cluster did not start CoreDNS.'
node_container="k3d-$cluster-server-0"
docker network connect "${project}_database" "$node_container"
container_ip() {
  docker inspect --format "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" \
    "$("${compose[@]}" ps --quiet "$1")"
}
edge_ip=$(container_ip edge "${project}_ingress")
postgres_ip=$(container_ip postgres "${project}_database")
[[ "$edge_ip" =~ ^[0-9.]+$ && "$postgres_ip" =~ ^[0-9.]+$ ]] || refuse 'Could not read the issuer and database addresses.'
# Add the discovered database IP SAN to the PostgreSQL server certificate and reload TLS in place.
sign_leaf "$scratch/server.csr" "$scratch/postgres-server.crt" "DNS:postgres,IP:$postgres_ip"
sudo -n install -o 999 -g 999 -m 0600 "$scratch/postgres-server.crt" "$REFERENCE_CONFIG/postgres/server.crt"
reloaded=$("${compose[@]}" exec -T --user postgres postgres psql --no-psqlrc --quiet --tuples-only --no-align \
  --set ON_ERROR_STOP=1 --username postgres --dbname postgres --command 'SELECT pg_reload_conf();')
[[ "$reloaded" == t ]] || refuse 'Could not reload the PostgreSQL TLS configuration.'

phase 'generate the Helm service bundle'
bundle_values="$scratch/bundle-values.json"
jq -n \
  --arg busybox "$busybox_repository" --arg busybox_digest "$busybox_digest" \
  --arg envoy "$envoy_repository" --arg envoy_digest "$envoy_digest" \
  --arg registry "k3d-$registry:$registry_port/one-host" \
  --arg session_digest "$session_digest" --arg host_digest "$host_image_digest" \
  --arg casework_digest "$casework_digest" \
  --arg package_digest "$package_digest" \
  --arg edge "$edge_ip" --arg postgres "$postgres_ip" --arg release "$release" '
  def issuer: {ip: $edge, hostnames: ["identity.reference.test"]};
  def egress($ip; $port): {to: {ipBlock: {cidr: ($ip + "/32")}}, ports: [{protocol: "TCP", port: $port}]};
  def component($name): {podSelector: {matchLabels: {
    "app.kubernetes.io/instance": $release, "app.kubernetes.io/component": $name
  }}};
  def productEgress($name; $port): {to: component($name), ports: [{protocol: "TCP", port: $port}]};
  {
    staging: {image: {repository: $busybox, digest: $busybox_digest}},
    envoy: {image: {repository: $envoy, digest: $envoy_digest}},
    breg: {
      enabled: true, serve: true,
      runtimeConfig: {configMapName: "breg-runtime"},
      runtimeSecrets: {secretName: "breg-runtime-inputs"},
      migrationSecrets: {secretName: "breg-migration-inputs"},
      caBundleKey: "https-ca.pem",
      package: {existingClaim: "breg-package", expectedDigest: $package_digest},
      audit: {existingClaim: "breg-audit"},
      hostAliases: [issuer, {ip: $postgres, hostnames: ["postgres"]}],
      networkPolicy: {ingress: [component("casework")],
        dependencyEgress: [egress($postgres; 5432), egress($edge; 9443), productEgress("casework"; 8100)]}
    },
    casework: {
      enabled: true, serve: true,
      runtimeConfig: {configMapName: "casework-runtime"},
      runtimeSecrets: {secretName: "casework-runtime-inputs"},
      migrationSecrets: {secretName: "casework-migration-inputs"},
      caBundleKey: "https-ca.pem",
      package: {existingClaim: "casework-package", expectedDigest: $casework_digest},
      audit: {existingClaim: "casework-audit"},
      hostAliases: [issuer, {ip: $postgres, hostnames: ["postgres"]}],
      networkPolicy: {ingress: [component("breg")],
        dependencyEgress: [egress($postgres; 5432), egress($edge; 9443)],
        bregContextEgress: [productEgress("breg"; 8080)]}
    },
    session: {
      enabled: true, serve: true,
      image: {repository: ($registry + "/session"), digest: $session_digest},
      reviewDoor: {enabled: true},
      runtimeConfig: {configMapName: "one-host-gateway"},
      runtimeSecrets: {secretName: "session-runtime-inputs"},
      caBundleKey: "https-ca.pem",
      audit: {existingClaim: "session-audit"},
      gateway: {config: {configMapName: "one-host-gateway"}, tls: {secretName: "session-gateway-tls"}},
      upstreams: [
        {cluster: "registry", listenPort: 8100, target: "breg"},
        {cluster: "pages", listenPort: 8200, target: "pages"},
        {cluster: "reviewer-tasks", listenPort: 8500, target: "casework"},
        {cluster: "admin-pages", listenPort: 8501, target: "pages"},
        {cluster: "review-admin", listenPort: 8503, target: "casework"},
        {cluster: "functions", listenPort: 8300, target: "functions"}
      ],
      hostAliases: [issuer, {ip: $postgres, hostnames: ["postgres"]}],
      networkPolicy: {dependencyEgress: [egress($postgres; 5432), egress($edge; 9443)]}
    },
    functions: {
      provided: {host: $postgres, secretName: "functions-provided", caBundleKey: "postgres-ca.pem"},
      connections: {
        ledger: {host: $postgres, port: 5432, database: "chart_connection", secretName: "chart-connection", caBundleKey: "postgres-ca.pem"},
        journal: {provided: true},
        issuer: {host: $edge, port: 9443}
      }
    },
    application: {
      enabled: true, serve: true, publicOrigin: "https://127.0.0.1:8443",
      image: {repository: ($registry + "/host"), digest: $host_digest},
      bundle: {existingClaim: "bundle"},
      networkPolicy: {clusterCidrs: ["10.42.0.0/16", "10.43.0.0/16"]}
    }
  }' >"$bundle_values"
generate_helm_bundle() {
  python3 -B "$repo/deploy/helm_service_bundle.py" \
    --service "$preview/service.yaml" --values "$bundle_values" \
    --service-runtime-image "$runtime_image" --service-tools-image "$tools_image" \
    --session-runtime "$REFERENCE_CONFIG/session.yaml" --identity-receipt "$generated/identity-receipt.json" \
    --preview-bundle "$REGISTRY_FUNCTIONS_BUNDLE" --preview-report "$scratch/export.json" \
    --namespace "$namespace" --release "$release" --database-id "$1" \
    --output "$2" --rstack-bin "$artifacts/rstack" --session-bin "$artifacts/registry-session" \
    --helm-bin "$helm"
}
helm_bundle="$scratch/helm-bundle"
generate_helm_bundle business-registration "$helm_bundle"
helm_bundle_sha256=$(sha256sum "$helm_bundle/bundle.json" | cut -d' ' -f1)
diff -qr "$REGISTRY_FUNCTIONS_BUNDLE" "$helm_bundle/application" >/dev/null ||
  refuse 'The generated application differs from the exported preview bundle.'
for file in session.yaml envoy.json; do
  jq -erj --arg file "$file" '
    select(.kind == "List")
    | [.items[] | select(.kind == "ConfigMap") | .data[$file] | select(type == "string")]
    | select(length == 1) | .[0]
  ' "$helm_bundle/configmaps.json" >"$scratch/generated-$file" ||
    refuse "The generated ConfigMaps must hold one $file."
  cmp -s "$one_host/$file" "$scratch/generated-$file" ||
    refuse "The generated $file differs from the independently checked one-host configuration."
done

phase 'stage the claims and inputs'
kubectl create namespace "$namespace"
kubectl label namespace "$namespace" pod-security.kubernetes.io/enforce=restricted
volume_root=/var/lib/one-host
docker exec "$node_container" mkdir -p "$volume_root"
docker cp "$REFERENCE_CONFIG/breg/admin/package" "$node_container:$volume_root/breg-package"
docker cp "$REFERENCE_CONFIG/casework/admin/package" "$node_container:$volume_root/casework-package"
docker cp "$helm_bundle/application" "$node_container:$volume_root/bundle"
docker exec "$node_container" sh -ec "
  mkdir -m 0700 $volume_root/breg-audit $volume_root/session-audit $volume_root/casework-audit
  chown -R 65532:65532 $volume_root/breg-package $volume_root/breg-audit $volume_root/session-audit $volume_root/casework-package $volume_root/casework-audit
  chown -R 1000:1000 $volume_root/bundle
  chmod -R go-w $volume_root/breg-package $volume_root/bundle"
for claim in breg-package breg-audit casework-package casework-audit session-audit bundle; do
  access=ReadWriteOnce
  kubectl apply -f - <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $namespace-$claim
spec:
  capacity: {storage: 1Gi}
  accessModes: [$access]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  claimRef: {namespace: $namespace, name: $claim}
  hostPath: {path: $volume_root/$claim, type: Directory}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $claim
  namespace: $namespace
spec:
  accessModes: [$access]
  storageClassName: ""
  volumeName: $namespace-$claim
  resources: {requests: {storage: 1Gi}}
EOF
done
secrets="$REFERENCE_CONFIG/breg/admin/secrets"
# As the deployment guide does: the serving runtime file pins the built package.
serving_runtime="$scratch/breg-serving-runtime.yaml"
node --input-type=module - "$yaml" "$one_host/breg-runtime.yaml" "$package_digest" "$serving_runtime" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
const [yaml, source, digest, output] = process.argv.slice(2)
const { parseDocument } = await import(pathToFileURL(yaml))
const runtime = parseDocument(await readFile(source, 'utf8'))
runtime.setIn(['package', 'expectedDigest'], digest)
await writeFile(output, runtime.toString({ flowCollectionPadding: false }), { flag: 'wx' })
JS
kubectl -n "$namespace" create configmap breg-runtime --from-file=runtime.yaml="$serving_runtime"
kubectl -n "$namespace" create secret generic breg-runtime-inputs \
  --from-file="$secrets/runtime-database-url" --from-file="$secrets/database-ca" \
  --from-file="$secrets/audit-key" --from-file="$secrets/cursor-key" \
  --from-file="$secrets/producer-client-id" --from-file="$secrets/producer-jwk" \
  --from-file=https-ca.pem="$REFERENCE_CONFIG/trust/https-ca.pem"
kubectl -n "$namespace" create secret generic breg-migration-inputs --from-file="$secrets/migration-database-url"
casework_secrets="$REFERENCE_CONFIG/casework/admin/secrets"
node --input-type=module - "$yaml" "$REFERENCE_CONFIG/casework/admin/runtime.yaml" "$casework_digest" "$scratch/casework-serving-runtime.yaml" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
const [yaml, source, digest, output] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const runtime = parse(await readFile(source, 'utf8'))
Object.assign(runtime.listener, { bind: '0.0.0.0:8100', networkExposure: 'container-private' })
Object.assign(runtime.package, { root: '/var/lib/registry-casework/package', expectedDigest: digest })
runtime.secretProviders.file.root = '/etc/registry-casework/secrets'
runtime.audit.path = '/var/lib/registry-casework/audit/casework.ndjson'
await writeFile(output, stringify(runtime), { flag: 'wx' })
JS
kubectl -n "$namespace" create configmap casework-runtime --from-file=runtime.yaml="$scratch/casework-serving-runtime.yaml"
kubectl -n "$namespace" create secret generic casework-runtime-inputs \
  --from-file="$casework_secrets/runtime-database-url" --from-file="$casework_secrets/database-ca" \
  --from-file="$casework_secrets/audit-key" --from-file=https-ca.pem="$REFERENCE_CONFIG/trust/https-ca.pem" \
  --from-file="$casework_secrets/context-client-id" --from-file="$casework_secrets/context-client-key"
kubectl -n "$namespace" create secret generic casework-migration-inputs --from-file="$casework_secrets/migration-database-url"
kubectl -n "$namespace" create secret generic session-runtime-inputs \
  --from-file="$REFERENCE_CONFIG/session/secrets/registrar-client" \
  --from-file="$REFERENCE_CONFIG/session/secrets/audit-key" \
  --from-file="$REFERENCE_CONFIG/session/secrets/call-context.jwk" \
  --from-file="$REFERENCE_CONFIG/session/secrets/admin-client" \
  --from-file="$REFERENCE_CONFIG/session/secrets/migration-database-url" \
  --from-file="$REFERENCE_CONFIG/session/secrets/runtime-database-url" \
  --from-file="$REFERENCE_CONFIG/session/secrets/database-ca" \
  --from-file="$REFERENCE_CONFIG/session/secrets/sealing-key" \
  --from-file=https-ca.pem="$REFERENCE_CONFIG/trust/https-ca.pem"
kubectl -n "$namespace" create secret generic session-gateway-tls \
  --from-file=app.crt="$REFERENCE_CONFIG/app-tls/app.crt" --from-file=app.key="$REFERENCE_CONFIG/app-tls/app.key"

kubectl -n "$namespace" create secret generic chart-connection \
  --from-file=credentials.json="$scratch/connection-credentials.json" \
  --from-file=postgres-ca.pem="$REFERENCE_CONFIG/trust/postgres-ca.pem"

operator_cli=(python3 -B "$repo/deploy/stack_operator.py" --helm-bin "$helm" --kube-context "k3d-$cluster")

phase 'refuse a reviewed database ID that differs from the BReg runtime'
mismatched_bundle="$scratch/mismatched-helm-bundle"
generate_helm_bundle other-business-registry "$mismatched_bundle"
mismatched_digest=$(sha256sum "$mismatched_bundle/bundle.json" | cut -d' ' -f1)
if "${operator_cli[@]}" --bundle "$mismatched_bundle" --bundle-manifest-sha256 "$mismatched_digest" \
  install --operator-reference chart-cluster-mismatch >"$scratch/database-mismatch.log" 2>&1; then
  refuse 'The operator accepted a reviewed database ID that differs from the BReg runtime.'
fi
if ! grep -q 'apply[.]database[.]expected-id-mismatch' "$scratch/database-mismatch.log"; then
  refuse 'The install did not report the expected database identity refusal.'
fi
gateway_configmap=$(kubectl -n "$namespace" get configmap one-host-gateway --ignore-not-found -o name)
[[ -z "$gateway_configmap" ]] || refuse 'The refused install staged the generated gateway ConfigMap.'
installed_release=$("$helm" --kube-context "k3d-$cluster" --namespace "$namespace" list --filter "^$release$" --short)
[[ -z "$installed_release" ]] || refuse 'The refused install created a Helm release.'
activation_jobs=$(kubectl -n "$namespace" get jobs -l registry.stack/operation=apply-initial -o name)
[[ -z "$activation_jobs" ]] || refuse 'The refused install started an activation Job.'

phase 'provision the journal before installing the release'
"$artifacts/rstack" service provision --manifest "$helm_bundle/application/manifest.json" \
  --provided journal --print-sql --credential-directory "$scratch/credentials" >"$scratch/provision-functions.sql"
kubectl -n "$namespace" create secret generic functions-provided \
  --from-file="$scratch/credentials/" --from-file=postgres-ca.pem="$REFERENCE_CONFIG/trust/postgres-ca.pem"
# The Job inherits BReg's host alias for the Compose server named in this file.
kubectl -n "$namespace" create secret generic functions-database-admin --from-file="$secrets/admin-database-url"
journal_database=db_register_business_journal_bf01c949850a2372
journal_role=rw_register_business_journal_bf01c949850a2372

# Only save a Job report after checking the whole stream, including warnings.
check_connection_log() {
  jq -Rejs --rawfile admin "$secrets/admin-database-url" \
    --slurpfile ledger "$scratch/connection-credentials.json" \
    --slurpfile journal "$scratch/credentials/connection-journal" \
    --slurpfile rotated "${rotated_journal:-/dev/null}" '
      . as $log |
      ($admin | capture("^postgresql://[^:]+:(?<password>[^@]+)@").password) as $password |
      select(all($admin, $password, $ledger[0].password, $journal[0].password, $rotated[].password;
        . as $value | ($log | contains($value) or contains($value | @uri)) | not))
    ' >"$1" 2>/dev/null
}

check_serving_logs() {
  kubectl -n "$namespace" logs -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component in (application,connection)" \
    --all-containers --tail=-1 2>/dev/null | check_connection_log /dev/null ||
    refuse 'Could not verify the application and relay logs are free of connection credentials.'
}

check_journal_report() {
  # kubectl combines the warning on stderr with the multi-line JSON report.
  jq -Rse --arg expected "$1" --arg database "$journal_database" --arg role "$journal_role" '
    split("\n") as $lines |
    ($lines | map(select(startswith("warning: ") | not)) | join("\n") | fromjson) |
    def journal: .connection == "journal" and .database == $database and .role == $role;
    .status == "complete" and
    if $expected == "retained" then
      .databases == [] and any(.retained[]; journal) and
      any(.diagnostics[]; .code == "platform.provision.database-retained" and .severity == "warning") and
      any($lines[]; startswith("warning: ") and contains($database) and contains("platform.provision.database-retained"))
    else
      (.databases | length == 1) and (.databases[0] | journal and
        any(.statements[]; .step == "role.function" and .outcome == $expected) and
        any(.statements[]; .step == "database.create" and .outcome == $expected) and
        ($expected == "created" or all(.statements[]; .outcome != "created")))
    end
  ' "$2" >/dev/null 2>&1
}

provision_journal() {
  local operation=$1 expected=$2 values=$3 wait_status=0
  local job="job/operation-registry-stack-functions-$operation"
  "$helm" template operation "$helm_bundle/chart" --namespace "$namespace" --values "$values" \
    --set-string functions.provided.operation.name="$operation" \
    --set-string functions.provided.operation.adminSecretName=functions-database-admin \
    --show-only templates/functions-operation-job.yaml |
    kubectl -n "$namespace" apply -f -
  kubectl -n "$namespace" wait --for=condition=complete --timeout=600s "$job" || wait_status=$?
  kubectl -n "$namespace" logs "$job" --all-containers --tail=-1 2>/dev/null |
    check_connection_log "$scratch/$operation.log" ||
    refuse "Could not verify the $operation log is free of connection credentials."
  ((wait_status == 0)) || refuse "The $operation Job did not complete."
  check_journal_report "$expected" "$scratch/$operation.log" ||
    refuse "Expected $operation to report the journal role and database as $expected."
}
provision_journal provision-001 created "$helm_bundle/values.json"

phase 'check the active Casework package with the shared tools image'
"$helm" template operation "$helm_bundle/chart" --namespace "$namespace" --values "$helm_bundle/values.json" \
  --set breg.serve=false,casework.serve=false,session.serve=false,application.serve=false \
  --set casework.operation.enabled=true,casework.operation.kind=plan,casework.operation.name=check \
  --show-only templates/casework-operation-job.yaml |
  kubectl -n "$namespace" apply -f -
kubectl -n "$namespace" wait --for=condition=complete --timeout=180s job/operation-registry-stack-casework-check

phase 'install with the operator'
operator=("${operator_cli[@]}" --bundle "$helm_bundle" --bundle-manifest-sha256 "$helm_bundle_sha256")
"${operator[@]}" install --operator-reference chart-cluster-run

phase 'verify the selected commands on the installed Deployments and completed Jobs'
kubectl -n "$namespace" get deployments,jobs -o json |
  jq -e --arg runtime "$runtime_image" --arg tools "$tools_image" --arg package "$package_digest" \
    -f "$here/check-service-jobs.jq" >/dev/null ||
  refuse 'The CI workloads did not run the expected shared image digests and command arguments.'

phase 'status, stop and reopen with the operator'
"${operator[@]}" status
check_serving_logs
"${operator[@]}" stop
"${operator[@]}" install
kubectl -n "$namespace" rollout status deployment \
  -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=connection" --timeout=90s

phase 'check the application Pod has only its connection files'
application_selector="app.kubernetes.io/instance=$release,app.kubernetes.io/component=application"
application_pod=$(kubectl -n "$namespace" get pods -l "$application_selector" -o json |
  jq -er '[.items[] | select(.metadata.deletionTimestamp == null)] | select(length == 1) | .[0]
    | select(.spec | tostring | contains("functions-database-admin") | not) | .metadata.name') ||
  refuse 'Expected an application Pod without the administrator Secret.'
kubectl -n "$namespace" exec "$application_pod" -c application -- node -e '
  const files = require("node:fs").readdirSync("/run/secrets/functions").sort()
  const expected = ["connection-journal", "connection-journal-ca.pem", "connection-ledger", "connection-ledger-ca.pem"]
  if (!require("node:util").isDeepStrictEqual(files, expected)) process.exit(1)
' || refuse 'The application Pod has unexpected connection files.'

phase 'connect the review fixture to the chart Services'
# The application clients permit HTTP on loopback. These test relays proxy
# only the selected product Services and leave chart ingress/egress in force.
review_relay() {
  local deployment="$release-registry-stack-$1" name="$1-review-relay"
  shift
  jq -n --args '
    def socket($address; $port): {socket_address: {address: $address, port_value: $port}};
    ($ARGS.positional | to_entries | map(.key as $index | (.value / ":") |
      {name: ("review_" + ($index | tostring)), bind: (.[0] | tonumber), host: .[1], port: (.[2] | tonumber)})) as $relays |
    {static_resources: {
      listeners: [$relays[] | {name, address: socket("127.0.0.1"; .bind),
        filter_chains: [{filters: [{name: "envoy.filters.network.tcp_proxy",
          typed_config: {"@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
            stat_prefix: .name, cluster: .name}}]}]}],
      clusters: [$relays[] | {name, type: "STRICT_DNS", connect_timeout: "2s",
        load_assignment: {cluster_name: .name, endpoints: [{lb_endpoints: [{endpoint: {address: socket(.host; .port)}}]}]}}]
    }}' -- "$@" >"$scratch/$name.json"
  kubectl -n "$namespace" create configmap "$name" --from-file=envoy.json="$scratch/$name.json"
  local patch
  patch=$(jq -nc --arg name "$name" --arg image "$envoy_repository@$envoy_digest" '{
    spec: {template: {spec: {
      containers: [{name: $name, image: $image, command: ["envoy"], args: ["-c", "/run/review/relay/envoy.json"],
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}},
        volumeMounts: [{name: $name, mountPath: "/run/review/relay", readOnly: true}]}],
      volumes: [{name: $name, configMap: {name: $name}}]
    }}}}')
  kubectl -n "$namespace" patch deployment "$deployment" --type=strategic -p "$patch"
  kubectl -n "$namespace" rollout status "deployment/$deployment" --timeout=90s
}
review_relay breg "8500:$release-registry-stack-casework:8100"
review_service="$release-registry-stack-session:8131"
review_relay casework "8102:$release-registry-stack-breg:8080" "8601:$review_service"

phase 'smoke through the gateway'
session_deployment="deployment/$release-registry-stack-session"
kubectl -n "$namespace" port-forward --address 127.0.0.1 "$session_deployment" 8443:8080 >"$scratch/port-forward.log" 2>&1 &
forward_pid=$!
deadline=$((SECONDS + 120))
until curl --silent --noproxy '*' --cacert "$REFERENCE_CONFIG/trust/https-ca.pem" --max-time 2 \
  --output /dev/null https://127.0.0.1:8443/session/me; do
  kill -0 "$forward_pid" 2>/dev/null || refuse 'The port-forward stopped.'
  ((SECONDS < deadline)) || refuse 'The gateway did not answer through the port-forward.'
  sleep 1
done
# The Compose recipe's own probe: issuer routes, signed-out refusals (401
# session.expired), the sign-in redirect and the undeclared function.
bash "$recipe/tests/smoke.sh" "$REFERENCE_CONFIG/trust/https-ca.pem"
node "$here/browser.mjs" "$playwright" "$REFERENCE_CONFIG" "$REGISTRY_FUNCTIONS_BUNDLE" \
  "$namespace" "$application_selector" >"$scratch/browser.json"
phase 'check the row the function wrote to the migrated journal over TLS'
read_journal_row() {
  "${compose[@]}" exec -T --user postgres postgres psql --no-psqlrc --quiet --tuples-only --no-align \
    --set ON_ERROR_STOP=1 --username postgres --dbname "$journal_database" \
    --command 'SELECT role_name, database_name, id FROM public.connection_proof;' 2>/dev/null ||
    refuse 'Could not read the journal proof.'
}
check_journal_row() {
  # A later function call can add a row. Match the original UUID and identity together.
  read_journal_row | grep -Fx "$journal_row" >/dev/null ||
    refuse 'The original journal row did not survive provisioning.'
}
journal_row=$(read_journal_row)
[[ "$journal_row" == "$journal_role|$journal_database|"* && "$journal_row" != *$'\n'* ]] ||
  refuse 'Expected one journal row with the provided identity.'

phase 'retry journal provisioning without creating anything'
provision_journal provision-002 present "$helm_bundle/values.json"
check_journal_row

phase 'check cross-database refusals while journal is still provided'
# Use the host image on the disposable database network. The application Pod
# cannot reach PostgreSQL directly. Only the expected server SQLSTATE counts.
expect_journal_refusal() {
  docker run --rm --network "${project}_database" --user "$REFERENCE_UID:$REFERENCE_GID" \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --volume "$scratch/credentials/connection-journal:/run/connection-journal:ro" \
    --volume "$REFERENCE_CONFIG/trust/postgres-ca.pem:/run/postgres-ca.pem:ro" \
    --entrypoint /usr/local/bin/node "one-host-host-$suffix" --input-type=module -e '
      import assert from "node:assert/strict"
      import { readFileSync } from "node:fs"
      import { Client } from "pg"
      const [database, code] = process.argv.slice(1)
      const { user, password } = JSON.parse(readFileSync("/run/connection-journal", "utf8"))
      const client = new Client({
        host: "postgres", database, user, password, connectionTimeoutMillis: 5000,
        ssl: { ca: readFileSync("/run/postgres-ca.pem"), rejectUnauthorized: true },
      })
      try {
        await assert.rejects(client.connect(), { code })
      } catch {
        // Keep driver errors out of container logs as well as the test output.
        process.exitCode = 1
      } finally {
        client.connection.stream.destroy()
      }
    ' "$1" "$2" >/dev/null 2>&1 ||
    refuse "Expected PostgreSQL to refuse the journal login to $1 with SQLSTATE $2."
}
expect_journal_refusal business 28000
expect_journal_refusal postgres 28000
expect_journal_refusal chart_connection 28000

phase 'rotate the journal credential and restart the application'
"$artifacts/rstack" service provision --manifest "$helm_bundle/application/manifest.json" \
  --provided journal --print-sql --credential-directory "$scratch/rotated" >/dev/null
rotated_journal="$scratch/rotated/connection-journal"
jq -n --rawfile journal "$rotated_journal" '{data: {"connection-journal": ($journal | @base64)}}' |
  kubectl -n "$namespace" patch secret functions-provided --type=merge --patch-file=/dev/stdin >/dev/null 2>&1 ||
  refuse 'Could not replace the journal key in the provided Secret.'
check_serving_logs
provision_journal provision-003 present "$helm_bundle/values.json"
application_deployment="deployment/$release-registry-stack-application"
kubectl -n "$namespace" rollout restart "$application_deployment"
kubectl -n "$namespace" rollout status "$application_deployment" --timeout=90s
expect_journal_refusal "$journal_database" 28P01

phase 'write through the restarted application and verify both journal rows'
# Repeat just the signed-in connection proof, without bootstrapping the review queue again.
node --input-type=module -e '
  import assert from "node:assert/strict"
  import { randomUUID } from "node:crypto"
  import { readFileSync } from "node:fs"
  import { join } from "node:path"
  import { pathToFileURL } from "node:url"
  const [fixture, config, ...composeArgs] = process.argv.slice(1)
  const { referenceHost, json } = await import(pathToFileURL(fixture))
  const { Browser } = referenceHost({ config, appPort: 8443, issuerPort: 9443, composeArgs })
  const registrar = new Browser()
  await registrar.signIn("/apply/", "reference-registrar",
    readFileSync(join(config, "browser-passwords", "REGISTRAR_PASSWORD"), "utf8").trim())
  const response = await registrar.app("/api/functions/register-business?connections-proof=1", {
    method: "POST", headers: { "Idempotency-Key": randomUUID() },
  })
  assert.equal(response.status, 200)
  assert.deepEqual(json(response), { postgresTls: true, wrongIdentityRefused: true, tcpTls: true })
' "$recipe/tests/reference-browser.mjs" "$REFERENCE_CONFIG" "${compose[@]:1}" >/dev/null 2>&1 ||
  refuse 'The signed-in function connection proof failed after rotation.'
check_journal_row
rotated_row=$(read_journal_row | grep -Fxv "$journal_row") ||
  refuse 'The function did not write another journal row after rotation.'
[[ "$rotated_row" == "$journal_role|$journal_database|"* && "$rotated_row" != *$'\n'* ]] ||
  refuse 'Expected one more journal row with the provided identity after rotation.'
check_serving_logs

phase 'check retention when journal is mapped by hand'
# Replace the entire mapping for this operation only. The Job never mounts the mapped credential.
jq --arg database "$journal_database" '
  .functions.connections.journal = (.functions.provided |
    {host, port: (.port // 5432), database: $database, secretName: "chart-journal", caBundleKey})
' "$helm_bundle/values.json" | provision_journal provision-004 retained -
check_journal_row

phase 'check the review door'
review_proposal=$(jq -er '.review.proposalId | select(test("^[a-f0-9-]{36}$"))' "$scratch/browser.json")
# shellcheck disable=SC2016 # Bash in Casework expands the validated proposal ID.
kubectl -n "$namespace" exec "deployment/$release-registry-stack-casework" -c casework -- \
  timeout 30s bash -ec '
    exec 3<>/dev/tcp/127.0.0.1/8601
    printf "GET /source/v1/proposals/%s/review-context?accessProfile=reviewer HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" "$1" >&3
    cat <&3
  ' probe "$review_proposal" | node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const answer = readFileSync(0, "utf8")
    assert.ok(/^HTTP\/1[.]1 403 /u.test(answer) && /^registry-session-answer: 1\r$/imu.test(answer)
      && /"code":"session[.]refused"/u.test(answer),
    "Session did not refuse the review-door read without a live reviewer bearer.")
  '
docker exec -u 65532:65532 "$node_container" cat "$volume_root/session-audit/audit.jsonl" |
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const swaps = readFileSync(0, "utf8").trim().split("\n").map(line => JSON.parse(line).record)
    assert.ok(swaps.some(record => record.action === "source-swap" && record.outcome === "ok"
      && record.door === "review" && record.product === "breg"
      && record.route === "/v1/proposals/{id}/review-context"),
    "The Casework context did not use the Session review door.")
  '

phase 'the application Pod reaches products only through the functions door'
# Distinguish a refused socket from a failure to execute the probe.
reaches() {
  local outcome
  outcome=$(kubectl -n "$namespace" exec "deployment/$release-registry-stack-application" -c application -- \
    node -e '
      const socket = require("node:net").connect({host: process.argv[1], port: Number(process.argv[2])});
      function finish(outcome) {
        socket.destroy();
        process.stdout.write(outcome);
      }
      socket.setTimeout(3000, () => finish("refused"));
      socket.once("connect", () => finish("open"));
      socket.once("error", () => finish("refused"));
    ' "$1" "$2") || refuse 'Could not execute the application network probe.'
  case "$outcome" in
  open) return 0 ;;
  refused) return 1 ;;
  *) refuse 'The application network probe returned an unexpected result.' ;;
  esac
}
session_ip=$(kubectl -n "$namespace" get pods \
  -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=session" \
  -o jsonpath='{.items[0].status.podIP}')
[[ "$session_ip" =~ ^[0-9.]+$ ]] || refuse 'Could not read the Session Pod address.'
breg_port=$(kubectl -n "$namespace" get service "$release-registry-stack-breg" -o jsonpath='{.spec.ports[0].port}')
[[ "$breg_port" =~ ^[0-9]+$ ]] || refuse 'Could not read the BReg Service port.'
reaches "$session_ip" 8130 || refuse 'The application Pod cannot reach the functions door on 8130.'
if reaches "$postgres_ip" 5432; then
  refuse 'The application Pod reaches PostgreSQL directly.'
fi
if reaches "$release-registry-stack-breg" "$breg_port"; then
  refuse 'The application Pod reaches BReg directly.'
fi
# This Pod has unrestricted egress and no application labels. Both doors
# listen on the Session Pod address, so only Session's ingress policy denies it.
# shellcheck disable=SC2016 # The probe Pod's shell expands its own positional arguments.
kubectl -n "$namespace" run session-door-probe \
  --image "$busybox_repository@$busybox_digest" --restart=Never --attach --rm --override-type=strategic \
  --overrides '{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"session-door-probe","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' \
  --command -- \
  sh -ec '
    session_address=$1
    shift
    for port in "$@"; do
      if nc -w 3 "$session_address" "$port" -e /bin/true; then
        printf "An unadmitted Pod reaches the Session door on port %s.\n" "$port" >&2
        exit 1
      fi
    done
  ' probe "$session_ip" 8130 8131

casework_reaches() {
  # shellcheck disable=SC2016 # Bash in the Casework container expands its own arguments.
  kubectl -n "$namespace" exec "deployment/$release-registry-stack-casework" -c casework -- \
    timeout 3s bash -c 'exec 3<>"/dev/tcp/$1/$2"' probe "$1" "$2"
}
if reaches "$session_ip" 8131; then
  refuse 'The application Pod reaches the review door directly.'
fi
casework_reaches "$session_ip" 8131 || refuse 'The Casework Pod cannot reach the review door.'
if casework_reaches "$session_ip" 8130; then
  refuse 'The Casework Pod reaches the functions door directly.'
fi

phase 'prove the function proxy and its network policy from both Pods'
bash "$here/prove-egress.sh" "$namespace" "$release" "$node_container" "$busybox_repository@$busybox_digest"

phase 'refuse a stale bundle after a chart-only Helm upgrade'
changed_chart="$scratch/chart-only-upgrade"
cp -R "$helm_bundle/chart" "$changed_chart"
cat >"$changed_chart/templates/revision-proof.yaml" <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata:
  name: chart-only-upgrade-proof
data:
  revision: chart-only
YAML
cluster_helm=("$helm" --kube-context "k3d-$cluster" --namespace "$namespace")
"${cluster_helm[@]}" upgrade "$release" "$changed_chart" -f "$helm_bundle/values.json" --wait --timeout=90s
changed_revision=$("${cluster_helm[@]}" status "$release" -o json | jq -er '.version')
for action in install stop; do
  if "${operator[@]}" "$action" >"$scratch/stale-bundle-$action.log" 2>&1; then
    refuse "The $action command accepted a stale bundle after a chart-only upgrade."
  fi
  if ! grep -q 'not a reviewed stage of this bundle' "$scratch/stale-bundle-$action.log"; then
    refuse "The $action command did not report the expected Helm revision refusal."
  fi
done
remaining_revision=$("${cluster_helm[@]}" status "$release" -o json | jq -er '.version')
[[ "$remaining_revision" == "$changed_revision" ]] || refuse 'The refusal changed the Helm release revision.'

phase 'check application and relay logs for connection credentials'
check_serving_logs

phase 'write the receipt'
gateway_sha256=$(sha256sum "$scratch/generated-envoy.json" | cut -d' ' -f1)
jq --arg bundle "$REGISTRY_FUNCTIONS_BUNDLE_SHA256" --arg package "$package_digest" --arg gateway "$gateway_sha256" \
  --arg runtime "$runtime_digest" --arg tools "$tools_digest" \
  --arg k3s "$k3s_image" --arg helm "$helm_bundle_sha256" '{
    cluster: {k3s: $k3s},
    reducedCiImages: {runtime: $runtime, tools: $tools, completedJobsVerified: true},
    helmBundleManifestSha256: $helm,
    sessionRuntimeFromCompose: true,
    databaseIdentityGuardProven: true,
    reviewedRevisionGuardProven: true,
    gatewaySha256: $gateway,
    previewBundleSha256: $bundle,
    packageDigest: $package,
    reviewDoor: { unauthenticatedRead: 403, sourceSwapAudited: true },
    directPostgresRefused: true,
    functionEgressPolicyProven: true,
    browser: .
  }' "$scratch/browser.json" >"$scratch/receipt.json"
(set -C && cat "$scratch/receipt.json" >"$receipt")
cat "$receipt"
