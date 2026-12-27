#!/usr/bin/env bash
set -euo pipefail

refuse() {
  printf 'Reference host proof refused. %s\n' "$1" >&2
  exit 1
}

phase() {
  printf 'Reference host phase: %s\n' "$1" >&2
}

candidate=false
claim=false
claim_args=()
if [[ ${1:-} == --claim ]]; then
  claim=true
  claim_args=(--claim)
  shift
fi
chromium_options=()
if [[ ${1:-} == --candidate ]]; then
  [[ ! -v REFERENCE_SERVICE_RUNTIME_IMAGE ]] ||
    refuse 'Use the service runtime image only for the local coordinator proof.'
  candidate=true
  export REFERENCE_ARTIFACTS=${2:?Pass the absolute verified candidate stage directory}
  receipt=${3:?Pass an absolute path for the proof receipt}
  if [[ $# == 4 && $4 == --with-deps ]]; then
    chromium_options+=(--with-deps)
  elif [[ $# != 3 ]]; then
    refuse 'Pass the stage and receipt paths, followed by optional --with-deps.'
  fi
  [[ "$REFERENCE_ARTIFACTS" == /* ]] || refuse 'Pass an absolute stage path.'
  [[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || refuse 'Use a Linux amd64 host.'
  [[ "$(node --version)" == v24.* ]] || refuse 'Use Node.js 24.'
  binding="$REFERENCE_ARTIFACTS/inputs.json"
  archive="$REFERENCE_ARTIFACTS/client.tgz"
  profile=$(jq -er '.profile' "$binding")
  unset REFERENCE_TEST_CHROMIUM
  unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
else
  profile=${1:?Pass breg, casework or coordinator}
  export REFERENCE_ARTIFACTS=${2:?Pass the absolute directory containing the CI-profile or release-profile binaries}
  playwright=${3:?Pass the absolute Playwright module path}
  yaml=${4:?Pass the absolute YAML module path}
  receipt=${5:?Pass an absolute path for the browser receipt}
  [[ "$playwright" == /* && "$yaml" == /* ]] || refuse 'Pass absolute module paths.'
fi
case "$profile" in
  breg | casework | coordinator) ;;
  *) refuse 'Choose breg, casework or coordinator.' ;;
esac
[[ "$REFERENCE_ARTIFACTS" == /* && "$receipt" == /* && ! -e "$receipt" && ! -L "$receipt" ]] ||
  refuse 'Use an absolute input directory and a new absolute receipt path.'

if "$claim" && { "$candidate" || [[ "$profile" != breg ]]; }; then
  refuse 'Use --claim with the local breg profile.'
fi

declare -A verified_images=()
if [[ -v REFERENCE_SERVICE_RUNTIME_CRASH ]]; then
  [[ "$REFERENCE_SERVICE_RUNTIME_CRASH" == 1 && -n ${REFERENCE_SERVICE_RUNTIME_IMAGE:-} ]] ||
    refuse 'Use REFERENCE_SERVICE_RUNTIME_CRASH=1 only with a local service runtime image.'
fi
if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then
  [[ "$profile" == coordinator ]] ||
    refuse 'Use the service runtime image only for the local coordinator proof.'
  ref=$REFERENCE_SERVICE_RUNTIME_IMAGE
  [[ "$ref" =~ ^([a-z0-9][a-z0-9._:/-]*@)?sha256:[0-9a-f]{64}$ ]] ||
    refuse 'Set the service runtime image to a full local image ID or repository digest.'
  runtime_id=$(docker image inspect "$ref" 2>/dev/null | jq -er --arg ref "$ref" '
    select(length == 1) | .[0] | select(.Os == "linux" and (.Id | test("^sha256:[0-9a-f]{64}$"))) |
    select(.Id == $ref or ((.RepoDigests // []) | index($ref))) | .Id') ||
    refuse 'The service runtime image does not match a local Linux image.'
  image_names=(breg coordinator)
  for name in "${image_names[@]}"; do verified_images[$name]=$runtime_id; done
fi

binaries=(rstack breg bregctl registry-session)
if [[ "$profile" == casework ]]; then binaries+=(casework caseworkctl); fi
if [[ "$profile" == coordinator ]]; then
  binaries+=(coordinatorctl)
  if ! "$candidate" && [[ ! -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then binaries+=(coordinator); fi
fi
for bin in "${binaries[@]}"; do
  [[ -x "$REFERENCE_ARTIFACTS/$bin" ]] || refuse "Missing executable $bin."
done

recipe=$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
repo=$(realpath -- "$recipe/../../..")
client="$repo/clients/typescript"
export REFERENCE_UID REFERENCE_GID
REFERENCE_UID=$(id -u)
REFERENCE_GID=$(id -g)
[[ "$REFERENCE_UID" != 0 ]] || refuse 'Run as a nonroot operator with sudo for disposable input ownership.'
umask 077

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

candidate_coordinator_image=
export REFERENCE_SESSION_DIGEST
if "$candidate"; then
  version=$(jq -er '.release.version' "$binding")
  source=$(jq -er '.release.source_sha' "$binding")
  for name in "${binaries[@]}" client.tgz; do
    sha=$(jq -er --arg name "$name" '.assets[$name].sha256 | select(test("^[a-f0-9]{64}$"))' "$binding")
    printf '%s  %s\n' "$sha" "$REFERENCE_ARTIFACTS/$name" | sha256sum --check --strict --quiet
  done
  image_names=(breg registry-session)
  if [[ "$profile" == casework ]]; then image_names+=(casework); fi
  if [[ "$profile" == coordinator ]]; then image_names+=(coordinator); fi
  for name in "${image_names[@]}"; do
    ref=$(jq -er --arg name "$name" '.images[$name]' "$binding")
    verified_images[$name]=$(image_id "$name" "$ref") ||
      refuse "The local $name image differs from the candidate digest, platform, or OCI provenance."
    case "$name" in
      breg) export CANDIDATE_BREG_IMAGE="$ref" ;;
      registry-session) export CANDIDATE_SESSION_IMAGE="$ref" ;;
      casework) export CANDIDATE_CASEWORK_IMAGE="$ref" ;;
      coordinator)
        candidate_coordinator_image=$ref
        export REFERENCE_COORDINATOR_REPOSITORY="${ref%@*}"
        export REFERENCE_COORDINATOR_DIGEST="${ref##*@}"
        ;;
    esac
  done
  REFERENCE_SESSION_DIGEST=${CANDIDATE_SESSION_IMAGE##*@}
else
  # The local overlay runs the same shared CI-profile Session executable.
  REFERENCE_SESSION_DIGEST="sha256:$(printf '%064d' 0)"
  if [[ "$profile" == coordinator ]]; then
    export REFERENCE_COORDINATOR_DIGEST="$REFERENCE_SESSION_DIGEST"
  fi
fi

scratch=$(realpath -- "$(mktemp -d)")
project=reference-${profile}-$(openssl rand -hex 8)
export REFERENCE_CONFIG="$scratch/input"
export REGISTRY_FUNCTIONS_BUNDLE="$scratch/bundle"
export REGISTRY_FUNCTIONS_BUNDLE_SHA256=preparing
export RSTACK_BREG_BIN="$REFERENCE_ARTIFACTS/breg"
export RSTACK_BREGCTL_BIN="$REFERENCE_ARTIFACTS/bregctl"
export RSTACK_CASEWORKCTL_BIN="$REFERENCE_ARTIFACTS/caseworkctl"
if [[ "$profile" == coordinator ]]; then
  export RSTACK_COORDINATORCTL_BIN="$REFERENCE_ARTIFACTS/coordinatorctl"
fi
export RSTACK_DEV_STATE_DIR="$scratch/dev-state"
unset RSTACK_DEV_DATABASE_URL RSTACK_DEV_DATABASE_CA RSTACK_PREVIEW_CONFIG COMPOSE_PROFILES
rstack="$REFERENCE_ARTIFACTS/rstack"
compose_files=("$recipe/compose.yaml")
if ! "$candidate"; then compose_files+=("$recipe/compose.local.yaml"); fi
if [[ "$profile" == casework ]]; then compose_files+=("$recipe/casework/compose.yaml"); fi
if [[ "$profile" == coordinator ]]; then
  compose_files+=("$recipe/coordinator/compose.yaml")
  if ! "$candidate"; then compose_files+=("$recipe/coordinator/compose.local.yaml"); fi
  if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then compose_files+=("$recipe/coordinator/compose.service-runtime.yaml"); fi
fi
if "$candidate"; then
  export REFERENCE_HOST="$scratch/host"
  export CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"
  export PLAYWRIGHT_BROWSERS_PATH="$scratch/chromium"
  compose_files+=("$repo/release/scripts/candidate-host.compose.yaml")
  if [[ "$profile" == casework ]]; then
    compose_files+=("$repo/release/scripts/candidate-host-casework.compose.yaml")
  fi
fi
# The automated proof observes HTTPS before forwarding to the exact reviewed edge.
compose_files+=("$recipe/tests/browser-edge.compose.yaml")
if "$claim"; then compose_files+=("$recipe/tests/claim-provider.compose.yaml"); fi
if [[ "$profile" == breg ]]; then
  compose_files+=("$scratch/timed-session.compose.yaml")
  if ! "$claim"; then compose_files+=("$REFERENCE_CONFIG/connections.compose.json"); fi
fi
compose=(docker compose --env-file /dev/null --project-name "$project")
for path in "${compose_files[@]}"; do
  compose+=(--file "$path")
done
if [[ "$profile" == breg ]]; then
  # The timeout journey overlays only the staged runtime input on the checked
  # recipe. Session and the gateway verifier read the same file as generation.
  cat >"$scratch/timed-session.compose.yaml" <<'YAML'
services:
  session:
    volumes:
      - ${REFERENCE_CONFIG}/session.yaml:/run/reference/session.yaml:ro
  gateway-check:
    volumes:
      - ${REFERENCE_CONFIG}/session.yaml:/run/reference/session.yaml:ro
YAML
fi

down=()
proof_path="$scratch/browser-receipt.json"
browser_edge_pid=
mounted_journal=false
stop_browser_edge() {
  local status=0 pid=$browser_edge_pid
  [[ -n "$pid" ]] || return 0
  browser_edge_pid=
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || status=1
  else
    status=1
  fi
  wait "$pid" || status=1
  if ((status != 0)); then
    printf 'Browser edge supervision failed.\n' >&2
  fi
  return "$status"
}
cleanup() {
  local original=$? containers volumes networks proof
  local status=$original scan_config=$REFERENCE_CONFIG journal
  # Withhold the receipt on interruption, but finish the scan and cleanup.
  trap 'status=130' INT
  trap 'status=143' TERM
  trap - EXIT
  stop_browser_edge || status=1
  phase 'clean up preview resources'
  bash "$recipe/tests/cleanup-preview.sh" "$RSTACK_DEV_STATE_DIR" || status=1
  if ((${#down[@]})); then
    phase 'tear down Compose project'
    if [[ "$profile" == breg ]] && ! "$claim"; then
      # A failed restore can leave the overlay missing or partially extracted.
      # Use the original directory only for cleanup, preserving every file's order.
      if ((original != 0)) && [[ -d "$scratch/stopped/input" && $(stat -c %d:%i "$scratch/stopped/input") == "$input_id" ]]; then
        scan_config="$scratch/stopped/input"
        compose[-1]="$scan_config/connections.compose.json"
        down[${#compose[@]} - 1]="${compose[-1]}"
      fi
      node "$recipe/tests/ledger-logs.mjs" "$scan_config" "${compose[@]:1}" || status=1
      # Labels always name the original overlays, even when scanning the stopped copy.
      if ! node "$recipe/tests/provided-ledger.mjs" "$scratch" "$project" "${compose_files[@]}" >/dev/null 2>&1; then
        printf 'Could not verify ledger teardown ownership.\n' >&2
        status=1
      elif ! "${down[@]}" >/dev/null 2>&1; then
        printf 'Could not tear down the ledger project.\n' >&2
        status=1
      fi
    else
      "${down[@]}" || status=1
    fi
  fi
  if [[ -f "$scratch/ledger-comparisons" ]]; then
    rm -- "$scratch/ledger-comparisons" || status=1
  fi
  if "$mounted_journal"; then
    # The child may have detached the journal or mounted its replacement.
    if journal=$(findmnt -rn -M "$REFERENCE_CONFIG/session/audit" -o FSTYPE,SOURCE) && [[ "$journal" == "tmpfs $project" ]]; then
      sudo -n umount "$REFERENCE_CONFIG/session/audit" || status=1
    else
      printf 'Could not verify the reference journal mount.\n' >&2
      status=1
    fi
  fi
  phase 'verify Compose teardown'
  if ! containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project" 2>/dev/null) ||
    ! volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null) ||
    ! networks=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null); then
    printf 'Could not verify teardown of the Compose project.\n' >&2
    status=1
  elif [[ -n "$containers$volumes$networks" ]]; then
    printf 'The Compose project still has resources.\n' >&2
    status=1
  fi
  if ((status == 0)); then
    # Cleanup is complete. An interruption must stop receipt publication immediately.
    exit_on_signal
    phase 'finalize checked receipt'
    proof=$(<"$proof_path") &&
      sudo -n chown -R --no-dereference "$REFERENCE_UID:$REFERENCE_GID" "$scratch" &&
      python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$scratch" &&
      (set -C && printf '%s\n' "$proof" >"$receipt") || status=1
  fi
  if ((status == 0)) && ! "$candidate"; then cat "$receipt" || status=1; fi
  if ((status == 0)); then phase 'complete'; fi
  if ((status != 0)); then
    printf 'Reference host proof failed. Inspect private inputs and logs in %s if retained.\n' "$scratch" >&2
  fi
  if ((original != 0)); then exit "$original"; fi
  exit "$status"
}
exit_on_signal() {
  trap 'exit 130' INT
  trap 'exit 143' TERM
}
trap cleanup EXIT
exit_on_signal
printf 'Reference project %s, scratch directory %s\n' "$project" "$scratch" >&2

# Compose would pull a missing support image inside a start whose output stays
# private. Pull each one here, so that a registry failure names its image.
pull_support_images() {
  local images image
  images=$("${compose[@]}" --profile setup config --format json |
    jq -er '.services[] | select(has("build") | not) | .image' | sort -u) ||
    refuse 'Could not read the support images from the Compose files.'
  while IFS= read -r image; do
    docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image" >/dev/null ||
      refuse "Could not pull the support image $image."
  done <<<"$images"
}

# Name the kind of a failed start from its private output, and none of its text.
startup_cause() {
  local output=${1,,} pattern cause
  while IFS='|' read -r cause pattern; do
    if [[ "$output" =~ $pattern ]]; then
      printf '%s\n' "$cause"
      return 0
    fi
  done <<'CAUSES'
Compose could not get an image.|toomanyrequests|failed to resolve reference|pull access denied|no such image|manifest unknown|(get|head) "https:
Compose could not publish a port that is in use.|port is already allocated|address already in use
Compose could not create a network.|pool overlaps|address pools|failed to create network
A container ended or did not become healthy.|is unhealthy|exited \(|dependency failed to start
The containers did not become ready in time.|deadline exceeded|timeout
CAUSES
  printf 'Compose gave no known cause.\n'
}

prepare_candidate_images() {
  local model image_refs image
  # The exact private candidate references are already present. The rendered
  # model may add only public, digest-pinned support images.
  model=$("${compose[@]}" --profile setup config --format json)
  jq -e --arg breg "$CANDIDATE_BREG_IMAGE" --arg session "$CANDIDATE_SESSION_IMAGE" \
    --arg profile "$profile" --arg casework "${CANDIDATE_CASEWORK_IMAGE:-}" \
    --arg coordinator "$candidate_coordinator_image" '
    .services.breg.image == $breg and .services["breg-admin"].image == $breg and
    .services.session.image == $session and
    (if $profile == "casework" then
      .services.casework.image == $casework and .services["casework-admin"].image == $casework
     else (.services | has("casework") | not) end) and
    (if $profile == "coordinator" then
      .services.coordinator.image == $coordinator and .services["coordinator-admin"].image == $coordinator
     else (.services | has("coordinator") | not) end) and
    ([.services[] | has("build") | not] | all) and
    ([.services[].image | test("@sha256:[a-f0-9]{64}$")] | all)' <<<"$model" >/dev/null
  image_refs=$(jq -er '.services[].image' <<<"$model" | sort -u)
  while IFS= read -r image; do
    if [[ "$image" != "$CANDIDATE_BREG_IMAGE" && "$image" != "$CANDIDATE_SESSION_IMAGE" &&
      "$image" != "${CANDIDATE_CASEWORK_IMAGE:-}" && "$image" != "$candidate_coordinator_image" ]]; then
      docker pull --platform linux/amd64 "$image"
    fi
  done <<<"$image_refs"
  node_image=$(printf '%s\n' "$model" | jq -er '.services.application.image')
}

session_bin="$REFERENCE_ARTIFACTS/registry-session"
if [[ "$profile" == breg ]] && ! "$claim"; then
  # Keep the recipe's mounts independent of the caller's stage. The candidate
  # runs breg from its image, but the provisioner still mounts bregctl.
  mounts=("$session_bin" "$REFERENCE_ARTIFACTS/bregctl")
  if ! "$candidate"; then mounts+=("$REFERENCE_ARTIFACTS/breg"); fi
  mkdir -m 0700 "$scratch/artifacts"
  cp -L --preserve=mode "${mounts[@]}" "$scratch/artifacts/"
  export REFERENCE_ARTIFACTS="$scratch/artifacts"
fi

preview="$scratch/preview"
cp -R "$repo/products/platform/examples/service-previews/business-registration" "$preview"
if "$candidate"; then
  dependencies="$scratch/client"
  install -d "$REFERENCE_HOST" "$dependencies"
  cp "$recipe/"{package.json,package-lock.json,host.mjs,migrations.mjs,store.mjs,static-types.json,egress-fetch.mjs} "$REFERENCE_HOST/"
  cp "$client/"{package.json,package-lock.json} "$dependencies/"
  npm --prefix "$REFERENCE_HOST" ci --omit=dev --ignore-scripts --no-audit --no-fund
  npm --prefix "$dependencies" ci --ignore-scripts --no-audit --no-fund
  node "$dependencies/node_modules/playwright-core/cli.js" install "${chromium_options[@]}" chromium
  playwright="$dependencies/node_modules/playwright-core/index.mjs"
  yaml="$dependencies/node_modules/yaml/dist/index.js"
  # The staged workflow check needs the yaml package staged above, so it runs here and
  # fails, rather than skips, without it.
  if [[ "$profile" == coordinator ]]; then
    REFERENCE_YAML_MODULE="$yaml" REFERENCE_YAML_REQUIRED=1 node --test "$recipe/tests/coordinator.test.mjs"
  fi
elif [[ -n ${REFERENCE_CLIENT_ARCHIVE:-} ]]; then
  [[ "$REFERENCE_CLIENT_ARCHIVE" == /* && -f "$REFERENCE_CLIENT_ARCHIVE" ]] ||
    refuse 'Set REFERENCE_CLIENT_ARCHIVE to an absolute verified client tarball path.'
  archive="$REFERENCE_CLIENT_ARCHIVE"
else
  archive=$(npm pack "$client" --ignore-scripts --silent --pack-destination "$scratch")
  archive="$scratch/$archive"
fi
node "$recipe/tests/claim-config.mjs" "$yaml" "$preview" "${claim_args[@]}"
if [[ "$profile" == casework ]]; then
  # One function reads a business Record and opens a Casework Review request in one signed call.
  node "$recipe/tests/stage-casework-preview.mjs" "$yaml" "$preview"
fi
if [[ "$profile" == coordinator ]]; then
  node "$recipe/coordinator/prepare-service.mjs" "$preview" "$yaml"
fi
node --input-type=module - "$repo" "$preview" "$archive" "${version:-}" <<'JS'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [repo, preview, path, version] = process.argv.slice(2)
const { previewClientArchive, stagePreviewClient } = await import(pathToFileURL(
  join(repo, 'products/platform/scripts/prepare-service-preview-locks.mjs')))
const client = await previewClientArchive(path)
if (version) assert.equal(client.version, version)
await stagePreviewClient(preview, client, { pin: true })
JS
if [[ "$profile" == breg ]]; then
  phase 'stage the BReg proof preview'
  node "$recipe/tests/stage-breg-preview.mjs" "$yaml" "$preview" "$REFERENCE_CONFIG" "${claim_args[@]}"
fi
npm ci --prefix "$preview" --ignore-scripts --no-audit --no-fund
if ! "$rstack" dev export-preview "$preview" --output "$REGISTRY_FUNCTIONS_BUNDLE" --format json >"$scratch/export.json"; then
  jq -r '.error.message // "Preview export failed."' "$scratch/export.json" >&2
  exit 1
fi
REGISTRY_FUNCTIONS_BUNDLE_SHA256=$(jq -er 'select(.status == "exported") | .bundleDigest | select(test("^[0-9a-f]{64}$"))' "$scratch/export.json")
if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then
  export REGISTRY_FUNCTIONS_DECLARATION_SHA256 REGISTRY_FUNCTIONS_MANIFEST_SHA256
  REGISTRY_FUNCTIONS_DECLARATION_SHA256=$(jq -er '.declarationDigest | select(test("^[0-9a-f]{64}$"))' "$scratch/export.json")
  REGISTRY_FUNCTIONS_MANIFEST_SHA256=$(sha256sum "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" | cut -d' ' -f1)
fi

# Keep the declaration and build inputs and change only the staged handler source.
phase 'export code-only rollout bundle'
function_entry="$preview/functions/register-business/index.ts"
node --input-type=module - "$function_entry" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
const path = process.argv[2]
let source = readFileSync(path, 'utf8')
const handler = "defineFunction('register-business', async (request, ctx) => {"
if (!source.includes(handler)) throw new Error('The registration function entry has changed.')
if (process.env.REFERENCE_SERVICE_RUNTIME_IMAGE) {
  // Delay one successful reply past the call deadline, only in this
  // disposable rollout. The retry sends the identical registration.
  const result = 'return handler(request)'
  if (!source.includes(result)) throw new Error('The registration result has changed.')
  source = 'let holdFirstReply = true\n' + source.replace(result, `const reply = await handler(request)
  if (reply.ok && holdFirstReply && new URL(request.url).pathname === '/api/functions/register-business/__reference-committed') {
    holdFirstReply = false
    await new Promise(resolve => setTimeout(resolve, 15_000))
  }
  return reply`)
}
writeFileSync(path, source.replace(handler, handler + `
  if (new URL(request.url).pathname === '/api/functions/register-business/__reference-rollout') {
    return Response.json({ revision: 'code-only-rollout' })
  }`))
JS
export REFERENCE_ROLLOUT_BUNDLE="$scratch/rollout-bundle"
if ! "$rstack" dev export-preview "$preview" --output "$REFERENCE_ROLLOUT_BUNDLE" --format json >"$scratch/rollout-export.json"; then
  jq -r '.error.message // "Code-only preview export failed."' "$scratch/rollout-export.json" >&2
  exit 1
fi
export REFERENCE_ROLLOUT_SHA256
REFERENCE_ROLLOUT_SHA256=$(jq -er 'select(.status == "exported") | .bundleDigest | select(test("^[0-9a-f]{64}$"))' "$scratch/rollout-export.json")
if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then
  cmp "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" "$REFERENCE_ROLLOUT_BUNDLE/manifest.json" ||
    refuse 'The code-only rollout changed the pinned Functions manifest.'
fi
if [[ "$profile" == breg ]] && ! "$claim"; then
  # The README's logical backup listing names the store's database beside the
  # connection named store, even without --store.
  phase 'list the provided databases for a logical backup'
  "$rstack" service provision --manifest "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" \
    --provided ledger --provided store --print-sql --format json >"$scratch/backup-listing.json"
  jq -e '[.databases[].connection] == ["_store", "ledger", "store"]
    and ([.databases[].database | select(test("^db_[A-Za-z0-9_]+$"))] | unique | length) == 3' \
    "$scratch/backup-listing.json" >/dev/null || refuse 'The backup listing does not name the store database.'
fi

install -d "$REFERENCE_CONFIG"/{app-tls,issuer-tls,postgres/schema,trust,browser-passwords}
install -d "$REFERENCE_CONFIG"/{session/secrets,session/audit,breg/audit,breg/runtime,casework/audit,casework/runtime,casework/project}
install -d "$REFERENCE_CONFIG"/{thunderid/bootstrap-secrets,thunderid/secrets,gateway,gateway-checked,machine-edge}
mkdir -p "$REFERENCE_CONFIG"/{relay,products-relay,functions,doors/functions}
if [[ "$profile" == breg ]]; then
  # Leave room for audited work after the fault probe and across ledger restore.
  journal_size=512k
  mounted_journal=true
  sudo -n mount -t tmpfs -o "size=$journal_size,mode=0700,uid=$REFERENCE_UID,gid=$REFERENCE_GID,nosuid,nodev,noexec" "$project" "$REFERENCE_CONFIG/session/audit"
fi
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
chmod 0755 "$REFERENCE_CONFIG/trust"
fixture="$recipe/tests/prepare-inputs.mjs"
node "$fixture" "$profile" "$REFERENCE_CONFIG" "$yaml" "$preview/project" "$REGISTRY_FUNCTIONS_BUNDLE" "${claim_args[@]}"
if [[ "$profile" == breg ]] && ! "$claim"; then
  input_id=$(stat -c %d:%i "$REFERENCE_CONFIG")
  printf 'null\n' >"$scratch/ledger-ownership"
  "$rstack" service check-connections "$REFERENCE_CONFIG/connections.yaml" >/dev/null
  python3 -B "$recipe/render-connections.py" --manifest "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" \
    --mapping "$REFERENCE_CONFIG/connections.yaml" \
    --credential-directory "$REFERENCE_CONFIG/connection-credentials" >"$REFERENCE_CONFIG/connections.compose.json"
  # Capture the fixture passwords before PostgreSQL and ThunderID take ownership.
  node "$recipe/tests/ledger-logs.mjs" "$REFERENCE_CONFIG"
fi

# No Compose resources exist until every staged overlay is available.
run=("${compose[@]}" run -T)
provided=false
if [[ "$profile" == breg ]] && ! "$claim"; then
  # Keep every one-off, including failed readiness attempts, for the ledger log scan.
  provided=true
else
  run+=(--rm)
fi

setup_job() {
  if "$provided"; then
    "$@" >/dev/null 2>&1
  else
    "$@"
  fi
}

setup_failed() {
  local status=$?
  if "$provided"; then printf 'BReg %s failed.\n' "$1" >&2; fi
  exit "$status"
}

write_schema() {
  local destination=$1 sql
  shift
  if "$provided"; then
    phase "read issuer SQL file ${destination##*/}"
    # Only write successful output. The suffix preserves all trailing SQL newlines.
    sql=$("$@" 2>/dev/null && printf .) || return "$?"
    printf '%s' "${sql%.}" >"$destination"
  else
    "$@" >"$destination"
  fi
}

up=("${compose[@]}" up --wait --wait-timeout 60 --no-build)
down=("${compose[@]}" --profile setup down --volumes --remove-orphans)
if "$candidate"; then
  run+=(--pull never)
  up+=(--pull never)
else
  down+=(--rmi local)
fi
if "$claim"; then
  issue "$REFERENCE_CONFIG/claimant" provider DNS:claimant.reference.test
  install -m 0600 "$ca.pem" "$REFERENCE_CONFIG/claimant/ca.pem"
  "${up[@]}" claimant-provider
fi

if "$candidate"; then
  prepare_candidate_images
  host_bundle_digest=$(docker run --rm --pull never --network none \
    --user "$REFERENCE_UID:$REFERENCE_GID" \
    --mount "type=bind,source=$REFERENCE_HOST,target=/app,readonly" \
    --mount "type=bind,source=$REGISTRY_FUNCTIONS_BUNDLE,target=/run/bundle,readonly" \
    "$node_image" node /app/host.mjs --digest /run/bundle)
  [[ "$host_bundle_digest" == "$REGISTRY_FUNCTIONS_BUNDLE_SHA256" ]] ||
    refuse 'The host bundle digest differs from the preview export.'
else
  "${compose[@]}" build application
  phase 'pull the support images'
  pull_support_images
fi

for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  write_schema "$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql" \
    "${run[@]}" --no-deps --entrypoint cat thunderid-setup "dbscripts/${schema#*:}/postgres.sql"
done
sudo -n chown -R 999:999 "$REFERENCE_CONFIG/postgres"
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/postgres"
if "$provided"; then phase 'start PostgreSQL'; fi
setup_job "${up[@]}" postgres
# Build the serving package from a separate TLS-backed schema-test database.
rehearse() (
  local -a rehearse_command=("${run[@]}")
  if "$candidate"; then
    export CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/rehearsal"
  else
    rehearse_command+=(--volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro")
  fi
  "${rehearse_command[@]}" --volume "$scratch/rehearsal:/run/rehearsal" \
    --volume "$preview/project:/run/project:ro" breg-admin "$@"
)
package_digest() {
  local report filter='.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))'
  if "$provided"; then
    phase 'package the tested BReg project'
    # Preserve the package exit status before parsing. Parser errors can quote input.
    report=$(rehearse package "$@" 2>/dev/null) || return "$?"
    printf '%s' "$report" | jq -er "$filter" 2>/dev/null
  else
    rehearse package "$@" >"$scratch/package.json" || return "$?"
    jq -er "$filter" "$scratch/package.json"
  fi
}
install -d "$scratch/rehearsal"
if "$claim"; then
  phase 'check the staged claim access profiles'
  rehearse check /run/project --posture production --runtime-config /run/breg/runtime.yaml
fi
if "$provided"; then phase 'provision and test the BReg rehearsal database'; fi
setup_job rehearse provision /run/project --posture production --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url ||
  setup_failed 'rehearsal provision'
setup_job rehearse test /run/project --posture production --runtime-config /run/breg/runtime.yaml --credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json ||
  setup_failed 'rehearsal test'
digest=$(package_digest /run/project --posture production --test-receipt /run/rehearsal/receipt.json --output /run/rehearsal/build --format json)
cp -R "$scratch/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"

identity_extra=()
upstreams=(--upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200)
if "$claim"; then
  upstreams+=(--upstream claim-pages=127.0.0.1:8201 --upstream steward-pages=127.0.0.1:8202)
fi
if [[ "$profile" == casework ]]; then
  identity_extra=(--casework-project "$REFERENCE_CONFIG/casework/project" --casework-runtime-config "$REFERENCE_CONFIG/casework/identity-runtime.yaml")
  upstreams+=(--upstream reviewer-tasks=127.0.0.1:8500 --upstream admin-pages=127.0.0.1:8501)
fi
if "$claim"; then identity_extra+=(--session-runtime-config "$REFERENCE_CONFIG/session.yaml"); fi
generated="$scratch/identity"
"$rstack" identity generate thunderid --deployment "$REFERENCE_CONFIG/identity-deployment.yaml" --breg-project "$preview/project" --breg-runtime-config "$REFERENCE_CONFIG/breg/identity-runtime.yaml" --breg-production --expected-issuer https://identity.reference.test:9443 "${identity_extra[@]}" --output "$generated"
node --input-type=module - "$yaml" "$REFERENCE_CONFIG" "$generated" "$profile" "$recipe" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, config, generated, profile, recipe] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const { intakeClient, intakeProducer } = await import(pathToFileURL(join(recipe, 'tests/stage-casework-preview.mjs')))
const read = async path => parse(await readFile(path, 'utf8'))
if (profile === 'casework') {
  const policyPath = join(config, 'casework/project/casework.yaml')
  const policy = await read(policyPath)
  const receipt = await read(join(generated, 'identity-receipt.json'))
  const machine = (id, producer) => {
    const client = receipt.clients[id]
    if (client?.kind !== 'machine' || typeof client.sub !== 'string' || !client.sub) {
      throw new Error(`The identity generator did not bind the ${producer}.`)
    }
    return client.sub
  }
  policy.trustedProducers.requester.subject = machine('casework-fixture-requester', 'synthetic Casework producer')
  // Casework trusts the review function's generated intake client as the business intake producer.
  if (policy.trustedProducers[intakeProducer]) {
    policy.trustedProducers[intakeProducer].subject = machine(intakeClient, 'review function\'s intake client')
  }
  await writeFile(policyPath, stringify(policy))
}
JS
session_file="$recipe/session.yaml"
if [[ "$profile" == casework || "$profile" == coordinator ]]; then
  session_file="$REFERENCE_CONFIG/session.yaml"
fi
function_identity="$generated/identity-receipt.json"
if "$claim"; then
  function_identity="$scratch/function-identity.json"
  node --input-type=module - "$recipe/tests/claim-config.mjs" "$yaml" "$REFERENCE_CONFIG/session.yaml" \
    "$generated/identity-receipt.json" "$function_identity" "$preview/service.yaml" "$REFERENCE_CONFIG/service.yaml" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
const [helper, yaml, runtime, receipt, output, declaration, projected] = process.argv.slice(2)
const { claimFunctionIdentity } = await import(pathToFileURL(helper))
const { parse } = await import(pathToFileURL(yaml))
const value = claimFunctionIdentity(JSON.parse(await readFile(receipt, 'utf8')), parse(await readFile(runtime, 'utf8')),
  await readFile(declaration, 'utf8'), await readFile(projected, 'utf8'), parse)
await writeFile(output, JSON.stringify(value), { mode: 0o600, flag: 'wx' })
JS
fi
if [[ "$profile" == breg || "$profile" == casework ]]; then
  session_file="$REFERENCE_CONFIG/session.yaml"
  "$rstack" service session-functions --service "$preview/service.yaml" --session "$session_file" \
    --identity "$function_identity" >"$scratch/timed-functions.yaml"
  node --input-type=module - "$yaml" "$session_file" "$scratch/timed-functions.yaml" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const [yaml, session, functions] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const runtime = parse(readFileSync(session, 'utf8'))
runtime.functions = parse(readFileSync(functions, 'utf8')).functions
writeFileSync(session, stringify(runtime))
JS
fi
if [[ "$profile" == breg || "$profile" == casework || "$profile" == coordinator ]]; then
  "$rstack" service session-functions --service "$preview/service.yaml" --session "$session_file" \
    --identity "$function_identity" --check
fi
if [[ "$profile" == casework ]]; then
  # Session signs the intake role's token requests with the generated client key.
  session_keys=("$generated/secrets/session/"*.jwk)
  [[ ${#session_keys[@]} == 1 && -f "${session_keys[0]}" ]] || refuse 'Expected exactly the intake client signing key.'
  install -m 0600 "${session_keys[@]}" "$REFERENCE_CONFIG/session/secrets/"
fi
if "$claim"; then
  # The exchange receipt binds the byte-for-byte serving Session runtime.
  # Reuse both keys now that the generated functions block is in that file.
  first_generation="$generated"
  generated="$scratch/serving-identity"
  "$rstack" identity generate thunderid --deployment "$REFERENCE_CONFIG/identity-deployment.yaml" --breg-project "$preview/project" --breg-runtime-config "$REFERENCE_CONFIG/breg/identity-runtime.yaml" --breg-production --expected-issuer https://identity.reference.test:9443 "${identity_extra[@]}" --reuse-keys-from "$first_generation" --output "$generated"
  cmp "$first_generation/keys/business-claimant.jwks.json" "$generated/keys/business-claimant.jwks.json"
  cmp "$first_generation/keys/register-business-functions-claim-service.jwks.json" "$generated/keys/register-business-functions-claim-service.jwks.json"
  session_keys=("$generated/secrets/session/"*.jwk)
  [[ ${#session_keys[@]} == 2 ]] || refuse 'Expected exactly the exchange and claim service signing keys.'
  install -m 0600 "${session_keys[@]}" "$REFERENCE_CONFIG/session/secrets/"
fi
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
node "$recipe/merge-thunderid-deployment.mjs" "$yaml" "$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \
  "$generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"
if [[ "$profile" == coordinator ]]; then
  node "$recipe/tests/stage-unlisted-coordinator.mjs" "$yaml" "$REFERENCE_CONFIG" "$generated"
fi

session=("$session_bin" --runtime-config "$session_file")
"${session[@]}" gateway envoy --posture production \
  --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
  "${upstreams[@]}" --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production \
  --verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
  --route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route businesses

sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets}
sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets}
if "$provided"; then phase 'bootstrap the issuer'; fi
setup_job "${run[@]}" thunderid-setup

if "$claim" || [[ "$profile" == casework || "$profile" == coordinator ]]; then
  # The stock first bootstrap creates the password flow. A second setup admits
  # only this recipe's generated agent and its exact public key.
  install -d "$REFERENCE_CONFIG/thunderid/agent-secrets"
  agent_secrets=(DB_CONFIG_PASSWORD REGISTRAR_CLIENT_SECRET REGISTRAR_PASSWORD SECOND_REGISTRAR_PASSWORD)
  if "$claim"; then agent_secrets+=(STEWARD_CLIENT_SECRET STEWARD_PASSWORD); fi
  if [[ "$profile" == casework ]]; then
    agent_secrets+=(CASEWORK_ADMIN_CLIENT_SECRET ADMIN_REVIEW_PASSWORD)
  fi
  sudo -n cp "$REFERENCE_CONFIG/thunderid/bootstrap-secrets/ADMIN_PASSWORD" "$REFERENCE_CONFIG/thunderid/agent-secrets/"
  for secret in "${agent_secrets[@]}"; do
    sudo -n cp "$REFERENCE_CONFIG/thunderid/secrets/$secret" "$REFERENCE_CONFIG/thunderid/agent-secrets/"
  done
  sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/agent-secrets"
  sudo -n chmod -R u=rwX,go= "$REFERENCE_CONFIG/thunderid/agent-secrets"
  agents=("$generated/registry-schema/agents/"*.yaml)
  [[ -f "${agents[0]}" ]]
  sudo -n chown 10001:10001 "$generated/registry-schema/agent-type.yaml" "${agents[@]}"
  agent_mounts=()
  for agent in "${!agents[@]}"; do
    agent_mounts+=(--volume "${agents[$agent]}:/opt/thunderid/bootstrap/8$agent-registry-agent.yaml:ro")
  done
  "${run[@]}" --volume "$REFERENCE_CONFIG/thunderid/deployment.yaml:/opt/thunderid/deployment.yaml:ro" --volume "$REFERENCE_CONFIG/thunderid/resources:/opt/thunderid/config/resources:ro" --volume "$REFERENCE_CONFIG/thunderid/agent-secrets:/run/identity-secrets:ro" --volume "$generated/registry-schema/agent-type.yaml:/opt/thunderid/bootstrap/70-registry-agent-type.yaml:ro" "${agent_mounts[@]}" thunderid-setup setup-casework
  # The agent bootstrap has read the copied issuer secrets; keep no second copy.
  sudo -n rm -r -- "$REFERENCE_CONFIG/thunderid/agent-secrets"
fi
if [[ "$profile" == casework ]]; then
  "$REFERENCE_ARTIFACTS/caseworkctl" package "$REFERENCE_CONFIG/casework/project" --posture production --output "$REFERENCE_CONFIG/casework/admin/package"
  "${run[@]}" casework-admin provision --posture production --runtime-config /run/casework/runtime.yaml --admin-url-file /run/casework/secrets/admin-database-url
  "${run[@]}" casework-admin apply --posture production --runtime-config /run/casework/runtime.yaml
fi
if "$provided"; then phase 'provision and apply the serving BReg package'; fi
setup_job "${run[@]}" breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package ||
  setup_failed 'serving provision'
setup_job "${run[@]}" breg-admin apply --posture production --initial --runtime-config /run/breg/runtime.yaml --package /run/breg/package --expected-digest "$digest" ||
  setup_failed 'serving apply'
breg_secrets=(cursor-key)
if "$claim"; then breg_secrets+=(call-context-jwks); fi
bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" breg "${breg_secrets[@]}"
if [[ "$profile" == casework ]]; then bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" casework; fi
if [[ "$profile" == coordinator ]]; then
  phase 'package and activate the synthetic Coordinator workflow'
  node --input-type=module - "$yaml" "$generated/secrets/caller" "$REFERENCE_CONFIG/coordinator/default-caller.jwk" <<'JS'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [yaml, caller, destination] = process.argv.slice(2)
const { parse } = await import(pathToFileURL(yaml))
const config = parse(await readFile(join(caller, 'function-caller.yaml'), 'utf8'))
const key = /^secret:file\/(signing-[a-z0-9-]+\.jwk)$/u.exec(config.signingKeyRef)?.[1]
if (!key) throw new Error('The generated function caller has no local signing key reference.')
await writeFile(destination, await readFile(join(caller, key)), { mode: 0o600, flag: 'wx' })
JS
  "$REFERENCE_ARTIFACTS/coordinatorctl" --format json package \
    "$recipe/coordinator/workflow" --output "$REFERENCE_CONFIG/coordinator/package" >"$scratch/coordinator-package.json"
  coordinator_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$scratch/coordinator-package.json")
  node "$recipe/coordinator/prepare.mjs" "$REFERENCE_CONFIG" "$coordinator_digest"
  coordinator_admin=("${run[@]}" coordinator-admin --runtime-config /run/coordinator/runtime.yaml --posture production)
  "${coordinator_admin[@]}" check --deny-warnings
  "${coordinator_admin[@]}" provision --admin-url-file /run/coordinator/secrets/admin-database-url
  "${coordinator_admin[@]}" apply
  "${coordinator_admin[@]}" deployment-status
fi
if [[ "$profile" == breg ]] && ! "$claim"; then
  # Only report service state. The exit trap checks both log streams privately.
  startup=$("${up[@]}" 2>&1) || {
    status=$?
    startup_cause "$startup" >&2
    states=$("${compose[@]}" ps --all --format '{{.Service}} {{.State}} {{.ExitCode}}' 2>/dev/null) ||
      states='Could not read Compose service states.'
    printf 'Reference host startup failed (exit %d).\n%s\n' "$status" "$states" >&2
    exit "$status"
  }
elif ! "${up[@]}"; then
  "${compose[@]}" ps --all
  "${compose[@]}" logs --no-log-prefix issuer-ready gateway-check
  exit 1
fi
if "$candidate" || [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then
  for name in "${image_names[@]}"; do
    svc=$name
    if [[ "$name" == registry-session ]]; then svc=session; fi
    container=$("${compose[@]}" ps --status running -q "$svc")
    [[ -n "$container" ]] || refuse "The $svc container is not running."
    [[ "$(docker inspect --format '{{.Image}}' "$container")" == "${verified_images[$name]}" ]] ||
      refuse "The running $svc container differs from the verified image."
  done
fi
cmp "$REFERENCE_CONFIG/gateway/envoy.json" "$REFERENCE_CONFIG/gateway-checked/envoy.json"
app_mapping=$("${compose[@]}" port edge 8080) || refuse 'Missing app edge mapping.'
issuer_mapping=$("${compose[@]}" port edge 9443) || refuse 'Missing issuer edge mapping.'

# TLS requests through the published gateway reach Session. The application
# probes the functions door and its own listeners. The issuer check's image
# probes serving products on their private loopback.
serving_ready() {
  local status
  local -a https=(curl --disable --silent --noproxy '*' --cacert "$REFERENCE_CONFIG/trust/https-ca.pem"
    --connect-to "127.0.0.1:8443:$app_mapping"
    --max-time 10 --output /dev/null --write-out '%{http_code}')
  status=$("${https[@]}" https://127.0.0.1:8443/session/me) && [[ "$status" == 401 ]] || return 1
  status=$("${https[@]}" https://127.0.0.1:8443/apply/) && [[ "$status" == 302 ]] || return 1
  timeout --kill-after=1s 30s "${compose[@]}" exec -T application node --input-type=module - <<'JS' || return 1
import { request } from 'node:http'

const endpoints = [
  ['http://127.0.0.1:8130/registry-call-pass', 'DELETE', 403],
  ['http://127.0.0.1:8200/', 'HEAD', 200],
  [{ socketPath: '/run/registry/functions/host.sock', path: '/api/functions/register-business' }, 'TRACE', 405],
]
const ready = await Promise.all(endpoints.map(([url, method, expected]) => new Promise(resolve => {
  const address = typeof url === 'string' ? new URL(url) : url
  const options = { method, signal: AbortSignal.timeout(10_000) }
  const report = response => {
    response.resume()
    resolve(response.statusCode === expected)
  }
  const probe = address instanceof URL ? request(address, options, report) : request({ ...address, ...options }, report)
  probe.once('error', () => resolve(false))
  probe.end()
})))
if (!ready.every(Boolean)) process.exitCode = 1
JS
  timeout --kill-after=1s 60s "${run[@]}" --no-deps issuer-ready node --input-type=module - "$profile" <<'JS'
const urls = ['http://127.0.0.1:8100/ready']
if (process.argv[2] === 'casework') urls.push('http://127.0.0.1:8500/ready')
const responses = await Promise.all(urls.map(url => fetch(url, {
  redirect: 'manual', signal: AbortSignal.timeout(10_000),
})))
if (responses.some(response => response.status !== 200)) process.exitCode = 1
JS
}
wait_for_serving() {
  local deadline=$((SECONDS + 180))
  while ((SECONDS < deadline)); do
    if setup_job serving_ready; then
      return 0
    fi
    sleep 1
  done
  return 1
}
wait_for_serving || refuse "The $profile reference host did not become ready."
if [[ "$profile" == coordinator ]]; then
  phase 'read back an authenticated Coordinator completion'
  # Every line the application logged for a Coordinator call, as logged, so an
  # extra field fails the exact check below.
  coordinator_calls() {
    "${compose[@]}" logs --no-log-prefix --no-color application |
      jq -Rsc '[split("\n")[] | fromjson? | select(type == "object" and .caller == "coordinator")]'
  }
  # Function code runs in the host's process and can log its own objects with a
  # caller field. A failed proof prints only each line's caller, its function
  # when the bundle serves it, and a valid status, to show which side answered.
  coordinator_outcome_fields='[.[] | {function: (.function | select(. == "coordinator-check") // null), caller, status: (.status | select(type == "number" and . == floor and . >= 100 and . <= 599) // null)}]'
  coordinator_outcomes() { coordinator_calls | jq -c "$coordinator_outcome_fields"; }
  if ! timeout --kill-after=5s 120s "${run[@]}" --no-deps machine-door-proof; then
    printf 'Coordinator calls the reference host logged: %s\n' "$(coordinator_outcomes)" >&2
    refuse 'Session did not enforce the function machine-door admission rules.'
  fi
  if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then
    phase 'restart only the pinned Functions host'
    started() {
      local service container
      for service in "$@"; do
        container=$("${compose[@]}" ps --status running -q "$service") || return 1
        [[ -n "$container" ]] || return 1
        docker inspect --format '{{.Id}} {{.State.StartedAt}}' "$container" || return 1
      done
    }
    peers=(breg coordinator gateway session function-relay)
    before_host=$(started application)
    before_peers=$(started "${peers[@]}")
    "${compose[@]}" restart --no-deps application
    wait_for_serving || refuse 'The restarted Functions host did not become ready.'
    after_host=$(started application)
    after_peers=$(started "${peers[@]}")
    [[ "$before_host" != "$after_host" && "$before_peers" == "$after_peers" ]] ||
      refuse 'Expected only the Functions host to restart.'
    jq -n --arg image "$runtime_id" --arg bundle "$REGISTRY_FUNCTIONS_BUNDLE_SHA256" \
      --arg manifest "$REGISTRY_FUNCTIONS_MANIFEST_SHA256" --arg declaration "$REGISTRY_FUNCTIONS_DECLARATION_SHA256" '
      {image_id:$image, bundle_sha256:$bundle, manifest_sha256:$manifest, declaration_sha256:$declaration,
       functions_restarted:true, peers_unchanged:true}' >"$scratch/service-runtime.json"
  fi
  if ! timeout --kill-after=5s 180s "${run[@]}" --no-deps coordinator-proof >"$scratch/coordinator-runtime.json"; then
    printf 'Coordinator calls the reference host logged: %s\n' "$(coordinator_outcomes)" >&2
    refuse 'The Coordinator proof failed.'
  fi
  jq -es 'select(length == 1) | .[0] |
    select(.workflow == "reference-coordinator" and .state == "finished"
      and (.runId | test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))
      and (.workflowRevision | test("^sha256:[0-9a-f]{64}$"))) |
    {workflow_id:.workflow, workflow_revision:.workflowRevision, run_id:.runId, state}' \
    "$scratch/coordinator-runtime.json" >"$scratch/coordinator-receipt.json"
  coordinator_calls | jq -e '. == [{"function":"coordinator-check","caller":"coordinator","status":200}]' >/dev/null ||
    refuse 'Only the completed Coordinator run should reach the reference host.'
fi

phase 'start test-only browser edge'
edge_ready="$scratch/browser-edge-ready"
node "$recipe/tests/browser-edge.mjs" "$REFERENCE_CONFIG" "$app_mapping" "$issuer_mapping" "$edge_ready" &
browser_edge_pid=$!
edge_deadline=$((SECONDS + 60))
while [[ ! -f "$edge_ready" ]]; do
  kill -0 "$browser_edge_pid" 2>/dev/null || refuse 'The browser edge failed to start.'
  ((SECONDS < edge_deadline)) || refuse 'The browser edge did not become ready.'
  sleep 0.1
done

bash "$recipe/tests/smoke.sh" "$REFERENCE_CONFIG/trust/https-ca.pem"
kill -0 "$browser_edge_pid" 2>/dev/null || refuse 'The browser edge failed during smoke.'
# Only browser traffic belongs to the proof, never the synthetic smoke header.
node --input-type=module - "$REFERENCE_CONFIG" <<'JS'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
writeFileSync(join(process.argv[2], 'browser-authorization.jsonl'), '', { flag: 'wx', mode: 0o600 })
JS
phase 'run browser proof'
browser_command=(node "$recipe/tests/browser.mjs" "$playwright" "$REFERENCE_CONFIG" "$REFERENCE_CONFIG/browser-passwords"
  "$REGISTRY_FUNCTIONS_BUNDLE" "$profile" "${compose[@]:1}")
if [[ "$profile" != casework ]] && ! "$candidate"; then
  # Bound the browser phase within the reference-host step's 15-minute budget.
  browser_command=(timeout --kill-after=10s 180s "${browser_command[@]}")
fi
if "${browser_command[@]}" >"$proof_path"; then
  phase 'validate browser receipt'
else
  status=$?
  printf 'Reference browser command failed (exit %d).\n' "$status" >&2
  exit "$status"
fi
node "$recipe/tests/receipt.mjs" "$profile" "$scratch/browser-receipt.json" "$REFERENCE_CONFIG/browser-authorization.jsonl"
if "$claim"; then
  phase 'run the external claimant browser proof'
  claim_proof="$REFERENCE_CONFIG/claim-authorization"
  timeout --kill-after=10s 120s node "$recipe/tests/claim-browser.mjs" "$playwright" "$REFERENCE_CONFIG" "$claim_proof/target.json"
  phase 'prove claim service authorization at BReg'
  claim_key=$(jq -er '.clients["register-business-functions-claim-service"].signingKeyRef |
    capture("^secret:file/(?<key>[a-zA-Z0-9._-]+[.]jwk)$").key' "$generated/identity-receipt.json")
  timeout --kill-after=5s 60s "${run[@]}" --no-deps \
    --volume "$recipe/tests/claim-authorization.mjs:/run/claim-authorization.mjs:ro" \
    --volume "$recipe/tests/claim-config.mjs:/run/claim-config.mjs:ro" \
    --volume "$claim_proof/target.json:/run/claim-authorization/target.json:ro" \
    --volume "$claim_proof/proof-reader.jwk:/run/claim-authorization/proof-reader.jwk:ro" \
    --volume "$generated/secrets/session/$claim_key:/run/claim-authorization/claim-service.jwk:ro" \
    issuer-ready node /run/claim-authorization.mjs
fi
stop_browser_edge || refuse 'The browser edge did not finish cleanly.'
phase 'browser receipt validated'
phase 'prove the call pass doors from the function host and products positions'
REFERENCE_JOURNAL_PROOF="$mounted_journal" node "$recipe/tests/door-proof.mjs" "$REFERENCE_CONFIG" "$REFERENCE_CONFIG/browser-passwords" "$REGISTRY_FUNCTIONS_BUNDLE" \
  "$REGISTRY_FUNCTIONS_BUNDLE_SHA256" "${app_mapping##*:}" "${issuer_mapping##*:}" "${compose[@]:1}" >"$scratch/door-proof.json" || {
  status=$?
  printf 'The call pass door proof failed (exit %d).\n' "$status" >&2
  exit "$status"
}
jq -ces 'select(length == 1) | .[0] | select(type == "object" and .doors == "proved") |
  {registrationReplay,codeOnlyRollout,functionTimeouts,hostFailure,journalRecovery}' "$scratch/door-proof.json" >&2 2>/dev/null ||
  refuse 'Expected one successful call pass door proof.'
if [[ "$profile" == casework ]]; then
  phase 'follow one call across the Session, BReg and Casework logs'
  node "$recipe/tests/review-trace.mjs" "$REFERENCE_CONFIG" "$REFERENCE_CONFIG/browser-passwords" \
    "${app_mapping##*:}" "${issuer_mapping##*:}" "${compose[@]:1}" >"$scratch/review-trace.json" || {
    status=$?
    printf 'The review trace journey failed (exit %d).\n' "$status" >&2
    exit "$status"
  }
  jq -ces 'select(length == 1) | .[0]' "$scratch/review-trace.json" >&2 ||
    refuse 'Expected one successful review trace journey.'
fi
coordinator_receipt=()
if [[ "$profile" == coordinator ]]; then
  coordinator_receipt=(--slurpfile coordinator "$scratch/coordinator-receipt.json")
fi
if "$candidate"; then
  if [[ "$profile" == coordinator ]]; then
    coordinator_receipt+=(--slurpfile coordinator_runtime "$scratch/coordinator-runtime.json")
  fi
  phase 'assemble candidate receipt'
  gateway=$(sha256sum "$REFERENCE_CONFIG/gateway-checked/envoy.json" | cut -d' ' -f1)
  schema_receipt=$(sha256sum "$scratch/rehearsal/receipt.json" | cut -d' ' -f1)
  proof_path="$scratch/proof.json"
  jq --arg digest "$digest" --arg schema_receipt "$schema_receipt" --arg gateway "$gateway" \
    --arg bundle "$REGISTRY_FUNCTIONS_BUNDLE_SHA256" --slurpfile browser "$scratch/browser-receipt.json" "${coordinator_receipt[@]}" '
    . + {package_digest:$digest, schema_test_receipt_sha256:$schema_receipt,
         gateway_sha256:$gateway, preview_bundle_sha256:$bundle, browser:$browser[0]}
    | if .profile == "coordinator" then
        . + {coordinator:$ARGS.named.coordinator[0], coordinator_runtime:$ARGS.named.coordinator_runtime[0]}
      else . end' \
    "$binding" >"$proof_path"
elif [[ "$profile" == coordinator ]]; then
  proof_path="$scratch/proof.json"
  if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then
    coordinator_receipt+=(--slurpfile runtime "$scratch/service-runtime.json" --slurpfile doors "$scratch/door-proof.json")
  fi
  jq -e "${coordinator_receipt[@]}" '. + {coordinator:$coordinator[0]} |
    if $ARGS.named.runtime then
      $ARGS.named.doors[0].committedTimeout as $proof |
      select($proof == ({status:504,outcomeUnknown:true,committed:1,replayed:true} +
        (if env.REFERENCE_SERVICE_RUNTIME_CRASH == "1" then
          {interruption:{status:502,outcomeUnknown:true,calls:3}}
        else {} end))) |
      . + {service_runtime:($ARGS.named.runtime[0] + {committed_timeout:$proof})}
    else . end' \
    "$scratch/browser-receipt.json" >"$proof_path"
fi
