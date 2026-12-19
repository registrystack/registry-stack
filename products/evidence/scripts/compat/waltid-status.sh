#!/usr/bin/env bash
# Opt-in walt.id wallet refresh and verifier-api2 status policy check.
#
# The script starts a local status-enabled Evidence from the standalone example,
# issues one holder-bound SD-JWT VC that carries a Token Status List reference,
# imports it into wallet-api2 and checks the wallet and a fresh verifier
# session three times: while valid, after `evidence
# credential-status suspend --entry`, and after `revoke --entry`. Each change
# first waits for Evidence to publish a list that carries it. Any other answer
# fails, and so does any walt.id limitation.
#
# Everything is local and synthetic. The wallet reaches Evidence over HTTPS
# through a TLS terminator with a throwaway certificate authority. The
# terminator, the authority, the wallet trust store and the wallet's private
# network opt-in exist only inside this rig.
#
# Inputs:
#   EVIDENCE_WALLET_COMPAT=1        required, the opt-in
#   EVIDENCE_BIN, EVIDENCECTL_BIN, RSTACK_BIN
#                                   absolute paths of binaries built from this checkout
#   EVIDENCE_STATUS_DATABASE_URL    an empty, disposable PostgreSQL database that
#                                   accepts plaintext on loopback
# Both pinned images must be present locally: the script never pulls.
# Synthetic run material stays in a new directory under TMPDIR, printed at exit.
set -euo pipefail

readonly waltid_image='waltid/wallet-api2@sha256:3ec756cbdfb007681a31400760081ff865178aff2357e64e59d4747b092a8c9d'
readonly verifier_image='waltid/verifier-api2@sha256:6ebd6a0beebf019ea2e386090c409890054fe6ae4c2508e575c455a58bf52eae'
readonly verifier_port=18491
readonly verifier_origin="http://127.0.0.1:$verifier_port"
readonly status_host='evidence.waltid-status.test'
readonly tls_port=18443
readonly evidence_port=18480
readonly source_port=18481
readonly wallet_port=18490
readonly provider_origin="https://$status_host:$tls_port"
readonly evidence_origin="http://127.0.0.1:$evidence_port"
readonly wallet_origin="http://127.0.0.1:$wallet_port"
readonly publication_interval_seconds=60
# verifier-api2 caches the previous list for up to its ttl after the fetch.
# Waiting one full ttl also clears wallet-api2's 30-second DEFERRED window.
readonly refresh_interval_seconds=$((publication_interval_seconds + 1))

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

if [[ "${EVIDENCE_WALLET_COMPAT:-}" != 1 ]]; then
  printf 'Set EVIDENCE_WALLET_COMPAT=1 to run the walt.id status compatibility check.\n' >&2
  exit 2
fi
for variable in EVIDENCE_BIN EVIDENCECTL_BIN RSTACK_BIN EVIDENCE_STATUS_DATABASE_URL; do
  [[ -n "${!variable:-}" ]] || fail "$variable is required"
done
for binary in "$EVIDENCE_BIN" "$EVIDENCECTL_BIN" "$RSTACK_BIN"; do
  [[ "$binary" == /* && -x "$binary" ]] || fail "$binary is not an absolute path to an executable"
done
for tool in curl docker jq node openssl python3 realpath; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required on PATH"
done
script_dir=$(dirname "$(realpath "$0")")
node --input-type=module -e 'process.exit(typeof import.meta.main === "boolean" ? 0 : 1)' ||
  fail "use Node.js 24.2 or later for import.meta.main"
for image in "$waltid_image" "$verifier_image"; do
  docker image inspect "$image" >/dev/null 2>&1 ||
    fail "the pinned image $image is not present locally; this check never pulls"
done

work=$(mktemp -d "${TMPDIR:-/tmp}/waltid-status.XXXXXX")
work=$(realpath "$work")
chmod 700 "$work"
project="$work/project"
candidate="$work/candidate"
secrets="$project/.generated/secrets"
package_root="$project/.generated/package"
containers=()
issuer_run=
pids=()

# Use source binaries even when the caller has a managed release selected.
# Token and stop have no project to select their host, so keep Evidence first.
mkdir "$work/install"
dev=("$RSTACK_BIN" --install-root "$work/install" --format json dev)
export RSTACK_DEV_STATE_DIR="$work/state"
unset RSTACK_BREGCTL_BIN RSTACK_CASEWORKCTL_BIN
export RSTACK_EVIDENCE_BIN="$EVIDENCE_BIN" RSTACK_EVIDENCECTL_BIN="$EVIDENCECTL_BIN"

cleanup() {
  local pid
  if ((${#containers[@]})); then
    docker rm -f "${containers[@]}" >/dev/null || printf 'Could not remove test containers\n' >&2
  fi
  for pid in "${pids[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if [[ -n "$issuer_run" ]]; then
    "${dev[@]}" stop "$issuer_run" >/dev/null 2>&1 || printf 'Could not stop the test issuer\n' >&2
  fi
  printf 'Synthetic run material and logs: %s\n' "$work" >&2
}
trap cleanup EXIT

# Run a background process with its output in a log, and stop it at exit.
start() {
  local name=$1
  shift
  "$@" >"$work/$name.log" 2>&1 &
  pids+=("$!")
}

wait_for() {
  local description=$1 url=$2 waited=0
  until curl --silent --fail --output /dev/null --max-time 2 "$url"; do
    ((waited < 120)) || fail "$description was not ready within 120 seconds; logs in $work"
    sleep 1
    waited=$((waited + 1))
  done
}

# Read one entry of a Token Status List JWT: 2 bits at index `idx`.
status_value() {
  python3 -I -c '
import base64, json, sys, zlib
jwt, idx = sys.stdin.read().strip(), int(sys.argv[1])
def decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
claims = json.loads(decode(jwt.split(".")[1]))
bits = claims["status_list"]["bits"]
lst = zlib.decompress(decode(claims["status_list"]["lst"]))
per_byte = 8 // bits
value = (lst[idx // per_byte] >> ((idx % per_byte) * bits)) & ((1 << bits) - 1)
print(claims["iat"], value)
' "$1"
}

printf '1. Prepare a status-enabled copy of the standalone example\n'
"$EVIDENCECTL_BIN" init "$project" >"$work/init.log" 2>&1 ||
  fail "evidencectl init failed; see $work/init.log"
issuer_report=$("${dev[@]}" issuer --ttl 1h "$project") ||
  fail "rstack dev issuer failed"
issuer_run=$(jq -r .run_id <<<"$issuer_report")
issuer=$(jq -r .issuer <<<"$issuer_report")
issuer_jwks=$(jq -r .jwks_uri <<<"$issuer_report")
python3 -I - "$project" "$provider_origin" "$evidence_port" "$source_port" "$issuer" "$issuer_jwks" <<'PYTHON'
import pathlib
import sys

project, provider_origin, evidence_port, source_port, issuer, issuer_jwks = sys.argv[1:]
root = pathlib.Path(project)


def replace(relative, old, new, count=1):
    path = root / relative
    text = path.read_text()
    if text.count(old) != count:
        raise SystemExit(f"{relative}: expected {count} of {old!r}, found {text.count(old)}")
    path.write_text(text.replace(old, new))


# adult-status becomes holder-bound, is issued only as an SD-JWT VC and
# declares credential status.
replace(
    "evidence.yaml",
    "    subjectBinding: audience-scoped\n    representations:\n    - signed-jws\n"
    "    observationTimezone: Asia/Bangkok\n",
    "    subjectBinding: holder-bound\n    representations:\n    - sd-jwt-vc\n"
    "    credentialStatus: {}\n    observationTimezone: Asia/Bangkok\n",
)
replace(
    "dev-authority.yaml",
    "    - definition: adult-status\n      purpose: age-check\n"
    "      audienceFrom: authenticated-requester\n      representations:\n"
    "      - signed-jws\n      subjectBinding: audience-scoped\n",
    "    - definition: adult-status\n      purpose: age-check\n"
    "      audienceFrom: authenticated-requester\n      representations:\n"
    "      - sd-jwt-vc\n      subjectBinding: holder-bound\n",
)
target = "local-target.yaml"
replace(target, "  providerId: urn:example:provider:standalone-evidence\n", f"  providerId: {provider_origin}\n")
replace(target, "127.0.0.1:8080", f"127.0.0.1:{evidence_port}", count=2)
replace(target, "origin: http://127.0.0.1:8081", f"origin: http://127.0.0.1:{source_port}")
# Point the caller issuer at the rstack dev issuer, as rstack dev start does.
replace(target, "uri: http://127.0.0.1:8082/oauth2/jwks", f"uri: {issuer_jwks}")
replace(target, "issuer: http://127.0.0.1:8082", f"issuer: {issuer}")
replace(target, "        - RS256\n", "        - ES256\n")
replace(target, "maximumTokenLifetimeSeconds: 300", "maximumTokenLifetimeSeconds: 3600")
PYTHON
cat >>"$project/local-target.yaml" <<YAML
credentialStatus:
  database:
    runtimeUrlRef: secret:file/status-database-url
    migrationUrlRef: secret:file/status-database-url
    transport: loopback-plaintext
  pseudonymKeys:
    current:
      version: 1
      keyRef: secret:file/status-pseudonym-key
  holderDigestKeys:
    current:
      version: 1
      keyRef: secret:file/status-holder-digest-key
  publicationIntervalSeconds: $publication_interval_seconds
  listLifetimeSeconds: 600
YAML

openssl rand -hex 24 | tr -d '\n' >"$secrets/synthetic-source-token"
printf '%s' "$EVIDENCE_STATUS_DATABASE_URL" >"$secrets/status-database-url"
unset EVIDENCE_STATUS_DATABASE_URL
openssl rand -hex 32 | tr -d '\n' >"$secrets/status-pseudonym-key"
openssl rand -hex 32 | tr -d '\n' >"$secrets/status-holder-digest-key"
chmod 600 "$secrets"/*

printf '2. Package it and activate the authority\n'
"$EVIDENCECTL_BIN" package --posture development --target "$project/local-target.yaml" \
  --output "$candidate" "$project" >"$work/package.log" 2>&1 ||
  fail "evidencectl package failed; see $work/package.log"
cp -R "$candidate/bundle" "$package_root"
find "$package_root" -type d -exec chmod 555 {} +
find "$package_root" -type f -exec chmod 444 {} +
chmod 444 "$candidate/runtime.yaml"
runtime_config="$candidate/runtime.yaml"
"$EVIDENCE_BIN" authority activate --posture development --runtime-config "$runtime_config" \
  --document "$candidate/compiled-authority.yaml" >"$work/activate.log" 2>&1 ||
  fail "authority activation failed; see $work/activate.log"

printf '3. Start the source mock, Evidence and the TLS terminator\n'
# The mock resolves its case files beneath the current project directory.
cd "$project"
start source-mock "$EVIDENCECTL_BIN" source mock serve --config mocks/source.yaml \
  --http-addr "127.0.0.1:$source_port" --bearer-token-file "$secrets/synthetic-source-token"
cd "$work"
waited=0
until grep -q '^Source mock ready' "$work/source-mock.log"; do
  ((waited < 60)) || fail "the source mock was not ready within 60 seconds; see $work/source-mock.log"
  sleep 1
  waited=$((waited + 1))
done
start evidence "$EVIDENCE_BIN" serve --posture development --runtime-config "$runtime_config"
wait_for Evidence "$evidence_origin/health"

gateway=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
tls="$work/tls"
mkdir -p "$tls/trust"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj '/CN=waltid-status throwaway CA' -keyout "$tls/ca.key" -out "$tls/trust/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$status_host" \
  -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:%s\n' "$status_host" >"$tls/server.ext"
openssl x509 -req -in "$tls/server.csr" -CA "$tls/trust/ca.pem" -CAkey "$tls/ca.key" \
  -CAcreateserial -days 1 -extfile "$tls/server.ext" -out "$tls/server.pem" 2>/dev/null
start tls-terminator python3 -I -c '
import socket, ssl, sys, threading
listen_host, listen_port, upstream_port, cert, key = sys.argv[1:]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
def pipe(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        pass
    finally:
        for end in (source, target):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
def serve(client):
    try:
        secure = context.wrap_socket(client, server_side=True)
    except (OSError, ssl.SSLError) as error:
        print("handshake refused:", error, flush=True)
        client.close()
        return
    upstream = socket.create_connection(("127.0.0.1", int(upstream_port)))
    threading.Thread(target=pipe, args=(upstream, secure), daemon=True).start()
    pipe(secure, upstream)
listener = socket.create_server((listen_host, int(listen_port)))
print("terminating TLS on", listen_host, listen_port, flush=True)
while True:
    connection, _ = listener.accept()
    threading.Thread(target=serve, args=(connection,), daemon=True).start()
' "$gateway" "$tls_port" "$evidence_port" "$tls/server.pem" "$tls/server.key"
curl --silent --fail --retry 10 --retry-connrefused --retry-delay 1 --output /dev/null \
  --cacert "$tls/trust/ca.pem" --resolve "$status_host:$tls_port:$gateway" \
  "$provider_origin/.well-known/jwt-vc-issuer" || fail "Evidence is not reachable through the TLS terminator"

printf '4. Issue one holder-bound SD-JWT VC that carries a status reference\n'
header_file=$("${dev[@]}" token --as caller "$issuer_run" |
  jq -r '.credentials[] | select(.product == "evidence") | .header_file')
"$EVIDENCECTL_BIN" keygen holder --output-dir "$work/holder" >"$work/holder.log" 2>&1
request_nonce=$(openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
jq -n --arg nonce "$request_nonce" --slurpfile holder "$work/holder/holder-p256-public.jwk.json" '{
  requestNonce: $nonce,
  requirement: "urn:example:requirement:adult-status:v1",
  purpose: "age-check",
  subjects: [{role: "subject", selector: {profile: "record-by-id", values: {"record-id": "adult"}}}],
  holderKeys: $holder
}' >"$work/request.json"
curl --silent --show-error --fail-with-body --header "@$header_file" \
  --header 'Content-Type: application/json' --header 'Accept: application/dc+sd-jwt' \
  --data-binary "@$work/request.json" --output "$work/credential.txt" \
  "$evidence_origin/v1/evidence" || fail "Evidence refused the request"
status_claim=$(cut -d '~' -f 1 "$work/credential.txt" | cut -d . -f 2 |
  python3 -I -c 'import base64, json, sys; part = sys.stdin.read().strip(); print(json.dumps(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["status"]))')
list_uri=$(jq -r .status_list.uri <<<"$status_claim")
index=$(jq -r .status_list.idx <<<"$status_claim")
[[ "$list_uri" == "$provider_origin/status/v1/lists/"* ]] ||
  fail "the status list is not on the provider origin"
list_id=${list_uri##*/}
[[ "$index" =~ ^[0-9]+$ ]] || fail "missing status index"

printf '5. Import the credential into the pinned walt.id wallet-api2\n'
wallet_config="$work/wallet-config"
mkdir -p "$wallet_config"
printf 'enabledFeatures = []\ndisabledFeatures = []\n' >"$wallet_config/_features.conf"
printf 'webHost = "0.0.0.0"\nwebPort = 4000\n' >"$wallet_config/web.conf"
printf 'publicBaseUrl = "%s"\n' "$wallet_origin" >"$wallet_config/wallet-service.conf"
# The wallet reaches Evidence on the docker host gateway, a private address its
# fetch guard refuses unless the deployment allows private networks.
printf 'allowLoopback = false\nallowPrivateNetworks = true\ntrustedHostSuffixes = []\n' \
  >"$wallet_config/network-fetch-guard.conf"
docker run --rm --pull never --memory 512m --name "waltid-status-keytool-$$" --user "$(id -u):$(id -g)" -v "$tls/trust:/trust" \
  --entrypoint keytool "$waltid_image" -importcert -noprompt -alias throwaway-ca \
  -file /trust/ca.pem -keystore /trust/truststore.p12 -storetype PKCS12 \
  -storepass changeit >"$work/truststore.log" 2>&1 || fail "the wallet trust store was not created"
verifier_config="$work/verifier-config"
mkdir "$verifier_config"
cp "$wallet_config"/{_features,web,network-fetch-guard}.conf "$verifier_config/"
printf 'clientMetadata: {client_name: "Verifier"}\nurlPrefix: "%s/verification-session"\nurlHost: "openid4vp://authorize"\n' \
  "$verifier_origin" >"$verifier_config/verifier-service.conf"

start_waltid() {
  local service=$1 port=$2 config=$3 image=$4 id
  id=$(docker run --detach --pull never --memory 1g --name "waltid-status-$service-$$" \
    --publish "127.0.0.1:$port:4000" --add-host "$status_host:host-gateway" \
    --volume "$config:/waltid-$service/config:ro" --volume "$tls/trust:/trust:ro" \
    --env 'JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/trust/truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=PKCS12' \
    "$image")
  containers+=("$id")
}
start_waltid verifier-api2 "$verifier_port" "$verifier_config" "$verifier_image"
start_waltid wallet-api2 "$wallet_port" "$wallet_config" "$waltid_image"
wait_for verifier-api2 "$verifier_origin/livez"
waited=0
until wallet_id=$(curl --silent --fail -X POST -H 'Content-Type: application/json' -d '{}' \
  "$wallet_origin/wallet" 2>/dev/null | jq -er .walletId); do
  ((waited < 120)) || fail "wallet-api2 was not ready within 120 seconds"
  sleep 1
  waited=$((waited + 1))
done
jq -n --rawfile credential "$work/credential.txt" '{rawCredential: ($credential | rtrimstr("\n"))}' |
  curl --silent --show-error --fail-with-body -X POST -H 'Content-Type: application/json' \
    --data-binary @- --output "$work/imported.json" "$wallet_origin/wallet/$wallet_id/credentials/import" ||
  fail "wallet-api2 refused to import the credential"
credential_id=$(jq -er .id "$work/imported.json")

# Ask wallet-api2 for a forced refresh and require exactly one expected kind.
check_wallet() {
  local label=$1 expected=$2 expected_value=$3 response entry kind outcome errors value
  response=$(curl --silent --show-error --fail-with-body -X POST -H 'Content-Type: application/json' \
    -d '{"mode": "FORCE"}' "$wallet_origin/wallet/$wallet_id/credential-status/refresh") ||
    fail "wallet-api2 refresh failed while $label"
  printf '%s\n' "$response" >"$work/refresh-$label.json"
  entry=$(jq -c --arg id "$credential_id" '[.[] | select(.reference | tostring | contains($id))][0]' <<<"$response")
  outcome=$(jq -r .outcome <<<"$entry")
  kind=$(jq -r .presentation.kind <<<"$entry")
  errors=$(jq -r .hasCheckErrors <<<"$entry")
  value=$(jq -r '[.status.entries[]?.check.observation.value] | join(",")' <<<"$entry")
  printf '   walt.id %s: outcome=%s kind=%s observedValue=%s hasCheckErrors=%s\n' \
    "$label" "$outcome" "$kind" "$value" "$errors"
  [[ "$outcome" == COMPLETED && "$errors" == false ]] ||
    fail "wallet-api2 did not complete a clean status check while $label; see $work/refresh-$label.json"
  [[ "$kind" == "$expected" && "$value" == "$expected_value" ]] ||
    fail "wallet-api2 reported $kind ($value) for a $label credential, expected $expected ($expected_value); see $work/refresh-$label.json"
}

# Wait until Evidence serves a list newer than `after` whose entry holds `value`.
wait_for_published() {
  local value=$1 after=$2 deadline observed list_jwt
  deadline=$(($(date +%s) + 3 * publication_interval_seconds))
  while (($(date +%s) < deadline)); do
    # Until the first publication the list route answers with a problem.
    observed=
    if list_jwt=$(curl --silent --fail -H 'Accept: application/statuslist+jwt' \
      "$evidence_origin/status/v1/lists/$list_id"); then
      observed=$(status_value "$index" <<<"$list_jwt")
    fi
    if [[ -n "$observed" ]] && ((${observed% *} > after)) && [[ "${observed#* }" == "$value" ]]; then
      printf '   published list iat=%s holds 0x0%s for the entry\n' "${observed% *}" "$value"
      return
    fi
    sleep 5
  done
  fail "Evidence did not publish status 0x0$value within $((3 * publication_interval_seconds)) seconds"
}

operator() {
  local action=$1
  "$EVIDENCE_BIN" credential-status "$action" --posture development --runtime-config "$runtime_config" \
    --entry "$list_id/$index" --operator-reference OPS-WALTID-1 --case-reference waltid-status-check \
    --reason compatibility-check >"$work/operator-$action.json" 2>"$work/operator-$action.log" ||
    fail "evidence credential-status $action failed; see $work/operator-$action.log"
  printf '   evidence credential-status %s: %s\n' "$action" "$(jq -c '{matched, changed, refused}' "$work/operator-$action.json")"
}

next_refresh=0
check_status() {
  local delay
  delay=$((next_refresh - $(date +%s)))
  ((delay <= 0)) || sleep "$delay"
  check_wallet "$@"
  node "$script_dir/waltid-verifier.mjs" "$verifier_origin" "$3"
  next_refresh=$(($(date +%s) + refresh_interval_seconds))
  if [[ -n ${INJI_STATUS_HOME:-} ]]; then
    node "$script_dir/inji-status/wallet.cjs" "$1" "$status_host" "$waltid_image"
  fi
}

printf '6. The wallet and verifier check the valid credential\n'
wait_for_published 0 0
check_status valid CHECKED 0

printf '7. Suspend the entry and check again after the next published list\n'
changed_at=$(date +%s)
operator suspend
wait_for_published 2 "$changed_at"
check_status suspended SUSPENDED 2

printf '8. Revoke the entry and check again after the next published list\n'
changed_at=$(date +%s)
operator revoke
wait_for_published 1 "$changed_at"
check_status revoked INVALID 1

printf 'PASS: walt.id wallet-api2 and verifier-api2 reported the valid, suspended and revoked Evidence credential correctly\n'
