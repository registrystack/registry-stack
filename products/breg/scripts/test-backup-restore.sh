#!/usr/bin/env bash
set -euo pipefail

# Proves the documented logical backup and restore of a Base Registry Engine
# database with the public binaries and the PostgreSQL tools. A registry is
# packaged, applied, and served; it commits records, a patch, an open import
# authority, one delivered webhook, and one webhook still pending when
# `pg_dump` runs. After the backup the original closes the authority, delivers
# the pending webhook, and commits one more record, then stops for good. The
# dump is restored into a fresh database, and the restored copy must refuse to
# serve until `bregctl instance-claim adopt --acknowledge-original-retired`.
# Once adopted it serves the committed state of the backup point, its import
# authority is superseded, it re-sends only the delivery that was pending at
# the backup point, under the same webhook id, its audit stream continues
# in the same files, and it accepts a write. With a PostgreSQL container, the
# dump is also restored into a second, empty cluster, which first needs the
# roles a dump does not carry. An administrator with CREATEROLE and CREATEDB
# restores it there. A second registry that answers bbox queries is restored
# into another empty cluster by a superuser, and serves once `bregctl
# provision` has added the bbox membership. Another registry holds the
# definitions whose text a restore changes. `bregctl instance-claim adopt`
# writes them again and names them, and the restored copy serves. A copy
# restored without its grants or comments, a restore over the original
# database, and a row that breaks a rule are each refused with their next step.

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repository_root=$(cd -- "$script_dir/../../.." && pwd)
. "$repository_root/scripts/cargo-runtime-library-path.sh"
temporary_root=""
breg_pid=""
receiver_pid=""
restore_admin_url=""
restore_migration_role=""
restore_runtime_role=""
restore_databases=()
second_cluster=""
second_cluster_relay_pid=""
second_cluster_endpoint=""
if [[ "$#" -ne 0 ]]; then
  printf '%s\n' 'usage: test-backup-restore.sh' >&2
  exit 2
fi

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf '%s\n' "$1 is required for the backup and restore workflow." >&2
    exit 2
  fi
}

checkpoint() {
  printf 'backup and restore workflow: %s\n' "$1" >&2
}

fail() {
  printf 'backup and restore workflow failed: %s\n' "$1" >&2
  exit 1
}

stop_server() {
  if [[ -n "$breg_pid" ]]; then
    kill "$breg_pid" >/dev/null 2>&1 || true
    wait "$breg_pid" >/dev/null 2>&1 || true
  fi
  breg_pid=""
}

# The second cluster runs in the PostgreSQL container in its own directory. Its
# own tools reach it on a Unix socket there. `bregctl` and `breg` reach it over
# TLS, through a relay on this host to the container's address, so the
# container must be reachable from this host.
in_second_cluster() {
  local login=$1
  shift
  docker exec -i --user postgres -e PGHOST="$second_cluster" -e PGPORT=5433 -e PGUSER="$login" \
    "$postgres_container_id" "$@"
}

start_second_cluster() {
  local address
  second_cluster=$(docker exec --user postgres "$postgres_container_id" mktemp -d /tmp/breg-restore-cluster.XXXXXX)
  in_second_cluster postgres initdb --username postgres --auth-local trust --auth-host scram-sha-256 \
    --pwfile=/dev/stdin --no-sync -D "$second_cluster/data" <<<"$restore_password" >/dev/null
  # The certificate the first server presents names the host this script uses.
  psql "$restore_admin_url" -v ON_ERROR_STOP=1 -tAq -F ' ' -c "
    SELECT CASE WHEN file LIKE '/%' THEN file ELSE current_setting('data_directory') || '/' || file END
      FROM unnest(ARRAY[current_setting('ssl_cert_file'), current_setting('ssl_key_file')]) AS file" \
    >"$temporary_root/server-certificate-paths"
  # shellcheck disable=SC2016 # The shell in the container expands these.
  in_second_cluster postgres sh -eu -c '
    umask 077
    cp "$1" "$3/server.crt"
    cp "$2" "$3/server.key"
    printf "hostssl all all all scram-sha-256\n" >>"$3/pg_hba.conf"
  ' sh "$(sed -n 1p "$temporary_root/server-certificate-paths")" \
    "$(sed -n 2p "$temporary_root/server-certificate-paths")" "$second_cluster/data"
  in_second_cluster postgres pg_ctl --silent -w -D "$second_cluster/data" -l "$second_cluster/server.log" \
    -o "-c port=5433 -c listen_addresses='*' -c ssl=on -c unix_socket_directories=$second_cluster" start >/dev/null
  address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' \
    "$postgres_container_id" | sed -n 1p)
  [[ -n "$address" ]] || fail "the PostgreSQL container has no address"
  : >"$temporary_root/relay-address"
  python3 "$temporary_root/relay.py" "$address" 5433 "$temporary_root/relay-address" &
  second_cluster_relay_pid=$!
  for _ in $(seq 1 240); do
    [[ -s "$temporary_root/relay-address" ]] && break
    sleep 0.25
  done
  second_cluster_endpoint=$(<"$temporary_root/relay-address")
  [[ -n "$second_cluster_endpoint" ]] || fail "the relay to the second cluster did not start"
}

second_cluster_url() {
  printf 'postgresql://%s:%s@%s/%s?sslmode=require' "$2" "$restore_password" "$second_cluster_endpoint" "$1"
}

stop_second_cluster() {
  if [[ -n "$second_cluster_relay_pid" ]]; then
    kill "$second_cluster_relay_pid" >/dev/null 2>&1 || true
    wait "$second_cluster_relay_pid" >/dev/null 2>&1 || true
  fi
  second_cluster_relay_pid=""
  case "$second_cluster" in
    /tmp/breg-restore-cluster.*)
      in_second_cluster postgres pg_ctl --silent -m immediate -D "$second_cluster/data" stop >/dev/null 2>&1
      in_second_cluster postgres rm -r -- "$second_cluster"
      ;;
  esac
  second_cluster=""
}

cleanup() {
  stop_server
  if [[ -n "$receiver_pid" ]]; then
    kill "$receiver_pid" >/dev/null 2>&1 || true
    wait "$receiver_pid" >/dev/null 2>&1 || true
  fi
  if [[ "${BREG_RESTORE_KEEP_TEMP:-0}" == "1" ]]; then
    printf '%s\n' "backup and restore workflow preserved temporary root and databases: $temporary_root" >&2
    return 0
  fi
  stop_second_cluster || true
  local database
  for database in "${restore_databases[@]}"; do
    psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
      -c "DROP DATABASE IF EXISTS \"$database\" WITH (FORCE);" >/dev/null 2>&1 || true
  done
  if [[ -n "$restore_migration_role" && -n "$restore_runtime_role" ]]; then
    derived_roles=$(psql "$restore_admin_url" -v ON_ERROR_STOP=1 -tAq \
      -c "SELECT g.rolname::text FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member ON member.oid = m.member JOIN pg_catalog.pg_roles g ON g.oid = m.roleid WHERE member.rolname = '$restore_runtime_role' AND (g.rolname ~ ('^${restore_runtime_role}__p_[0-9a-f]{16}$') OR g.rolname ~ '^breg_p_[0-9a-f]{16}$') ORDER BY g.rolname;" 2>/dev/null || true)
    while IFS= read -r derived_role; do
      [[ -n "$derived_role" ]] || continue
      psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
        -c "DROP ROLE IF EXISTS \"$derived_role\";" >/dev/null 2>&1 || true
    done <<<"$derived_roles"
    psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
      -c "DROP ROLE IF EXISTS \"${restore_runtime_role}__spatial_bbox\"; DROP ROLE IF EXISTS \"$restore_runtime_role\"; DROP ROLE IF EXISTS \"$restore_migration_role\";" >/dev/null 2>&1 || true
  fi
  case "$temporary_root" in
    "$repository_root"/.breg-restore.*)
      if [[ -d "$temporary_root" && ! -L "$temporary_root" ]]; then
        rm -rf -- "$temporary_root"
      fi
      ;;
    "") ;;
    *)
      printf '%s\n' 'backup and restore workflow temporary directory did not match its validated location' >&2
      return 1
      ;;
  esac
}
trap cleanup EXIT HUP INT TERM

require_command openssl
require_command psql
require_command python3

if [[ -z "${BREG_TEST_DATABASE_URL:-}" ]]; then
  printf '%s\n' 'BREG_TEST_DATABASE_URL must be set for the backup and restore workflow.' >&2
  exit 2
fi
if [[ -z "${BREG_TEST_TLS_CA_PEM_PATH:-}" ]]; then
  printf '%s\n' 'BREG_TEST_TLS_CA_PEM_PATH must be set for the backup and restore workflow after the PostgreSQL TLS proof.' >&2
  exit 2
fi
case "$BREG_TEST_TLS_CA_PEM_PATH" in
  /*) ;;
  *)
    printf '%s\n' 'BREG_TEST_TLS_CA_PEM_PATH must be an absolute file path.' >&2
    exit 2
    ;;
esac
if [[ -L "$BREG_TEST_TLS_CA_PEM_PATH" || ! -s "$BREG_TEST_TLS_CA_PEM_PATH" ]]; then
  printf '%s\n' 'BREG_TEST_TLS_CA_PEM_PATH must name a non-empty regular file.' >&2
  exit 2
fi
openssl x509 -in "$BREG_TEST_TLS_CA_PEM_PATH" -noout >/dev/null 2>&1 || {
  printf '%s\n' 'BREG_TEST_TLS_CA_PEM_PATH must contain a PEM certificate.' >&2
  exit 2
}
# The dump and the restore run as the administrator. With a container id they
# run inside the PostgreSQL container, so the client tools always match the
# server's major version; without one the host tools must match it.
postgres_container_id=${BREG_TEST_TLS_POSTGRES_CONTAINER_ID:-}
if [[ -n "$postgres_container_id" ]]; then
  require_command docker
else
  require_command pg_dump
  require_command pg_restore
fi

umask 077
checkpoint "preparing disposable TLS PostgreSQL resources and local credentials"
temporary_root=$(mktemp -d "$repository_root/.breg-restore.XXXXXX")
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

bregctl=${BREGCTL_BIN:-"$repository_root/target/debug/bregctl"}
breg=${BREG_BIN:-"$repository_root/target/debug/breg"}

if [[ "${BREG_SKIP_BUILD:-0}" != "1" ]]; then
  registry_cargo_build "$repository_root" \
    --manifest-path "$repository_root/Cargo.toml" --locked \
    -p registry-bregctl \
    -p registry-breg \
    --features registry-breg/runtime
else
  registry_prepare_cargo_runtime "$repository_root" \
    --manifest-path "$repository_root/Cargo.toml" --locked \
    -p registry-bregctl \
    -p registry-breg \
    --features registry-breg/runtime
fi
for binary in "$bregctl" "$breg"; do
  if [[ ! -x "$binary" ]]; then
    printf 'candidate BReg binary is not executable: %s\n' "$binary" >&2
    exit 2
  fi
done
export SSL_CERT_FILE="$BREG_TEST_TLS_CA_PEM_PATH"

json_field() {
  python3 - "$1" "$2" <<'PY'
import json
import sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
for part in sys.argv[2].split("."):
    value = value[int(part)] if isinstance(value, list) else value[part]
print(value)
PY
}

# Runs one bregctl command with a JSON report and names the refusal codes on
# failure. The report never carries a credential or a connection URL.
run_json() {
  local output=$1
  local status
  shift
  if "$bregctl" --format json "$@" >"$output"; then
    return 0
  else
    status=$?
  fi
  python3 - "$output" "$1" <<'PY' >&2
import json
import sys
try:
    document = json.load(open(sys.argv[1], encoding="utf-8"))
    diagnostics = [f"{item.get('code')}: {item.get('message')}"
                   for item in document.get("diagnostics", []) if item.get("code")]
except Exception:
    diagnostics = []
print(f"bregctl {sys.argv[2]} refused; diagnostics: {'; '.join(diagnostics) or 'unavailable'}")
PY
  return "$status"
}

assert_json_ok() {
  python3 - "$1" "$2" <<'PY'
import json
import sys
document = json.load(open(sys.argv[1], encoding="utf-8"))
if document.get("ok") is not True or document.get("command") != sys.argv[2]:
    raise SystemExit(f"{sys.argv[2]} did not complete")
PY
}

# Runs a command that must refuse, and asserts a non-zero exit and that the
# report names the expected diagnostic code.
expect_refusal() {
  local output=$1
  local expected_code=$2
  local status=0
  shift 2
  "$bregctl" --format json "$@" >"$output" || status=$?
  if [[ "$status" == 0 ]]; then
    fail "bregctl $1 succeeded where a refusal with $expected_code was required"
  fi
  python3 - "$output" "$expected_code" <<'PY'
import json
import sys
document = json.load(open(sys.argv[1], encoding="utf-8"))
codes = [item.get("code") for item in document.get("diagnostics", [])]
if document.get("ok") is not False or sys.argv[2] not in codes:
    raise SystemExit(f"expected refusal {sys.argv[2]}, got {codes}")
PY
}

derive_database_url() {
  local database=$1
  local role=${2:-}
  python3 - "$BREG_TEST_DATABASE_URL" "$database" "$role" "$restore_password" <<'PY'
import sys
from urllib.parse import quote, urlsplit, urlunsplit
admin = urlsplit(sys.argv[1])
database, role, password = sys.argv[2:]
if admin.scheme not in {"postgres", "postgresql"} or not admin.hostname:
    raise SystemExit("BREG_TEST_DATABASE_URL must be a PostgreSQL URL")
netloc = admin.netloc
if role:
    host = admin.hostname if admin.port is None else f"{admin.hostname}:{admin.port}"
    netloc = f"{quote(role, safe='')}:{quote(password, safe='')}@{host}"
print(urlunsplit((admin.scheme, netloc, f"/{quote(database, safe='')}", admin.query, "")))
PY
}

admin_user() {
  python3 - "$BREG_TEST_DATABASE_URL" <<'PY'
import sys
from urllib.parse import unquote, urlsplit
user = urlsplit(sys.argv[1]).username
if not user:
    raise SystemExit("BREG_TEST_DATABASE_URL must name the administrator")
print(unquote(user))
PY
}

# The database-level statements a dump does not carry, as
# `breg-changes.mdx` "Back up and restore the database" lists them.
create_database() {
  local database=$1
  restore_databases+=("$database")
  psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
    -c "CREATE DATABASE \"$database\";" \
    -c "REVOKE ALL ON DATABASE \"$database\" FROM PUBLIC;" \
    -c "GRANT CONNECT ON DATABASE \"$database\" TO \"$restore_migration_role\", \"$restore_runtime_role\";" >/dev/null
}

# Provisions a database for a first apply, as `breg.mdx` "Provision
# PostgreSQL" describes.
provision_database() {
  local database=$1
  create_database "$database"
  psql "$(derive_database_url "$database")" -v ON_ERROR_STOP=1 -q \
    -c "CREATE EXTENSION IF NOT EXISTS btree_gist;" \
    -c "CREATE SCHEMA registry_internal AUTHORIZATION \"$restore_migration_role\";" \
    -c "CREATE SCHEMA registry_data AUTHORIZATION \"$restore_migration_role\";" \
    -c "CREATE SCHEMA registry_source AUTHORIZATION \"$restore_migration_role\";" \
    -c "CREATE SCHEMA registry_derived AUTHORIZATION \"$restore_migration_role\";" \
    -c "CREATE SCHEMA registry_context AUTHORIZATION \"$restore_migration_role\";" \
    -c "REVOKE ALL ON SCHEMA registry_internal, registry_data, registry_source, registry_derived, registry_context FROM PUBLIC;" >/dev/null
}

write_database_secrets() {
  local database=$1
  local prefix=$2
  printf '%s' "$(derive_database_url "$database" "$restore_migration_role")" >"$temporary_root/secrets/$prefix-migration-url"
  printf '%s' "$(derive_database_url "$database" "$restore_runtime_role")" >"$temporary_root/secrets/$prefix-runtime-url"
}

dump_database() {
  local database=$1
  local output=$2
  if [[ -n "$postgres_container_id" ]]; then
    docker exec "$postgres_container_id" \
      pg_dump --username "$(admin_user)" --format=custom --dbname "$database" >"$output"
  else
    pg_dump --format=custom --file="$output" --dbname "$(derive_database_url "$database")"
  fi
}

# Any further argument goes to pg_restore.
restore_database() {
  local database=$1
  local input=$2
  shift 2
  if [[ -n "$postgres_container_id" ]]; then
    docker exec -i "$postgres_container_id" \
      pg_restore --username "$(admin_user)" --exit-on-error "$@" --dbname "$database" <"$input"
  else
    pg_restore --exit-on-error "$@" --dbname "$(derive_database_url "$database")" "$input"
  fi
}

# The port stays reserved for this script's servers until the script ends.
select_free_listener() {
  python3 "$script_dir/reserve_port.py" --for-process "$$"
}

# Writes one runtime file. The original and the restored copy differ only in
# the secret files their database references name; the identity, package,
# audit destination, and webhook binding stay the same across the restore.
render_runtime_config() {
  local output=$1
  local database_prefix=$2
  local instance_id=$3
  cat >"$output" <<EOF
apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: $listener
  tlsTermination: loopback-plaintext
  publicOrigin: https://generic-registry.example.test
identity:
  environment: production
  instanceId: $instance_id
  databaseId: generic-registry-production-db
secretProviders:
  file:
    root: $temporary_root/secrets
database:
  runtimeUrlRef: secret:file/$database_prefix-runtime-url
  migrationUrlRef: secret:file/$database_prefix-migration-url
  pool:
    maximumConnections: 4
  roles:
    migration: $restore_migration_role
    runtime: $restore_runtime_role
package:
  root: $package_root
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example.invalid
        audience: generic-registry
        allowedAlgorithm: EdDSA
        accessTokenType: at+jwt
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [generic-registry-client]
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 30000
        jwksSource:
          type: static
          documentRef: secret:file/issuer-jwks
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/audit-key
  destination: file
  path: $audit_path
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
destinations:
  hooks:
    record-events:
      origin: http://$receiver_address
      path: /events
      networkProfile: loopback-http
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/record-events-key
      classificationCeiling: internal
      deliveryCeilings:
        attemptTimeoutMilliseconds: 2000
        maximumAttempts: 5
EOF
}

issue_token() {
  local principal=$1
  local scope=$2
  local purpose=$3
  local output=$4
  local extra=${5:-}
  python3 - "$principal" "$scope" "$purpose" "$extra" "$output.signing-input" <<'PY'
import base64
import json
import sys
import time

def b64(value):
    return base64.urlsafe_b64encode(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).rstrip(b"=").decode("ascii")

principal, scope, purpose, extra, output = sys.argv[1:]
now = int(time.time())
claims = {
    "aud": "generic-registry", "client_id": "generic-registry-client", "exp": now + 3600,
    "iat": now, "iss": "https://issuer.example.invalid", "registry_actor_kind": "service",
    "registry_principal": principal, "registry_purpose": purpose, "scope": scope, "sub": principal,
}
claims.update(json.loads(extra or "{}"))
header = {"alg": "EdDSA", "kid": "restore-issuer", "typ": "at+jwt"}
open(output, "w", encoding="ascii").write(f"{b64(header)}.{b64(claims)}")
PY
  openssl pkeyutl -sign -rawin -inkey "$temporary_root/issuer.pem" \
    -in "$output.signing-input" -out "$output.signature"
  python3 - "$output.signing-input" "$output.signature" "$output" <<'PY'
import base64
import sys
from pathlib import Path
signing_input = Path(sys.argv[1]).read_text(encoding="ascii")
signature = base64.urlsafe_b64encode(Path(sys.argv[2]).read_bytes()).rstrip(b"=").decode("ascii")
Path(sys.argv[3]).write_text(f"{signing_input}.{signature}", encoding="ascii")
PY
  rm -f -- "$output.signing-input" "$output.signature"
}

# Sends one request and writes the body, the status, and the ETag beside each
# other. The token is read from its file inside the helper and never printed.
http_json() {
  local method=$1
  local url=$2
  local body_file=$3
  local output=$4
  local if_match=${5:-}
  python3 - "$method" "$url" "$temporary_root/secrets/operator-token" "$body_file" "$output" "$if_match" <<'PY'
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
method, url, token_file, body_file, output, if_match = sys.argv[1:]
headers = {"Accept": "application/json",
           "Authorization": "Bearer " + Path(token_file).read_text(encoding="ascii").strip()}
data = None
if body_file:
    data = Path(body_file).read_bytes()
    headers["Content-Type"] = "application/json-patch+json" if method == "PATCH" else "application/json"
    headers["Idempotency-Key"] = str(uuid.uuid4())
if if_match:
    headers["If-Match"] = if_match
request = urllib.request.Request(url, data=data, method=method, headers=headers)
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        status, body, etag = response.status, response.read(), response.headers.get("ETag", "")
except urllib.error.HTTPError as error:
    status, body, etag = error.code, error.read(), error.headers.get("ETag", "")
Path(output).write_bytes(body)
Path(output + ".status").write_text(str(status), encoding="ascii")
Path(output + ".etag").write_text(etag or "", encoding="ascii")
PY
}

assert_status() {
  local actual
  actual=$(<"$1.status")
  if [[ "$actual" != "$2" ]]; then
    fail "expected HTTP $2 for $(basename -- "$1"), got $actual"
  fi
}

ready_status() {
  python3 - "${base_url}ready" <<'PY'
import sys
import urllib.error
import urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=2) as response:
        print(response.status)
except urllib.error.HTTPError as error:
    print(error.code)
except Exception:
    print("unreachable")
PY
}

# Starts the runtime and waits until it is ready.
start_server() {
  local config=$1
  local log=$2
  BREG_LOG=error "$breg" --runtime-config "$config" >"$log" 2>&1 &
  breg_pid=$!
  local attempt
  for attempt in $(seq 1 240); do
    if [[ "$(ready_status)" == 200 ]]; then
      return 0
    fi
    if ! kill -0 "$breg_pid" >/dev/null 2>&1; then
      tail -n 5 "$log" >&2
      fail "breg exited before it was ready"
    fi
    sleep 0.5
  done
  fail "breg did not become ready (attempts: $attempt)"
}

# Starts a runtime that must refuse to serve, and asserts that it exits
# non-zero within 60 seconds and that its log names the expected refusal. A
# runtime still alive at the deadline is stopped and fails the check, so a
# regression that lets it serve cannot hang the workflow.
expect_startup_refusal() {
  local config=$1
  local log=$2
  local expected=$3
  local status=0
  local refusing_pid
  local attempt
  BREG_LOG=error "$breg" --runtime-config "$config" >"$log" 2>&1 &
  refusing_pid=$!
  for attempt in $(seq 1 120); do
    if ! kill -0 "$refusing_pid" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  if kill -0 "$refusing_pid" >/dev/null 2>&1; then
    kill "$refusing_pid" >/dev/null 2>&1 || true
    wait "$refusing_pid" >/dev/null 2>&1 || true
    fail "breg was still running with $(basename -- "$config") after $attempt checks where startup had to refuse"
  fi
  wait "$refusing_pid" || status=$?
  if [[ "$status" == 0 ]]; then
    fail "breg started with $(basename -- "$config") where startup had to refuse"
  fi
  if ! grep -q -- "$expected" "$log"; then
    fail "breg startup refusal did not name: $expected"
  fi
}

# Waits until the receiver log satisfies a Python expression over `receipts`,
# the list of recorded requests.
wait_for_receipts() {
  local description=$1
  local condition=$2
  python3 - "$temporary_root/receiver.jsonl" "$condition" "$description" <<'PY'
import json
import sys
import time
path, condition, description = sys.argv[1:]
deadline = time.time() + 60
while True:
    try:
        receipts = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    except FileNotFoundError:
        receipts = []
    if eval(condition, {"receipts": receipts}):
        raise SystemExit(0)
    if time.time() > deadline:
        raise SystemExit(f"the receiver never saw {description}")
    time.sleep(0.25)
PY
}

create_record() {
  local code=$1
  local output=$2
  printf '{"data":{"code":"%s","label":"Restore record %s","group":"%s","status":"draft"}}\n' \
    "$code" "$code" "$group_id" >"$temporary_root/$code-request.json"
  http_json POST "${base_url}v1/records/records?accessProfile=operator" \
    "$temporary_root/$code-request.json" "$output"
  assert_status "$output" 201
  json_field "$output" data.recordId
}

# Captures what a client reads about the backup-point state: one record with
# its ETag, its revision history, and the collection listing.
capture_served_state() {
  local prefix=$1
  http_json GET "${base_url}v1/records/records/$record_1?accessProfile=operator" "" "$prefix-record-1.json"
  assert_status "$prefix-record-1.json" 200
  http_json GET "${base_url}v1/records/records/$record_1/revisions?accessProfile=operator" "" "$prefix-revisions-1.json"
  assert_status "$prefix-revisions-1.json" 200
  http_json GET "${base_url}v1/records/records?accessProfile=operator" "" "$prefix-records.json"
  assert_status "$prefix-records.json" 200
}

audit_digest() {
  python3 - "$1" <<'PY'
import hashlib
import sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
print(f"{len(data)}:{hashlib.sha256(data).hexdigest()}")
PY
}

mkdir -p "$temporary_root/secrets" "$temporary_root/empty-package" "$temporary_root/audit" "$temporary_root/audit-test"
chmod 700 "$temporary_root/secrets" "$temporary_root/audit"
openssl rand -hex 32 >"$temporary_root/secrets/audit-key"
openssl rand -hex 32 >"$temporary_root/secrets/cursor-key"
openssl rand -hex 32 | tr -d '\n' >"$temporary_root/secrets/record-events-key"
openssl genpkey -algorithm ED25519 -out "$temporary_root/issuer.pem" >/dev/null 2>&1
python3 - "$temporary_root/issuer.pem" "$temporary_root/secrets/issuer-jwks" <<'PY'
import base64
import json
import subprocess
import sys
der = subprocess.run(["openssl", "pkey", "-in", sys.argv[1], "-pubout", "-outform", "DER"],
                     check=True, capture_output=True).stdout
x = base64.urlsafe_b64encode(der[-32:]).rstrip(b"=").decode("ascii")
jwk = {"alg": "EdDSA", "crv": "Ed25519", "kid": "restore-issuer", "kty": "OKP", "x": x}
open(sys.argv[2], "w", encoding="utf-8").write(json.dumps({"keys": [jwk]}, sort_keys=True))
PY
issue_token generic-registry-operator registry:generic:operate registry-operations \
  "$temporary_root/secrets/operator-token"
issue_token generic-registry-reader registry:generic:read registry-reporting \
  "$temporary_root/secrets/reader-token" '{"registry_record_status":"active"}'
python3 - "$temporary_root/credentials.yaml" <<'PY'
import sys
steps = {
    "create-record-group": "operator", "create-record": "operator", "get-record": "operator",
    "read-record-within-the-claim": "reader", "retire-record": "operator",
    "read-record-outside-the-claim": "reader", "list-records": "operator",
}
lines = ["apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1",
         "kind: BRegSchemaTestCredentials", "bindings:"]
for step, token in steps.items():
    lines.append(f"  - {{journeyId: record-lifecycle, stepId: {step}, "
                 f"credential: {{type: bearer, tokenRef: secret:file/{token}-token}}}}")
open(sys.argv[1], "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY

# A loopback webhook receiver that records every request it answers. Its
# answer is read from a file per request, so the workflow can hold a delivery
# pending by answering 503 and release it by answering 200.
cat >"$temporary_root/receiver.py" <<'PY'
import http.server
import json
import sys
from pathlib import Path

address_file, log_file, answer_file = (Path(value) for value in sys.argv[1:4])


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        status = int(answer_file.read_text(encoding="ascii").strip())
        try:
            envelope = json.loads(body)
            record_id = envelope.get("data", {}).get("recordId")
        except (ValueError, AttributeError):
            envelope = {}
            record_id = None
        receipt = {
            "eventId": self.headers.get("webhook-id"),
            "type": envelope.get("type"),
            "source": envelope.get("source"),
            "legacyHeaders": any(
                name.lower().startswith(("ce-", "x-registry-"))
                or name.lower() == "idempotency-key"
                for name in self.headers
            ),
            "recordId": record_id,
            "answer": status,
        }
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(receipt, sort_keys=True) + "\n")
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_arguments):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
address_file.write_text(f"127.0.0.1:{server.server_address[1]}", encoding="ascii")
server.serve_forever()
PY
# Relays TCP connections from this host's loopback address to a server in the
# PostgreSQL container.
cat >"$temporary_root/relay.py" <<'PY'
import socket
import sys
import threading
from pathlib import Path

target, address_file = (sys.argv[1], int(sys.argv[2])), Path(sys.argv[3])


def copy(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    for end in (source, sink):
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def relay(client):
    with client, socket.create_connection(target, timeout=10) as server:
        server.settimeout(None)
        back = threading.Thread(target=copy, args=(server, client), daemon=True)
        back.start()
        copy(client, server)
        back.join()


listener = socket.create_server(("127.0.0.1", 0))
address_file.write_text(f"localhost:{listener.getsockname()[1]}", encoding="ascii")
while True:
    threading.Thread(target=relay, args=(listener.accept()[0],), daemon=True).start()
PY
printf '200' >"$temporary_root/receiver-answer"
python3 "$temporary_root/receiver.py" "$temporary_root/receiver-address" \
  "$temporary_root/receiver.jsonl" "$temporary_root/receiver-answer" &
receiver_pid=$!
for _ in $(seq 1 240); do
  [[ -s "$temporary_root/receiver-address" ]] && break
  sleep 0.25
done
[[ -s "$temporary_root/receiver-address" ]] || fail "the webhook receiver did not start"
receiver_address=$(<"$temporary_root/receiver-address")

restore_suffix="rsrestore$(date +%s)$$"
restore_migration_role="breg_restore_migration_${restore_suffix}"
restore_runtime_role="breg_restore_runtime_${restore_suffix}"
restore_password=$(openssl rand -hex 18)
restore_admin_url=$BREG_TEST_DATABASE_URL
psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
  -c "CREATE ROLE \"$restore_migration_role\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '$restore_password';" \
  -c "CREATE ROLE \"$restore_runtime_role\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '$restore_password';"
test_database="breg_restore_test_${restore_suffix}"
original_database="breg_restore_original_${restore_suffix}"
restored_database="breg_restore_restored_${restore_suffix}"
provision_database "$test_database"
write_database_secrets "$test_database" test
provision_database "$original_database"
write_database_secrets "$original_database" original

checkpoint "authoring a project with an event, a revision grant, and an import grant"
project="$temporary_root/project"
cp -R "$repository_root/products/breg/fixtures/generic-operator-workflows" "$project"
run_json "$temporary_root/lock.json" project lock "$project"
assert_json_ok "$temporary_root/lock.json" "project lock"
python3 - "$project/registry.yaml" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
canonical_needle = "canonicalBaseIri: https://generic-registry.example.invalid"
if source.count(canonical_needle) != 1:
    raise SystemExit("canonical base IRI placeholder was not found exactly once")
source = source.replace(
    canonical_needle,
    "canonicalBaseIri: https://generic-registry.example.test",
    1,
)

def insert_after(needle, addition):
    global source
    if source.count(needle) != 1:
        raise SystemExit(f"insertion point was not found exactly once: {needle.strip()}")
    source = source.replace(needle, needle + addition, 1)

insert_after("      - id: record-group-code-unique\n"
             "        type: unique\n"
             "        fields: [code]\n",
             "    batch:\n"
             "      maximumItems: 10\n"
             "      maximumBytes: 65536\n")
insert_after("      - id: record-status\n"
             "        fields: [status]\n",
             "    hooks:\n"
             "      - id: record-created-v1\n"
             "        phase: after\n"
             "        trigger: created\n"
             "        projection: [code, status]\n"
             "        handler:\n"
             "          type: url\n"
             "          destinationId: record-events\n")
operator_record = ("          operations: [create, get, list, patch]\n"
                   "          readableFields: [code, label, group, status]\n"
                   "          writableFields: [code, label, group, status]\n"
                   "          filterableFields: [code, status]\n")
if source.count(operator_record) != 1:
    raise SystemExit("the operator record grant was not found exactly once")
source = source.replace(operator_record, operator_record.replace(
    "[create, get, list, patch]", "[create, get, list, patch, revisions]") + "          revisionAccess: true\n", 1)
insert_after("accessProfiles:\n",
             "  loader:\n"
             "    principalClaim: registry_principal\n"
             "    requiredScopes: [registry:generic:load]\n"
             "    requiredPurposes: [registry-operations]\n"
             "    permissions:\n"
             "      records:\n"
             "        - recordType: record-group\n"
             "          rowBoundaries: unrestricted\n"
             "          operations: [import]\n"
             "          readableFields: [code, label]\n"
             "          writableFields: [code, label]\n")
path.write_text(source, encoding="utf-8")
PY
run_json "$temporary_root/check.json" check "$project" --production
assert_json_ok "$temporary_root/check.json" check

provision_policy_roles() {
  local project_dir=$1
  local runtime_config=$2
  local plan_file="$temporary_root/policy-roles-plan.json"
  local sql_file="$temporary_root/policy-roles.sql"
  "$bregctl" --format json provision "$project_dir" --runtime-config "$runtime_config" --print-sql >"$plan_file"
  python3 - "$plan_file" "$sql_file" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
statements = [item for item in report.get("statements", []) if item.get("step") == "role.policy"]
lines = []
for item in statements:
    sql = item["sql"]
    # Provision each role idempotently while always enforcing its membership grant.
    parts = [part.strip() for part in sql.split(";") if part.strip()]
    for part in parts:
        if part.startswith("CREATE ROLE "):
            escaped = part.replace("'", "''")
            lines.append(
                f"DO $$ BEGIN EXECUTE '{escaped}'; EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
            )
        else:
            lines.append(part + ";")
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
  if [[ -s "$sql_file" ]]; then
    psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q -f "$sql_file"
  fi
}

checkpoint "testing and packaging the project"
listener=127.0.0.1:0
audit_path="$temporary_root/audit-test/breg.jsonl"
package_root="$temporary_root/empty-package"
render_runtime_config "$temporary_root/runtime-test.yaml" test generic-registry-test
provision_policy_roles "$project" "$temporary_root/runtime-test.yaml"
run_json "$temporary_root/test.json" test "$project" \
  --runtime-config "$temporary_root/runtime-test.yaml" --credentials "$temporary_root/credentials.yaml" \
  --output "$temporary_root/test-receipt.json"
assert_json_ok "$temporary_root/test.json" test
run_json "$temporary_root/package.json" package "$project" \
  --test-receipt "$temporary_root/test-receipt.json" --output "$temporary_root/build"
assert_json_ok "$temporary_root/package.json" package
package_root="$temporary_root/build/package"

checkpoint "applying and serving the original registry"
listener=$(select_free_listener)
base_url="http://$listener/"
audit_path="$temporary_root/audit/breg.jsonl"
companion_audit_path="$temporary_root/audit/breg.bregctl.jsonl"
instance_id=generic-registry-production
original_config="$temporary_root/runtime-original.yaml"
render_runtime_config "$original_config" original "$instance_id"
run_json "$temporary_root/apply.json" apply --runtime-config "$original_config" \
  --package "$package_root" --initial
assert_json_ok "$temporary_root/apply.json" apply
start_server "$original_config" "$temporary_root/server-original-1.log"

checkpoint "committing records, a patch, and a delivered event"
printf '%s\n' '{"data":{"code":"restore-group","label":"Restore group"}}' >"$temporary_root/group-request.json"
http_json POST "${base_url}v1/records/record-groups?accessProfile=operator" \
  "$temporary_root/group-request.json" "$temporary_root/group.json"
assert_status "$temporary_root/group.json" 201
group_id=$(json_field "$temporary_root/group.json" data.recordId)
record_1=$(create_record record-1 "$temporary_root/record-1-created.json")
printf '%s\n' '[{"op":"replace","path":"/data/status","value":"active"}]' >"$temporary_root/record-1-patch-request.json"
http_json PATCH "${base_url}v1/records/records/$record_1?accessProfile=operator" \
  "$temporary_root/record-1-patch-request.json" "$temporary_root/record-1-patched.json" \
  "$(<"$temporary_root/record-1-created.json.etag")"
assert_status "$temporary_root/record-1-patched.json" 200
wait_for_receipts "the delivered event for the first record" \
  "any(r['recordId'] == '$record_1' and r['answer'] == 200 for r in receipts)"

checkpoint "opening an import authority the backup will hold open"
run_json "$temporary_root/authority-open.json" import-authority open --runtime-config "$original_config" \
  --record-type record-group --profile loader --max-items 5 --expires-in 2d \
  --operator-reference restore-change-1 --reason "Restore proof import window"
assert_json_ok "$temporary_root/authority-open.json" "import-authority open"
authority_id=$(json_field "$temporary_root/authority-open.json" authority.authorityId)

checkpoint "holding one event pending at the backup point"
printf '503' >"$temporary_root/receiver-answer"
record_2=$(create_record record-2 "$temporary_root/record-2-created.json")
wait_for_receipts "a refused attempt for the second record" \
  "any(r['recordId'] == '$record_2' and r['answer'] == 503 for r in receipts)"
capture_served_state "$temporary_root/backup-point"
stop_server
run_json "$temporary_root/webhooks-backup-point.json" hook list --runtime-config "$original_config"
python3 - "$temporary_root/webhooks-backup-point.json" <<'PY'
import json
import sys
deliveries = json.load(open(sys.argv[1], encoding="utf-8"))["deliveries"]
if [delivery["state"] for delivery in deliveries] != ["pending"]:
    raise SystemExit(f"expected exactly one pending delivery at the backup point, got {deliveries}")
PY
run_json "$temporary_root/status-backup-point.json" status --runtime-config "$original_config"
assert_json_ok "$temporary_root/status-backup-point.json" status
run_json "$temporary_root/claim-original.json" instance-claim status --runtime-config "$original_config"
assert_json_ok "$temporary_root/claim-original.json" "instance-claim status"

checkpoint "taking the logical backup with pg_dump"
dump="$temporary_root/backup/registry.dump"
mkdir -p "$temporary_root/backup"
dump_database "$original_database" "$dump"
[[ -s "$dump" ]] || fail "pg_dump wrote no backup"

checkpoint "changing the original after the backup point, then retiring it"
run_json "$temporary_root/authority-close.json" import-authority close --runtime-config "$original_config" \
  --authority-id "$authority_id" --operator-reference restore-change-2 --reason "Closed after the backup"
assert_json_ok "$temporary_root/authority-close.json" "import-authority close"
printf '200' >"$temporary_root/receiver-answer"
start_server "$original_config" "$temporary_root/server-original-2.log"
wait_for_receipts "the original's delivery of the event pending at the backup point" \
  "any(r['recordId'] == '$record_2' and r['answer'] == 200 for r in receipts)"
record_3=$(create_record record-3 "$temporary_root/record-3-created.json")
wait_for_receipts "the delivered event for the record written after the backup" \
  "any(r['recordId'] == '$record_3' and r['answer'] == 200 for r in receipts)"
stop_server
# The original is retired for good: no client may reach it again.
psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
  -c "ALTER DATABASE \"$original_database\" WITH ALLOW_CONNECTIONS false;" >/dev/null
audit_at_retirement=$(audit_digest "$audit_path")
cp "$temporary_root/receiver.jsonl" "$temporary_root/receiver-at-retirement.jsonl"

checkpoint "restoring the backup into a fresh database"
create_database "$restored_database"
restore_database "$restored_database" "$dump"
write_database_secrets "$restored_database" restored
restored_config="$temporary_root/runtime-restored.yaml"
render_runtime_config "$restored_config" restored "$instance_id"
if ! diff <(sed 's/secret:file\/restored-/secret:file\/DATABASE-/' "$restored_config") \
  <(sed 's/secret:file\/original-/secret:file\/DATABASE-/' "$original_config") >/dev/null; then
  fail "the restored runtime file differs from the original in more than its database references"
fi
run_json "$temporary_root/verify-restored.json" verify --runtime-config "$restored_config"
assert_json_ok "$temporary_root/verify-restored.json" verify

# Prints the statements back-up-and-restore.mdx "On a new server" selects.
write_new_server_sql() {
  local package=$1
  local runtime_config=$2
  local output=$3
  "$bregctl" --format json provision --package "$package" --runtime-config "$runtime_config" \
    --print-sql >"$output.json"
  python3 - "$output.json" "$output" <<'PY'
import json
import sys
statements = json.load(open(sys.argv[1], encoding="utf-8"))["statements"]
selected = [
    item["sql"] + ";\n" for item in statements
    if item["step"].startswith(("role.", "database.")) and item["step"] != "role.policy-postgis"
]
open(sys.argv[2], "w", encoding="utf-8").write(
    "SET createrole_self_grant = 'set,inherit';\n" + "".join(selected))
PY
}

# What `\password` does for each login role after new-server.sql.
set_login_passwords() {
  in_second_cluster "$1" psql -v ON_ERROR_STOP=1 -q -d postgres >/dev/null <<SQL
ALTER ROLE "$restore_migration_role" PASSWORD '$restore_password';
ALTER ROLE "$restore_runtime_role" PASSWORD '$restore_password';
SQL
}

policies_sql="SELECT schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check FROM pg_catalog.pg_policies ORDER BY 1, 2, 3"

if [[ -n "$postgres_container_id" ]]; then
  checkpoint "restoring the backup onto a second, empty cluster without a superuser"
  write_new_server_sql "$package_root" "$restored_config" "$temporary_root/new-server.sql"
  start_second_cluster
  in_second_cluster postgres createdb without_roles
  if in_second_cluster postgres pg_restore --exit-on-error --dbname without_roles \
    <"$dump" 2>"$temporary_root/new-server-refused.log"; then
    fail "the dump restored onto a cluster without its roles"
  fi
  grep -Eq 'role "[^"]+" does not exist' "$temporary_root/new-server-refused.log" ||
    fail "the restore without roles failed for another reason"
  in_second_cluster postgres psql -v ON_ERROR_STOP=1 -q -d postgres \
    -c "CREATE ROLE restore_administrator LOGIN NOSUPERUSER CREATEROLE CREATEDB"
  in_second_cluster restore_administrator psql -v ON_ERROR_STOP=1 -q -d postgres \
    <"$temporary_root/new-server.sql" >/dev/null
  set_login_passwords restore_administrator
  in_second_cluster restore_administrator pg_restore --exit-on-error --dbname "$restored_database" <"$dump"
  psql "$(derive_database_url "$restored_database")" -v ON_ERROR_STOP=1 -tAq \
    -c "$policies_sql" >"$temporary_root/policies-restored.txt"
  in_second_cluster postgres psql -v ON_ERROR_STOP=1 -tAq -d "$restored_database" \
    -c "$policies_sql" >"$temporary_root/policies-new-server.txt"
  [[ -s "$temporary_root/policies-restored.txt" ]] || fail "the restored copy has no row policy"
  diff "$temporary_root/policies-restored.txt" "$temporary_root/policies-new-server.txt" >/dev/null ||
    fail "the row policies on the second cluster differ from the restored copy's"
  second_cluster_url "$restored_database" "$restore_migration_role" >"$temporary_root/secrets/new-server-migration-url"
  second_cluster_url "$restored_database" "$restore_runtime_role" >"$temporary_root/secrets/new-server-runtime-url"
  render_runtime_config "$temporary_root/runtime-new-server.yaml" new-server "$instance_id"
  run_json "$temporary_root/verify-new-server.json" verify --runtime-config "$temporary_root/runtime-new-server.yaml"
  assert_json_ok "$temporary_root/verify-new-server.json" verify
  stop_second_cluster
else
  checkpoint "not restoring onto a second cluster: BREG_TEST_TLS_POSTGRES_CONTAINER_ID is not set"
fi

checkpoint "refusing to serve the restored copy before adoption"
run_json "$temporary_root/claim-restored-before.json" instance-claim status --runtime-config "$restored_config"
assert_json_ok "$temporary_root/claim-restored-before.json" "instance-claim status"
python3 - "$temporary_root/claim-restored-before.json" "$temporary_root/claim-original.json" <<'PY'
import json
import sys
restored = json.load(open(sys.argv[1], encoding="utf-8"))["instanceClaim"]
original = json.load(open(sys.argv[2], encoding="utf-8"))["instanceClaim"]
if restored["matches"] is not False:
    raise SystemExit("instance-claim status did not report the restored copy as unclaimed")
if restored["claim"] != original["claim"]:
    raise SystemExit("the restored copy does not carry the original's claim")
if restored["live"]["databaseOid"] == original["live"]["databaseOid"]:
    raise SystemExit("the restored copy has the original's database object identifier")
PY
expect_refusal "$temporary_root/doctor-restored-before.json" startup.instance-claim.mismatch \
  doctor --runtime-config "$restored_config"
expect_startup_refusal "$restored_config" "$temporary_root/server-restored-refused.log" \
  'the Registry database is not the instance its claim names'
run_json "$temporary_root/authorities-before.json" import-authority list --runtime-config "$restored_config"
python3 - "$temporary_root/authorities-before.json" "$authority_id" <<'PY'
import json
import sys
authorities = json.load(open(sys.argv[1], encoding="utf-8"))["authorities"]
if [(item["authorityId"], item["status"]) for item in authorities] != [(sys.argv[2], "open")]:
    raise SystemExit(f"the backup did not bring back the authority closed after it: {authorities}")
PY
expect_refusal "$temporary_root/adopt-unacknowledged.json" instance-claim.acknowledgement.required \
  instance-claim adopt --runtime-config "$restored_config"

checkpoint "adopting the restored copy"
companion_before_adopt=$(audit_digest "$companion_audit_path")
run_json "$temporary_root/adopt.json" instance-claim adopt --runtime-config "$restored_config" \
  --acknowledge-original-retired
assert_json_ok "$temporary_root/adopt.json" "instance-claim adopt"
run_json "$temporary_root/claim-restored-after.json" instance-claim status --runtime-config "$restored_config"
python3 - "$temporary_root/adopt.json" "$temporary_root/claim-restored-after.json" \
  "$temporary_root/claim-original.json" "$authority_id" <<'PY'
import json
import sys
adoption = json.load(open(sys.argv[1], encoding="utf-8"))["adoption"]
after = json.load(open(sys.argv[2], encoding="utf-8"))["instanceClaim"]
original = json.load(open(sys.argv[3], encoding="utf-8"))["instanceClaim"]
if adoption["supersededImportAuthorities"] != [sys.argv[4]]:
    raise SystemExit(f"adopt did not supersede the reopened authority: {adoption}")
if adoption["previous"]["databaseOid"] != original["claim"]["databaseOid"]:
    raise SystemExit("adopt did not name the original as the previous claim")
if adoption["current"]["epoch"] != original["claim"]["epoch"] + 1:
    raise SystemExit("adopt did not raise the claim's epoch by one")
if after["matches"] is not True or after["claim"]["databaseOid"] != after["live"]["databaseOid"]:
    raise SystemExit("the claim does not name the restored copy after adopt")
PY
run_json "$temporary_root/authorities-after.json" import-authority list --runtime-config "$restored_config"
python3 - "$temporary_root/authorities-after.json" "$authority_id" <<'PY'
import json
import sys
authorities = json.load(open(sys.argv[1], encoding="utf-8"))["authorities"]
if [(item["authorityId"], item["status"]) for item in authorities] != [(sys.argv[2], "superseded")]:
    raise SystemExit(f"the authority from before the restore is not superseded: {authorities}")
PY
run_json "$temporary_root/status-restored.json" status --runtime-config "$restored_config"
python3 - "$temporary_root/status-backup-point.json" "$temporary_root/status-restored.json" <<'PY'
import json
import sys
backup_point, restored = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:3])
if not restored.get("ledger") or restored.get("maintenanceStatus") != "ready":
    raise SystemExit("the restored copy has no ready activation ledger")
if backup_point != restored:
    raise SystemExit("the restored activation ledger differs from the backup point's")
PY
checkpoint "refusing a restored runtime file that renames the instance while deliveries are pending"
render_runtime_config "$temporary_root/runtime-restored-renamed.yaml" restored "$instance_id-restored"
expect_refusal "$temporary_root/doctor-restored-renamed.json" startup.instance-id.pending-deliveries \
  doctor --runtime-config "$temporary_root/runtime-restored-renamed.yaml"
run_json "$temporary_root/doctor-restored-after.json" doctor --runtime-config "$restored_config"
assert_json_ok "$temporary_root/doctor-restored-after.json" doctor

checkpoint "serving the backup-point state from the adopted copy"
start_server "$restored_config" "$temporary_root/server-restored.log"
[[ "$(ready_status)" == 200 ]] || fail "the adopted copy is not ready"
capture_served_state "$temporary_root/restored"
python3 - "$temporary_root/backup-point" "$temporary_root/restored" <<'PY'
import json
import sys
from pathlib import Path
backup_point, restored = sys.argv[1:3]
for name in ("record-1.json", "revisions-1.json", "records.json"):
    before = json.loads(Path(f"{backup_point}-{name}").read_bytes())
    after = json.loads(Path(f"{restored}-{name}").read_bytes())
    if before != after:
        raise SystemExit(f"the adopted copy serves a different {name} than the backup point")
if Path(f"{backup_point}-record-1.json.etag").read_text() != Path(f"{restored}-record-1.json.etag").read_text():
    raise SystemExit("the adopted copy serves the backup-point record under another ETag")
revisions = json.loads(Path(f"{restored}-revisions-1.json").read_bytes())["items"]
if sorted(item["mutationKind"] for item in revisions) != ["create", "patch"]:
    raise SystemExit("the restored revision history is not the create and the patch")
PY
http_json GET "${base_url}v1/records/records/$record_3?accessProfile=operator" "" "$temporary_root/restored-record-3.json"
assert_status "$temporary_root/restored-record-3.json" 404

checkpoint "re-sending only the delivery pending at the backup point"
python3 - "$temporary_root/receiver-at-retirement.jsonl" "$record_2" >"$temporary_root/pending-webhook-id" <<'PY'
import json
import sys
receipts = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
ids = {receipt["eventId"] for receipt in receipts if receipt["recordId"] == sys.argv[2]}
if len(ids) != 1 or not all(ids):
    raise SystemExit("the pending delivery did not have one stable webhook id")
print(ids.pop())
PY
retired_receipts=$(wc -l <"$temporary_root/receiver-at-retirement.jsonl")
wait_for_receipts "the adopted copy's delivery of the event pending at the backup point" \
  "any(r['recordId'] == '$record_2' and r['answer'] == 200 for r in receipts[$retired_receipts:])"
record_4=$(create_record record-4 "$temporary_root/record-4-created.json")
wait_for_receipts "the delivered event for the write after adoption" \
  "any(r['recordId'] == '$record_4' and r['answer'] == 200 for r in receipts)"
python3 - "$temporary_root/receiver.jsonl" "$retired_receipts" "$(<"$temporary_root/pending-webhook-id")" \
  "$record_1" "$record_2" "$record_3" "$record_4" <<'PY'
import json
import sys
path, retired, pending_webhook_id, record_1, record_2, record_3, record_4 = sys.argv[1:]
receipts = [json.loads(line) for line in open(path, encoding="utf-8")]
if any(receipt["legacyHeaders"] for receipt in receipts):
    raise SystemExit("a delivery used legacy headers")
after = receipts[int(retired):]
by_record = {}
for receipt in after:
    by_record.setdefault(receipt["recordId"], []).append(receipt)
if set(by_record) != {record_2, record_4}:
    raise SystemExit("the adopted copy delivered events other than the pending one and its own write")
resent = by_record[record_2]
if [receipt["answer"] for receipt in resent] != [200]:
    raise SystemExit("the pending delivery was not re-sent exactly once")
if resent[0]["eventId"] != pending_webhook_id:
    raise SystemExit("the pending delivery was re-sent under another webhook id")
delivered_once = [receipt for receipt in receipts if receipt["recordId"] in (record_1, record_3)]
if len(delivered_once) != 2 or any(receipt["answer"] != 200 for receipt in delivered_once):
    raise SystemExit("an event delivered before the restore was delivered again")
PY
http_json GET "${base_url}v1/records/records?accessProfile=operator" "" "$temporary_root/restored-records-final.json"
assert_status "$temporary_root/restored-records-final.json" 200
python3 - "$temporary_root/restored-records-final.json" "$record_1" "$record_2" "$record_4" <<'PY'
import json
import sys
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
if sorted(item["recordId"] for item in items) != sorted(sys.argv[2:]):
    raise SystemExit("the adopted copy does not serve exactly the backup-point records and its own write")
PY
run_json "$temporary_root/webhooks-restored.json" hook list --runtime-config "$restored_config"
python3 - "$temporary_root/webhooks-restored.json" <<'PY'
import json
import sys
if json.load(open(sys.argv[1], encoding="utf-8"))["deliveries"]:
    raise SystemExit("the adopted copy still holds pending or dead-lettered deliveries")
PY
stop_server

checkpoint "continuing the audit stream in the same files"
python3 - "$audit_path" "$audit_at_retirement" "$companion_audit_path" "$companion_before_adopt" \
  "$authority_id" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
audit_path, at_retirement, companion_path, companion_before, authority_id = sys.argv[1:]

def entries(path):
    lines = Path(path).read_bytes().splitlines()
    parsed = [json.loads(line) for line in lines]
    for entry in parsed:
        if set(entry) != {"schema", "eventId", "time", "phase", "posture", "correlation", "record"}:
            raise SystemExit(f"{path} holds an entry of another shape")
    return parsed

def keeps_prefix(path, recorded):
    size, digest = recorded.split(":")
    data = Path(path).read_bytes()
    if len(data) <= int(size) or hashlib.sha256(data[: int(size)]).hexdigest() != digest:
        raise SystemExit(f"{path} was rewritten or did not grow across the restore")

for path in (audit_path, companion_path):
    if Path(path + ".torn").exists():
        raise SystemExit(f"{path} has a torn tail")
keeps_prefix(audit_path, at_retirement)
keeps_prefix(companion_path, companion_before)
# The runtime audit is not rewound by the restore. It keeps the commit and the
# delivery of the write the restore lost, and it records the delivery pending at
# the backup point twice: once by the original, once by the adopted copy, under
# the same idempotency key the receiver saw.
runtime = [entry["record"] for entry in entries(audit_path) if entry["phase"] == "response"]
creates = [record for record in runtime if record.get("operationId") == "records.record.create"
           and record.get("outcome") == "committed"]
if len(creates) != 4:
    raise SystemExit(f"the runtime audit holds {len(creates)} committed record creates, expected 4")
delivered = {}
for record in runtime:
    if record.get("disposition") == "delivered":
        delivered.setdefault(record["eventReference"], []).append(record["attempt"])
if sorted(delivered.values()) != [[1], [1], [1], [2, 2]]:
    raise SystemExit(f"the runtime audit does not record the expected deliveries: {delivered}")
adoptions = [entry["record"] for entry in entries(companion_path)
             if entry["record"].get("operationId") == "breg.instance_claim.adopt"
             and entry["record"].get("phase") == "terminal"]
if [(record.get("event"), record.get("outcome"), record.get("supersededImportAuthorities")) for record in adoptions] \
        != [("adopted", "committed", [authority_id])]:
    raise SystemExit(f"the companion audit does not record one committed adoption: {adoptions}")
PY

checkpoint "applying a registry with definitions whose text a restore changes"
# Its package has no hook, so its runtime files bind no destination.
render_definitions_config() {
  render_runtime_config "$@"
  sed '/^destinations:$/,$d' "$1" >"$1.without-destinations"
  mv "$1.without-destinations" "$1"
}
definitions_project="$temporary_root/definitions-project"
cp -R "$repository_root/products/breg/fixtures/restored-definitions" "$definitions_project"
issue_token synthetic-directory-editor registry:directory:write directory-administration \
  "$temporary_root/secrets/operator-token" '{"jurisdiction":"zone-a"}'
python3 - "$temporary_root/definitions-credentials.yaml" <<'PY'
import sys
lines = ["apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1",
         "kind: BRegSchemaTestCredentials", "bindings:"]
for step in ("create-contact", "read-contact"):
    lines.append(f"  - {{journeyId: urgent-contact, stepId: {step}, "
                 "credential: {type: bearer, tokenRef: secret:file/operator-token}}")
open(sys.argv[1], "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
definitions_test_database="breg_restore_definitions_test_${restore_suffix}"
definitions_database="breg_restore_definitions_${restore_suffix}"
definitions_restored="breg_restore_definitions_copy_${restore_suffix}"
derive_database_url postgres >"$temporary_root/secrets/admin-url"
listener=127.0.0.1:0
package_root="$temporary_root/empty-package"
audit_path="$temporary_root/audit-test/definitions.jsonl"
write_database_secrets "$definitions_test_database" definitions-test
write_database_secrets "$definitions_database" definitions
write_database_secrets "$definitions_restored" definitions-restored
restore_databases+=("$definitions_test_database" "$definitions_database")
render_definitions_config "$temporary_root/runtime-definitions-test.yaml" definitions-test generic-registry-test
run_json "$temporary_root/definitions-test-provision.json" provision "$definitions_project" \
  --runtime-config "$temporary_root/runtime-definitions-test.yaml" --admin-url-file "$temporary_root/secrets/admin-url"
run_json "$temporary_root/definitions-test.json" test "$definitions_project" \
  --runtime-config "$temporary_root/runtime-definitions-test.yaml" \
  --credentials "$temporary_root/definitions-credentials.yaml" \
  --output "$temporary_root/definitions-test-receipt.json"
assert_json_ok "$temporary_root/definitions-test.json" test
run_json "$temporary_root/definitions-package.json" package "$definitions_project" \
  --test-receipt "$temporary_root/definitions-test-receipt.json" --output "$temporary_root/definitions-build"
assert_json_ok "$temporary_root/definitions-package.json" package
package_root="$temporary_root/definitions-build/package"
listener=$(select_free_listener)
base_url="http://$listener/"
audit_path="$temporary_root/audit-definitions/breg.jsonl"
mkdir -m 700 "$temporary_root/audit-definitions"
definitions_config="$temporary_root/runtime-definitions.yaml"
definitions_restored_config="$temporary_root/runtime-definitions-restored.yaml"
render_definitions_config "$definitions_config" definitions generic-registry-definitions
render_definitions_config "$definitions_restored_config" definitions-restored generic-registry-definitions
run_json "$temporary_root/definitions-provision.json" provision --package "$package_root" \
  --runtime-config "$definitions_config" --admin-url-file "$temporary_root/secrets/admin-url"
run_json "$temporary_root/definitions-apply.json" apply --runtime-config "$definitions_config" \
  --package "$package_root" --initial
assert_json_ok "$temporary_root/definitions-apply.json" apply

# Creates one contact of a kind that needs opening hours and a unique name.
create_contact() {
  printf '{"data":{"name":"%s","email":"office@example.test","jurisdiction":"zone-a","kind":"office","priority":2,"openingHours":"9 to 17"}}\n' \
    "$1" >"$temporary_root/contact-request.json"
  http_json POST "${base_url}v1/records/contacts?accessProfile=directory-editor" \
    "$temporary_root/contact-request.json" "$2"
  assert_status "$2" "$3"
}

# The text of every definition the schema fingerprint covers, one a line.
write_definitions() {
  psql "$(derive_database_url "$1")" -v ON_ERROR_STOP=1 -tAq -c "
    SELECT to_jsonb(d)::text FROM (
      SELECT 'policy' AS kind, schemaname || '.' || tablename || '.' || policyname AS name, concat_ws(' ', cmd, roles, qual, with_check) AS text
        FROM pg_policies WHERE schemaname LIKE 'registry\_%'
      UNION ALL SELECT 'constraint', conrelid::regclass || '.' || conname, pg_get_constraintdef(oid)
        FROM pg_constraint WHERE connamespace IN (SELECT oid FROM pg_namespace WHERE nspname LIKE 'registry\_%')
      UNION ALL SELECT 'index', schemaname || '.' || indexname, indexdef FROM pg_indexes WHERE schemaname LIKE 'registry\_%'
      UNION ALL SELECT 'view', schemaname || '.' || viewname, definition
        FROM pg_views WHERE schemaname LIKE 'registry\_%'
      UNION ALL SELECT 'function', oid::regprocedure::text, pg_get_functiondef(oid)
        FROM pg_proc WHERE prokind = 'f' AND pronamespace IN (SELECT oid FROM pg_namespace WHERE nspname LIKE 'registry\_%')
    ) AS d ORDER BY 1" >"$2"
}

start_server "$definitions_config" "$temporary_root/server-definitions.log"
create_contact "First office" "$temporary_root/contact-1.json" 201
stop_server
write_definitions "$definitions_database" "$temporary_root/definitions-original.jsonl"
dump_database "$definitions_database" "$temporary_root/backup/definitions.dump"
psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
  -c "ALTER DATABASE \"$definitions_database\" WITH ALLOW_CONNECTIONS false;" >/dev/null

checkpoint "naming the changed definitions of the restored copy"
create_database "$definitions_restored"
restore_database "$definitions_restored" "$temporary_root/backup/definitions.dump"
write_definitions "$definitions_restored" "$temporary_root/definitions-restored.jsonl"
expect_refusal "$temporary_root/definitions-status.json" instance-claim.database.refused \
  instance-claim status --runtime-config "$definitions_restored_config"
expect_refusal "$temporary_root/definitions-doctor.json" startup.instance-claim.mismatch \
  doctor --runtime-config "$definitions_restored_config"
expect_refusal "$temporary_root/definitions-reapply.json" apply.package.not-servable \
  apply --runtime-config "$definitions_restored_config" --package "$package_root"
for refusal in status doctor reapply; do
  grep -q 'bregctl instance-claim adopt' "$temporary_root/definitions-$refusal.json" ||
    fail "the $refusal refusal over a restored copy does not name instance-claim adopt"
done
expect_startup_refusal "$definitions_restored_config" "$temporary_root/server-definitions-refused.log" \
  'the Registry database is not the instance its claim names'

checkpoint "writing the changed definitions again during adoption"
run_json "$temporary_root/definitions-adopt.json" instance-claim adopt \
  --runtime-config "$definitions_restored_config" --acknowledge-original-retired
assert_json_ok "$temporary_root/definitions-adopt.json" "instance-claim adopt"
write_definitions "$definitions_restored" "$temporary_root/definitions-adopted.jsonl"
python3 - "$temporary_root/definitions-original.jsonl" "$temporary_root/definitions-restored.jsonl" \
  "$temporary_root/definitions-adopted.jsonl" "$temporary_root/definitions-adopt.json" <<'PY'
import json
import sys
original, restored, adopted = (
    {(item["kind"], item["name"]): item["text"] for item in map(json.loads, open(path, encoding="utf-8"))}
    for path in sys.argv[1:4])
rewritten = json.load(open(sys.argv[4], encoding="utf-8"))["adoption"]["rewrittenDefinitions"]
if original.keys() != restored.keys():
    raise SystemExit("the restore lost or added a definition")
changed = sorted(item for item in original if original[item] != restored[item])
if {kind for kind, _ in changed} != {"policy", "view", "constraint", "index"}:
    raise SystemExit(f"the restore did not change a definition of every kind: {changed}")
if not any(".registry_disclosure_" in name for _, name in changed):
    raise SystemExit(f"the restore did not change the policy of the disclosure condition: {changed}")
if sorted((item["kind"], item["name"]) for item in rewritten) != changed:
    raise SystemExit(f"adopt reported {rewritten} for the changed definitions {changed}")
if adopted != original:
    raise SystemExit("a definition of the adopted copy differs from the original's")
PY
for command in "instance-claim status" doctor; do
  # shellcheck disable=SC2086 # The command and its subcommand are two words.
  run_json "$temporary_root/definitions-adopted-check.json" $command --runtime-config "$definitions_restored_config"
  assert_json_ok "$temporary_root/definitions-adopted-check.json" "$command"
done
start_server "$definitions_restored_config" "$temporary_root/server-definitions-restored.log"
create_contact "First office" "$temporary_root/contact-duplicate.json" 409
create_contact "Second office" "$temporary_root/contact-2.json" 201
http_json GET "${base_url}v1/records/contacts?accessProfile=directory-editor" "" "$temporary_root/contacts.json"
assert_status "$temporary_root/contacts.json" 200
python3 - "$temporary_root/contacts.json" <<'PY'
import json
import sys
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
if len(items) != 2 or not all(item["domainData"]["urgent"] is True for item in items):
    raise SystemExit("the adopted copy does not serve both contacts with their derived field")
PY
stop_server

checkpoint "naming a step that works for a copy restored without its grants or its comments"
# Asserts that the refusal in a report names a text.
assert_names() {
  python3 - "$1" "$2" <<'PY'
import json
import sys
messages = [item["message"] for item in json.load(open(sys.argv[1], encoding="utf-8"))["diagnostics"]]
if not any(sys.argv[2] in message for message in messages):
    raise SystemExit(f"no refusal names {sys.argv[2]}: {messages}")
PY
}
for option in no-acl no-comments; do
  incomplete="breg_restore_definitions_${option//-/_}_${restore_suffix}"
  write_database_secrets "$incomplete" "definitions-$option"
  create_database "$incomplete"
  restore_database "$incomplete" "$temporary_root/backup/definitions.dump" "--$option"
  incomplete_config="$temporary_root/runtime-definitions-$option.yaml"
  render_definitions_config "$incomplete_config" "definitions-$option" generic-registry-definitions
  expect_refusal "$temporary_root/definitions-$option.json" instance-claim.database.refused \
    instance-claim adopt --runtime-config "$incomplete_config" --acknowledge-original-retired
  assert_names "$temporary_root/definitions-$option.json" "--$option"
done
expect_refusal "$temporary_root/definitions-no-acl-doctor.json" startup.runtime-role.grants-missing \
  doctor --runtime-config "$temporary_root/runtime-definitions-no-acl.yaml"
expect_refusal "$temporary_root/definitions-no-acl-apply.json" apply.package.not-servable \
  apply --runtime-config "$temporary_root/runtime-definitions-no-acl.yaml" --package "$package_root"
assert_names "$temporary_root/definitions-no-acl-apply.json" '--no-acl'

checkpoint "restoring over the original database, whose claim fits"
psql "$restore_admin_url" -v ON_ERROR_STOP=1 -q \
  -c "ALTER DATABASE \"$definitions_database\" WITH ALLOW_CONNECTIONS true;" >/dev/null
restore_database "$definitions_database" "$temporary_root/backup/definitions.dump" --clean --if-exists
expect_refusal "$temporary_root/definitions-same-doctor.json" startup.database.definitions-changed \
  doctor --runtime-config "$definitions_config"
expect_refusal "$temporary_root/definitions-same-apply.json" apply.package.not-servable \
  apply --runtime-config "$definitions_config" --package "$package_root"
for command in doctor apply; do
  assert_names "$temporary_root/definitions-same-$command.json" 'bregctl instance-claim adopt'
done
# A row that breaks a rule, written while the rule was gone.
psql "$(derive_database_url "$definitions_database")" -v ON_ERROR_STOP=1 -q <<'SQL'
CREATE TABLE public.changed_rule AS
  SELECT conrelid::regclass::text AS contacts, conname, pg_get_constraintdef(oid) AS definition,
         substring(pg_get_constraintdef(oid) FROM 'breg_f_contact_kind_[0-9a-f]+') AS kind
    FROM pg_constraint WHERE contype = 'c' AND pg_get_constraintdef(oid) LIKE '%depot%';
SELECT format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (true)', contacts, conname, conname),
       format('UPDATE %s SET %I = ''kiosk''', contacts, kind) FROM public.changed_rule
\gexec
SQL
expect_refusal "$temporary_root/definitions-same-row.json" instance-claim.database.refused \
  instance-claim adopt --runtime-config "$definitions_config" --acknowledge-original-retired
assert_names "$temporary_root/definitions-same-row.json" 'A row breaks this rule of the active package'
psql "$(derive_database_url "$definitions_database")" -v ON_ERROR_STOP=1 -q <<'SQL'
SELECT format('UPDATE %s SET %I = ''office''', contacts, kind) FROM public.changed_rule
\gexec
DROP TABLE public.changed_rule;
SQL
run_json "$temporary_root/definitions-same-adopt.json" instance-claim adopt \
  --runtime-config "$definitions_config" --acknowledge-original-retired
assert_json_ok "$temporary_root/definitions-same-adopt.json" "instance-claim adopt"
write_definitions "$definitions_database" "$temporary_root/definitions-same.jsonl"
cmp "$temporary_root/definitions-original.jsonl" "$temporary_root/definitions-same.jsonl" ||
  fail "a definition of the database restored over itself differs from the original's"
run_json "$temporary_root/definitions-same-check.json" doctor --runtime-config "$definitions_config"
assert_json_ok "$temporary_root/definitions-same-check.json" doctor
issue_token generic-registry-operator registry:generic:operate registry-operations \
  "$temporary_root/secrets/operator-token"

if [[ -n "$postgres_container_id" ]]; then
  checkpoint "applying a registry that answers bbox queries"
  spatial_project="$temporary_root/spatial-project"
  cp -R "$project" "$spatial_project"
  python3 - "$spatial_project/registry.yaml" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
source = path.read_text(encoding="utf-8")


def insert_after(needle, addition):
    global source
    if source.count(needle) != 1:
        raise SystemExit(f"insertion point was not found exactly once: {needle.strip()}")
    source = source.replace(needle, needle + addition, 1)


insert_after("      - id: status\n"
             "        type: vocabulary-code\n"
             "        vocabulary: record-status\n"
             "        classification: internal\n",
             "      - id: location\n"
             "        type: crs84-point\n"
             "        precision: 9\n"
             "        bbox: {west: \"100.4\", south: \"13.6\", east: \"100.7\", north: \"13.9\"}\n"
             "        classification: internal\n"
             "    geojson:\n"
             "      geometryField: location\n")
insert_after("          operations: [create, get, list, patch, revisions]\n",
             "          spatialQueries:\n"
             "            bbox: {maximumLongitudeSpanDegrees: 0.25, maximumLatitudeSpanDegrees: 0.2}\n")
operator_fields = ("          readableFields: [code, label, group, status]\n"
                   "          writableFields: [code, label, group, status]\n")
if source.count(operator_fields) != 1:
    raise SystemExit("the operator record fields were not found exactly once")
source = source.replace(operator_fields, operator_fields.replace("status]", "status, location]"), 1)
path.write_text(source, encoding="utf-8")
PY
  spatial_test_database="breg_restore_spatial_test_${restore_suffix}"
  spatial_database="breg_restore_spatial_${restore_suffix}"
  listener=127.0.0.1:0
  package_root="$temporary_root/empty-package"
  audit_path="$temporary_root/audit-test/spatial.jsonl"
  write_database_secrets "$spatial_test_database" spatial-test
  write_database_secrets "$spatial_database" spatial
  render_runtime_config "$temporary_root/runtime-spatial-test.yaml" spatial-test generic-registry-test
  derive_database_url postgres >"$temporary_root/secrets/admin-url"
  restore_databases+=("$spatial_test_database" "$spatial_database")
  run_json "$temporary_root/spatial-test-provision.json" provision "$spatial_project" \
    --runtime-config "$temporary_root/runtime-spatial-test.yaml" --admin-url-file "$temporary_root/secrets/admin-url"
  run_json "$temporary_root/spatial-test.json" test "$spatial_project" \
    --runtime-config "$temporary_root/runtime-spatial-test.yaml" --credentials "$temporary_root/credentials.yaml" \
    --output "$temporary_root/spatial-test-receipt.json"
  assert_json_ok "$temporary_root/spatial-test.json" test
  run_json "$temporary_root/spatial-package.json" package "$spatial_project" \
    --test-receipt "$temporary_root/spatial-test-receipt.json" --output "$temporary_root/spatial-build"
  assert_json_ok "$temporary_root/spatial-package.json" package
  package_root="$temporary_root/spatial-build/package"
  listener=$(select_free_listener)
  base_url="http://$listener/"
  audit_path="$temporary_root/audit-spatial/breg.jsonl"
  mkdir -m 700 "$temporary_root/audit-spatial"
  spatial_config="$temporary_root/runtime-spatial.yaml"
  render_runtime_config "$spatial_config" spatial generic-registry-spatial
  run_json "$temporary_root/spatial-provision.json" provision --package "$package_root" \
    --runtime-config "$spatial_config" --admin-url-file "$temporary_root/secrets/admin-url"
  run_json "$temporary_root/spatial-apply.json" apply --runtime-config "$spatial_config" \
    --package "$package_root" --initial
  assert_json_ok "$temporary_root/spatial-apply.json" apply
  start_server "$spatial_config" "$temporary_root/server-spatial.log"
  printf '%s\n' '{"data":{"code":"placed","label":"Placed record","location":{"type":"Point","coordinates":[100.55,13.75]}}}' \
    >"$temporary_root/placed-request.json"
  http_json POST "${base_url}v1/records/records?accessProfile=operator" \
    "$temporary_root/placed-request.json" "$temporary_root/placed.json"
  assert_status "$temporary_root/placed.json" 201
  placed_record=$(json_field "$temporary_root/placed.json" data.recordId)
  stop_server
  dump_database "$spatial_database" "$temporary_root/backup/spatial.dump"

  checkpoint "restoring the bbox registry onto a second, empty cluster as a superuser"
  write_new_server_sql "$package_root" "$spatial_config" "$temporary_root/spatial-new-server.sql"
  start_second_cluster
  # The dump names the superuser who installed PostGIS.
  spatial_administrator=$(in_second_cluster postgres pg_restore --list <"$temporary_root/backup/spatial.dump" |
    awk '/ SCHEMA - registry_spatial_ext / { print $NF }')
  [[ -n "$spatial_administrator" ]] || fail "the dump names no owner of registry_spatial_ext"
  if [[ "$spatial_administrator" != postgres ]]; then
    in_second_cluster postgres createuser --superuser "$spatial_administrator"
  fi
  in_second_cluster "$spatial_administrator" psql -v ON_ERROR_STOP=1 -q -d postgres \
    <"$temporary_root/spatial-new-server.sql" >/dev/null
  set_login_passwords "$spatial_administrator"
  in_second_cluster "$spatial_administrator" pg_restore --exit-on-error --dbname "$spatial_database" \
    <"$temporary_root/backup/spatial.dump"
  second_cluster_url "$spatial_database" "$restore_migration_role" >"$temporary_root/secrets/spatial-new-server-migration-url"
  second_cluster_url "$spatial_database" "$restore_runtime_role" >"$temporary_root/secrets/spatial-new-server-runtime-url"
  second_cluster_url postgres postgres >"$temporary_root/secrets/new-server-admin-url"
  spatial_restored_config="$temporary_root/runtime-spatial-new-server.yaml"
  render_runtime_config "$spatial_restored_config" spatial-new-server generic-registry-spatial
  expect_startup_refusal "$spatial_restored_config" "$temporary_root/server-spatial-refused.log" \
    'spatial bbox role membership is incomplete or invalid'
  for attempt in first second; do
    run_json "$temporary_root/spatial-new-server-$attempt.json" provision --package "$package_root" \
      --runtime-config "$spatial_restored_config" --admin-url-file "$temporary_root/secrets/new-server-admin-url"
  done
  python3 - "$temporary_root/spatial-new-server-first.json" "$temporary_root/spatial-new-server-second.json" <<'PY'
import json
import sys
applied = [
    [item["step"] for item in json.load(open(path, encoding="utf-8"))["statements"] if item["outcome"] == "applied"]
    for path in sys.argv[1:]
]
if "extension.postgis" not in applied[0]:
    raise SystemExit(f"provision did not add the bbox membership: {applied[0]}")
if "extension.postgis" in applied[1]:
    raise SystemExit("provision added the bbox membership twice")
PY
  run_json "$temporary_root/spatial-adopt.json" instance-claim adopt --runtime-config "$spatial_restored_config" \
    --acknowledge-original-retired
  assert_json_ok "$temporary_root/spatial-adopt.json" "instance-claim adopt"
  start_server "$spatial_restored_config" "$temporary_root/server-spatial-new-server.log"
  for box in 100.5,13.7,100.6,13.8:found 100.61,13.7,100.69,13.8:empty; do
    http_json GET "${base_url}v1/records/records?accessProfile=operator&bbox=${box%:*}" "" \
      "$temporary_root/placed-${box#*:}.json"
    assert_status "$temporary_root/placed-${box#*:}.json" 200
  done
  grep -q -- "$placed_record" "$temporary_root/placed-found.json" ||
    fail "the restored registry did not find the placed Record in its bbox"
  if grep -q -- "$placed_record" "$temporary_root/placed-empty.json"; then
    fail "the restored registry found the placed Record outside its bbox"
  fi
  stop_server
  stop_second_cluster
fi

checkpoint "all backup and restore checkpoints passed"
printf '%s\n' 'Base Registry Engine backup and restore workflow passed'
