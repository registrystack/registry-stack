# Reviewed notice on the Compose reference host

This overlay runs the reviewed-notice service on the reference host in
production posture: BReg holds the applications, Casework the review,
Coordinator the workflow and Messaging the notice. They share the private
upstream namespace behind the same edge, gateway, Session and ThunderID as
the business-registration recipe, with verified TLS to PostgreSQL and every
secret read from an owner-only file. The desk page and the intake backend
stand in for the institution's own code, so they run outside that namespace.
The desk runs in the function host's namespace, which joins no network. The
intake backend fetches its tokens from the issuer, so it runs in the machine
clients' namespace on the `issuer` network, which reaches BReg and
Coordinator only through relays.

The service is
[`products/coordinator/examples/reviewed-notice-service`](../../../../products/coordinator/examples/reviewed-notice-service/).
Its `service.yaml` names the roles. The runner generates the issuer from that
file with `rstack identity generate thunderid`, so the reviewer, the queue
administrator and the five machine clients exist because the service declares
them, not because the recipe lists them.

## What runs

| Service | Role |
|---|---|
| `breg` | The applications register, at `/registry/applications/` |
| `casework` | Review tasks, at `/casework/` |
| `coordinator` | The `reviewed-notice` workflow, private only |
| `messaging` | Notice delivery, private only |
| `mail-relay` | A Mailpit sink on the namespace's loopback, standing in for the institution's relay |
| `desk` | One fixed page at `/review/` and `/admin/` that Session signs people in to, in the function host's namespace |
| `backend-relay` | The machine clients' namespace on the `issuer` network, relaying only to BReg and Coordinator |
| `intake` (setup) | The institution's intake backend, in the machine clients' namespace: files an application and starts its run |

Only `edge` publishes ports, on `127.0.0.1` at `REFERENCE_APP_PORT` (default
8443) and `REFERENCE_ISSUER_PORT` (default 9443). Product admin tools run only
under the `setup` profile, and serving containers see only their runtime
secrets.

## Run the journey

The runner needs Docker with Compose, Node.js 24, OpenSSL and jq. Every
Registry Stack tool runs as a Linux executable inside the pinned Ubuntu image,
so the artifact directory holds Linux binaries for the container architecture:
`rstack`, `breg`, `bregctl`, `casework`, `caseworkctl`, `coordinator`,
`coordinatorctl`, `messaging`, `messagingctl` and `registry-session`. On a
Linux host the runner uses `sudo -n` to hand input files to the PostgreSQL and
ThunderID users; OrbStack does not need it.

```bash
client="$PWD/clients/typescript"
npm --prefix "$client" ci --ignore-scripts --no-audit --no-fund
recipe="$PWD/deploy/examples/business-registration"
bash "$recipe/tests/run-reviewed-notice.sh" /path/to/linux/binaries \
  "$client/node_modules/yaml/dist/index.js" "$PWD/reviewed-notice-receipt.json"
```

Set `REFERENCE_APP_PORT` and `REFERENCE_ISSUER_PORT` when another stack holds
the defaults. `REFERENCE_EXTRA_COMPOSE_FILE` adds one host-only Compose file,
for example explicit network subnets on a host whose Docker address pools are
exhausted.

To repeat the journey using the [common service image](compose.service-runtime.yaml),
set `image` to the verified local Linux image ID (`sha256:…`) or repository
digest (`repository@sha256:…`) from the same build. Keep `rstack`,
`registry-session` and all four administration tools in the artifact directory.

```bash
REFERENCE_SERVICE_RUNTIME_IMAGE="$image" \
  bash "$recipe/tests/run-reviewed-notice.sh" /path/to/linux/binaries \
    "$client/node_modules/yaml/dist/index.js" "$PWD/reviewed-notice-service-runtime-receipt.json"
```

BReg, Casework, Coordinator and Messaging run in separate containers from
that image. The runner rejects tags and candidate mode. It checks all four
containers against the local image before the journey and again after restore,
then records the Docker image ID and the four products in `service_runtime`.
Keep the image available throughout the run. The backup excludes the image.

For a rollback rehearsal on the disposable host, add
`REFERENCE_SERVICE_RUNTIME_ROLLBACK=1` alongside `REFERENCE_SERVICE_RUNTIME_IMAGE`
and supply all ten native executables. Use a fresh receipt path. The runner
closes the gateway, drains the four products and switches to native servers
while the same application awaits review. It switches back after approval
and delivery. Each switch waits for private readiness before reopening the
gateway and checking Session's refusal of an anonymous request. The receipt
records `retained-review-on-native` and `confirmed-same-result-on-common`
after verifying the same run, its result and a single notice.

The journey checks, in order:

1. Plain HTTP on the app port gets no HTTP answer, and an anonymous module call
   is refused with `session.expired`.
2. The queue administrator signs in through Session and ThunderID and staffs
   the queue with the reviewer's generated subject.
3. The intake backend gets its own token, files an application, and starts
   the run twice with one idempotency key; both answers name the same run,
   which waits at `await-review`.
4. The reviewer signs in, is refused on the administrator route (HTTP 403),
   reads the application without its address, then claims and approves the
   task through the gateway.
5. Casework's signed completion wakes the run, which rereads BReg and asks
   Messaging for the notice. The run finishes `notice-accepted` and the sink
   holds exactly one message, to the address on record.
6. Service logs and every product's audit file carry no bearer token.
7. The instance is backed up while stopped, destroyed and restored with this
   overlay's commands in
   [Back up and restore the instance](#back-up-and-restore-the-instance).
   The issuer keeps its signing keys, BReg its activation ledger and the run
   its state, and the restored instance files one more application.

The runner writes the receipt only after Compose removed every container,
volume and network of its project. On a failure it keeps its scratch directory
for diagnosis and prints its path. Keep that directory private because it holds
the disposable credentials and TLS keys.

## Run a persistent instance

These steps follow the runner's stages in order, with the runner's own
commands. They leave out what exists only for the test: the random project
name, the journey, the token scan, the backup check, the receipt and the
teardown. The instance keeps its state between starts.

Use the host the base recipe describes in
[Prepare the BReg deployment inputs manually](../README.md#prepare-the-breg-deployment-inputs-manually):
Docker Engine with the Compose v2 plugin, Node.js 24, OpenSSL, jq, and `sudo`
for the ownership steps. Run one instance per host. Set these in your shell,
as absolute paths:

| Variable | Value |
| --- | --- |
| `REPO` | The source checkout of the release. `REFERENCE_CONFIG` links to the service's `service.yaml` in it, so keep it in place. |
| `REFERENCE_ARTIFACTS` | The ten Linux executables listed in [Run the journey](#run-the-journey), from the same release and verified against its manifest |
| `REFERENCE_SESSION_DIGEST` | The `registry-session` image digest from the same verified release manifest, as the base recipe extracts it |
| `REFERENCE_CONFIG` | A fresh private directory. The input generator refuses to overwrite a file. |
| `REFERENCE_CA` | A private directory outside `REFERENCE_CONFIG` for the CA key |
| `WORK` | A private directory outside `REFERENCE_CONFIG` for the deployment copies of the service projects, the generated issuer inputs and the package reports |
| `REFERENCE_ENV` | The Compose environment file written below |

```bash
umask 077
RECIPE="$REPO/deploy/examples/business-registration"
SERVICE="$REPO/products/coordinator/examples/reviewed-notice-service"
WORKFLOW="$REPO/products/coordinator/examples/reviewed-notice"
npm --prefix "$REPO/clients/typescript" ci --ignore-scripts --no-audit --no-fund
YAML_MODULE="$REPO/clients/typescript/node_modules/yaml/dist/index.js"
REFERENCE_UID=$(id -u)
REFERENCE_GID=$(id -g)
export REFERENCE_CONFIG REFERENCE_ARTIFACTS REFERENCE_SESSION_DIGEST REFERENCE_UID REFERENCE_GID
unset COMPOSE_PROFILES
```

The base Compose file names the business-registration function host's inputs
even though this overlay removes that service, so the environment file gives
them placeholders that nothing reads, as the runner does. The first four lines
are for [a new shell](#use-a-new-shell), and Compose does not read them.

```bash
PROJECT=reviewed-notice
cat >"$REFERENCE_ENV" <<EOF
PROJECT=$PROJECT
REPO=$REPO
WORK=$WORK
REFERENCE_CA=$REFERENCE_CA
REFERENCE_CONFIG=$REFERENCE_CONFIG
REFERENCE_ARTIFACTS=$REFERENCE_ARTIFACTS
REFERENCE_SESSION_DIGEST=$REFERENCE_SESSION_DIGEST
REFERENCE_UID=$REFERENCE_UID
REFERENCE_GID=$REFERENCE_GID
REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused
REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
EOF
compose=(docker compose --project-name "$PROJECT" --env-file "$REFERENCE_ENV"
  --file "$RECIPE/compose.yaml" --file "$RECIPE/casework/compose.yaml"
  --file "$RECIPE/reviewed-notice/compose.yaml")
run=("${compose[@]}" run -T --rm)
```

For a locally built Session executable, add
`--file "$RECIPE/compose.local.yaml"` after `compose.yaml` and set
`REFERENCE_SESSION_DIGEST` to `sha256:` followed by 64 zeros, as the runner
does. Keep the default ports: the generated inputs name the issuer at
`https://identity.reference.test:9443`.

The Registry Stack tools run as Linux executables in the pinned Ubuntu image,
offline, as your user. The runner's `tool` function mounts one scratch
directory. Here it mounts `WORK` and `REFERENCE_CONFIG` instead:

<!-- upgrade: tool -->
```bash
tool() {
  docker run --rm --network none --user "$REFERENCE_UID:$REFERENCE_GID" --read-only --tmpfs /tmp \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --env HOME=/tmp --env RSTACK_BREGCTL_BIN=/opt/native/bregctl --env RSTACK_CASEWORKCTL_BIN=/opt/native/caseworkctl \
    --env RSTACK_COORDINATORCTL_BIN=/opt/native/coordinatorctl --env RSTACK_MESSAGINGCTL_BIN=/opt/native/messagingctl \
    --volume "$REFERENCE_ARTIFACTS:/opt/native:ro" --volume "$WORK:$WORK" \
    --volume "$REFERENCE_CONFIG:$REFERENCE_CONFIG" --volume "$REPO:$REPO:ro" \
    --workdir "$WORK" ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 "$@"
}
```

On Linux the ownership steps below use `sudo`. OrbStack presents bind mounts
as owned by the reading user, so skip the `sudo chown` and `sudo chmod` lines
there and run the root shell commands without `sudo`.

### 1. Issue the TLS material

Make the three TLS pairs and the trust directory with the `openssl` commands
in the base recipe's
[Prepare the BReg deployment inputs manually](../README.md#prepare-the-breg-deployment-inputs-manually).
Then add the schema directory:

```bash
install -d "$REFERENCE_CONFIG/postgres/schema"
```

### 2. Stage the private inputs

The generator writes a random value for every secret, the four products'
runtime files under `<product>/admin/`, the machine client keys, the BReg
schema-test inputs under `breg/rehearsal/`, the identity deployment beside a
link to the service's `service.yaml`, `session.yaml` and the relay files. It
writes the reviewer's and the queue administrator's passwords in `people/`.
It prints nothing.

```bash
node "$RECIPE/reviewed-notice/prepare-inputs.mjs" "$REFERENCE_CONFIG" "$YAML_MODULE" "$SERVICE"
mkdir -p "$REFERENCE_CONFIG"/{gateway,gateway-checked,session/audit} \
  "$REFERENCE_CONFIG"/{relay,products-relay,functions,doors/functions} \
  "$REFERENCE_CONFIG"/{breg,casework,coordinator,messaging}/audit
```

### 3. Package the service projects

Casework and the workflow take deployment values in later steps, so they are
packaged from copies in `WORK`. Keep those copies with the instance.

```bash
install -d "$WORK/projects"
cp -R "$SERVICE/casework" "$WORK/projects/casework"
cp -R "$WORKFLOW" "$WORK/projects/reviewed-notice"
tool /opt/native/messagingctl package "$SERVICE/messaging" --output "$REFERENCE_CONFIG/messaging/admin/package"
tool /opt/native/coordinatorctl --format json package "$WORKFLOW" \
  --output "$WORK/coordinator-draft-package" >"$WORK/coordinator-draft-package.json"
```

The draft Coordinator package exists only for identity generation in step 6.
It never serves.

### 4. Extract the issuer schemas and start PostgreSQL

```bash
for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  "${run[@]}" --no-deps --entrypoint cat thunderid-setup "dbscripts/${schema#*:}/postgres.sql" \
    >"$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql"
done
sudo chown -R 999:999 "$REFERENCE_CONFIG/postgres"
sudo chmod -R u=rwX,go= "$REFERENCE_CONFIG/postgres"
"${compose[@]}" up --detach --wait postgres
```

### 5. Test and package the BReg project

The schema test runs before the issuer exists, against its own
`applications_schema_test` database on the instance's PostgreSQL, with a
static key standing in for the issuer's. The test tokens of step 2 end after 30
minutes. If step 2 was longer ago, write new ones first:

```bash
node "$RECIPE/schema-test-credentials.mjs" "$REFERENCE_CONFIG/breg/rehearsal" "$YAML_MODULE" "$SERVICE/breg"
```

Then run the test and build the package:

```bash
install -d "$WORK/rehearsal" "$REFERENCE_CONFIG/breg/rehearsal/package"
rehearse=("${run[@]}" --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro"
  --volume "$WORK/rehearsal:/run/rehearsal" --volume "$SERVICE/breg:/run/project:ro" breg-admin)
"${rehearse[@]}" provision /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url
"${rehearse[@]}" test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json
"${rehearse[@]}" package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
  --output /run/rehearsal/build --format json >"$WORK/breg-package.json"
BREG_PACKAGE_DIGEST=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$WORK/breg-package.json")
cp -R "$WORK/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"
```

### 6. Generate the issuer and bind the deployment values

Identity generation reads each product's runtime file on the host, so it
reads copies whose package and secret paths point at the staged admin inputs.
The Coordinator copy points at the draft package from step 3.

```bash
for product in breg casework coordinator messaging; do
  sed -e "s|/run/$product/secrets|$REFERENCE_CONFIG/$product/admin/secrets|" \
    -e "s|/run/$product/package|$REFERENCE_CONFIG/$product/admin/package|" \
    "$REFERENCE_CONFIG/$product/admin/runtime.yaml" >"$WORK/$product-identity-runtime.yaml"
done
sed -i.orig -e "s|$REFERENCE_CONFIG/coordinator/admin/package|$WORK/coordinator-draft-package|" \
  "$WORK/coordinator-identity-runtime.yaml"
generated="$WORK/identity"
tool /opt/native/rstack identity generate thunderid --deployment "$REFERENCE_CONFIG/identity/identity-deployment.yaml" \
  --breg-project "$SERVICE/breg" --breg-runtime-config "$WORK/breg-identity-runtime.yaml" --breg-production \
  --casework-project "$WORK/projects/casework" --casework-runtime-config "$WORK/casework-identity-runtime.yaml" \
  --coordinator-runtime-config "$WORK/coordinator-identity-runtime.yaml" \
  --messaging-runtime-config "$WORK/messaging-identity-runtime.yaml" \
  --expected-issuer https://identity.reference.test:9443 --output "$generated"
install -d "$REFERENCE_CONFIG/thunderid/"{resources,front-gateway}
install -m 0600 "$generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
node "$RECIPE/merge-thunderid-deployment.mjs" "$YAML_MODULE" "$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \
  "$generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"
```

Casework's trusted producer takes the issuer and the review-producer subject
from the identity receipt. Coordinator's `intake-starter` and `operations`
profiles admit the subjects of the intake and operations clients:

```bash
node --input-type=module - "$YAML_MODULE" "$REFERENCE_CONFIG" "$generated" "$WORK/projects/casework/casework.yaml" <<'JS'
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
tool /opt/native/caseworkctl package "$WORK/projects/casework" --posture production \
  --output "$REFERENCE_CONFIG/casework/admin/package"
```

The workflow pins the review policy digest that `caseworkctl check` reports
for that exact Casework project, trusted producer included. The fixtures name
the same digest, because Coordinator refuses to package a workflow whose
fixtures show a receipt for another policy. The Coordinator runtime then pins
the workflow's package digest:

```bash
tool /opt/native/caseworkctl check "$WORK/projects/casework" --format json >"$WORK/casework-check.json"
node "$RECIPE/reviewed-notice/bind-review-policy.mjs" "$WORK/casework-check.json" "$WORK/projects/reviewed-notice"
tool /opt/native/coordinatorctl --format json package "$WORK/projects/reviewed-notice" \
  --output "$REFERENCE_CONFIG/coordinator/admin/package" >"$WORK/coordinator-package.json"
coordinator_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$WORK/coordinator-package.json")
node --input-type=module - "$YAML_MODULE" "$REFERENCE_CONFIG/coordinator/admin/runtime.yaml" "$coordinator_digest" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const [yaml, path, digest] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const runtime = parse(readFileSync(path, 'utf8'))
runtime.deployment.workflows['reviewed-notice'].package.expectedDigest = digest
writeFileSync(path, stringify(runtime))
JS
```

### 7. Assemble and check the gateway

```bash
session=(tool /opt/native/registry-session --runtime-config "$REFERENCE_CONFIG/session.yaml")
"${session[@]}" gateway envoy --posture production \
  --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 --upstream review-tasks=127.0.0.1:8500 \
  --upstream admin-pages=127.0.0.1:8501 \
  --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production --verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
  --route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route applications
```

### 8. Bootstrap the issuer

The first bootstrap creates the password flow. The second admits only the
generated machine clients and their exact public keys. The issuer's secrets
belong to ThunderID's user once handed over, so the copy for the second run
uses a root shell.

```bash
thunderid_inputs=("$REFERENCE_CONFIG/thunderid/"{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets})
sudo chown -R 10001:10001 "${thunderid_inputs[@]}"
sudo chmod -R u=rwX,go= "${thunderid_inputs[@]}"
"${run[@]}" thunderid-setup

agent_secrets="$REFERENCE_CONFIG/thunderid/agent-secrets"
install -d "$agent_secrets"
sudo sh -c 'cp -- "$1/bootstrap-secrets/ADMIN_PASSWORD" "$1"/secrets/* "$2/"' \
  sh "$REFERENCE_CONFIG/thunderid" "$agent_secrets"
sudo chown -R 10001:10001 "$agent_secrets"
sudo chmod -R u=rwX,go= "$agent_secrets"
agent_mounts=(--volume "$generated/registry-schema/agent-type.yaml:/opt/thunderid/bootstrap/70-registry-agent-type.yaml:ro")
index=80
for agent in "$generated/registry-schema/agents/"*.yaml; do
  agent_mounts+=(--volume "$agent:/opt/thunderid/bootstrap/$index-registry-agent.yaml:ro")
  index=$((index + 1))
done
# Expect exactly five generated machine clients: stop here if index is not 85.
printf '%s\n' "$index"
sudo chown -R 10001:10001 "$generated/registry-schema"
sudo chmod -R u=rwX,go= "$generated/registry-schema"
"${run[@]}" --volume "$REFERENCE_CONFIG/thunderid/deployment.yaml:/opt/thunderid/deployment.yaml:ro" \
  --volume "$REFERENCE_CONFIG/thunderid/resources:/opt/thunderid/config/resources:ro" \
  --volume "$agent_secrets:/run/identity-secrets:ro" "${agent_mounts[@]}" thunderid-setup setup
sudo rm -r -- "$agent_secrets"
```

`thunderid/agent-secrets/` holds copies of the issuer's secrets and the
bootstrap administrator password. Only the second bootstrap reads it, so the
last command removes it, as the runner does. Remove the bootstrap
administrator password from `thunderid/bootstrap-secrets/` too, or move it
offline, as the base recipe's
[Start with empty state](../README.md#start-with-empty-state) does.

### 9. Provision and activate the products

Run these in this order. Then stage each product's serving copy, which holds
the runtime file, the package and only the secrets the service reads, never
the administrator or migration URLs.

```bash
"${run[@]}" casework-admin provision --posture production --runtime-config /run/casework/runtime.yaml \
  --admin-url-file /run/casework/secrets/admin-database-url
"${run[@]}" casework-admin apply --posture production --runtime-config /run/casework/runtime.yaml
"${run[@]}" messaging-admin provision --posture production --runtime-config /run/messaging/runtime.yaml \
  --admin-url-file /run/messaging/secrets/admin-database-url
"${run[@]}" messaging-admin apply --posture production --runtime-config /run/messaging/runtime.yaml
"${run[@]}" coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml provision \
  --admin-url-file /run/coordinator/secrets/admin-database-url
"${run[@]}" coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml apply
"${run[@]}" breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package
"${run[@]}" breg-admin apply --posture production --initial --runtime-config /run/breg/runtime.yaml \
  --package /run/breg/package --expected-digest "$BREG_PACKAGE_DIGEST"

bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" breg cursor-key
bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" casework review-completion-key
bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" messaging
bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" coordinator review-completion-key application-reader-jwk \
  review-producer-jwk notices-jwk state-key-1 admission-key
```

### 10. Start the host

```bash
"${compose[@]}" up --detach --wait --wait-timeout 120
"${compose[@]}" ps
cmp "$REFERENCE_CONFIG/gateway/envoy.json" "$REFERENCE_CONFIG/gateway-checked/envoy.json"
```

The `cmp` confirms the gateway serves the exact Envoy file you checked in
step 7.

### Use a new shell

`REFERENCE_ENV` holds the values of the instance, and no secret. In a new shell,
and at the top of a script for a scheduler, set `REFERENCE_ENV` to its absolute
path and run this block. It writes nothing, and it removes an exported value
that would win over the file:

<!-- upgrade: shell -->
```bash
unset COMPOSE_PROFILES REFERENCE_RESTORE_HOLD
for name in PROJECT REPO WORK REFERENCE_CA REFERENCE_CONFIG REFERENCE_ARTIFACTS REFERENCE_SESSION_DIGEST \
  REFERENCE_UID REFERENCE_GID REFERENCE_COMPACT_IMAGE; do
  unset "$name"
  printf -v "$name" '%s' "$(sed -n "s|^$name=||p" "${REFERENCE_ENV:?}" | tail -n 1)"
  if [[ -z "${!name}" && "$name" != REFERENCE_COMPACT_IMAGE ]]; then
    printf '%s has no line for %s.\n' "$REFERENCE_ENV" "$name" >&2
  fi
done
RECIPE="${REPO:?}/deploy/examples/business-registration"
SERVICE="$REPO/products/coordinator/examples/reviewed-notice-service"
WORKFLOW="$REPO/products/coordinator/examples/reviewed-notice"
YAML_MODULE="$REPO/clients/typescript/node_modules/yaml/dist/index.js"
compose=(docker compose --project-name "${PROJECT:?}" --env-file "$REFERENCE_ENV"
  --file "$RECIPE/compose.yaml")
# A locally built Session executable has a digest of 64 zeros.
if [[ "$REFERENCE_SESSION_DIGEST" =~ ^sha256:0{64}$ ]]; then compose+=(--file "$RECIPE/compose.local.yaml"); fi
compose+=(--file "$RECIPE/casework/compose.yaml" --file "$RECIPE/reviewed-notice/compose.yaml")
native=("${compose[@]}")
if [[ -n "$REFERENCE_COMPACT_IMAGE" ]]; then compose+=(--file "$RECIPE/reviewed-notice/compose.compact.yaml"); fi
# A restored instance runs the images of its backup.
if [[ -f "${WORK:?}/images.json" ]]; then compose+=(--file "$WORK/images.json"); fi
run=("${compose[@]}" run -T --rm)
```

The blocks that back up the instance or renew its certificates also need this
function. It stops them when the shell and `REFERENCE_ENV` name different
instances or releases:

<!-- upgrade: same-instance -->
```bash
same_instance() {
  local name
  if [[ " ${compose[*]} " != *" --project-name ${PROJECT:?} "* ]]; then
    printf 'Stopped: the compose array is not for the project %s.\n' "$PROJECT" >&2
    return 1
  fi
  for name in PROJECT REPO WORK REFERENCE_CA REFERENCE_CONFIG REFERENCE_ARTIFACTS REFERENCE_SESSION_DIGEST \
    REFERENCE_UID REFERENCE_GID REFERENCE_COMPACT_IMAGE; do
    if [[ "${!name-}" != "$(sed -n "s|^$name=||p" "$REFERENCE_ENV" | tail -n 1)" ||
      (-z "${!name-}" && "$name" != REFERENCE_COMPACT_IMAGE) ]]; then
      printf 'Stopped: %s in this shell is not the one in %s. Set the values as in "Use a new shell".\n' \
        "$name" "$REFERENCE_ENV" >&2
      return 1
    fi
  done
}
```

The steps that call `tool` need its block from
[Run a persistent instance](#run-a-persistent-instance) too.

If the first block says that a value is missing, the instance was installed with
v0.62.0 or earlier. Step 1 of [Upgrade](#upgrade) has the block that adds the
missing lines.

### Operate the instance

The review queue starts unstaffed. The journey staffs it once as the queue
administrator, signed in through Session, with
`POST /casework/v1/directory/bootstrap?accessProfile=administrator`. This
overlay has no staff application or command for that step.

The intake backend stands in for the institution's own. It files an
application and starts its run, or reads a run's state:

```bash
"${run[@]}" --no-deps intake start 'Example Applicant' applicant@example.invalid 300
"${run[@]}" --no-deps intake status "$RUN_ID"
```

When a run stops at its deadline, Coordinator keeps the work it leaves for the
review office until an operator records how the office finished it. The
`coordinator-operations` client reads and closes that work. Its key is
`operations/key.json`. Give the key only to your operations tool, and run that
tool beside `intake`, in the machine clients' namespace.

`operate` is such a tool. It runs `coordinatorctl` as that client on the running
instance and passes on its exit code. It needs the `compose` array, `REPO`,
`REFERENCE_ARTIFACTS`, `REFERENCE_CONFIG`, `REFERENCE_UID` and `REFERENCE_GID`:

<!-- operations: coordinatorctl -->
```bash
operate() (
  set -euo pipefail
  relay=$("${compose[@]}" ps --quiet backend-relay)
  [[ -n "$relay" ]] || { printf 'The instance does not run.\n' >&2; exit 1; }
  images=$("${compose[@]}" --profile setup config --format json |
    jq -er '.services | .intake.image, .["coordinator-admin"].image')
  scripts=${NEW_REPO:-$REPO}/deploy/examples/business-registration/reviewed-notice
  inside=(docker run --rm --interactive --log-driver none --network "container:$relay" --read-only --tmpfs /tmp
    --user "$REFERENCE_UID:$REFERENCE_GID" --cap-drop ALL --security-opt no-new-privileges:true)
  "${inside[@]}" --env NODE_EXTRA_CA_CERTS=/run/trust/https-ca.pem --volume "$REFERENCE_CONFIG/trust:/run/trust:ro" \
    --volume "$REFERENCE_CONFIG/operations/key.json:/run/intake/key.json:ro" \
    --volume "$scripts/intake.mjs:/run/reference/intake.mjs:ro" \
    --volume "$scripts/operations-token.mjs:/run/reference/operations-token.mjs:ro" \
    "${images%%$'\n'*}" node /run/reference/operations-token.mjs </dev/null |
    "${inside[@]}" --volume "$REFERENCE_ARTIFACTS/coordinatorctl:/opt/native/coordinatorctl:ro" "${images##*$'\n'}" bash -c '
      umask 077
      cat >/tmp/token
      [[ -s /tmp/token ]] || exit 1
      exec /opt/native/coordinatorctl "$@" --url http://127.0.0.1:8108 --token-file /tmp/token' bash "$@"
)
```

For example, `operate list --state attention` shows the cases that need somebody,
and `operate doctor` shows whether a hold stands. The other commands are on
[Operate Coordinator](../../../../docs/site/src/content/docs/operate/coordinator.mdx).
The token goes from one container to the other and ends with them. It is in no
argument, no container log and no file of this server.

The instance keeps its state in the project volumes `postgres-data`,
`issuer-certs` and `issuer-secrets`, and in `REFERENCE_CONFIG`, which holds
every product's inputs, serving copy and audit file. The mail sink keeps its
messages in memory only. Keep `WORK` and the source checkout as well: they
hold the deployment copies of the service projects and the link target of
`identity/service.yaml`.

To remove the instance, follow
[Remove the instance](../README.md#remove-the-instance) with the same
`compose` array. This overlay builds no local image and has no bundle image to
remove. `WORK/identity/registry-schema` belongs to UID 10001 on Linux, so
delete it with root.

### Renew the certificates

The three certificates and their CA last 30 days. After that the products cannot
reach PostgreSQL or the issuer, and nobody can sign in. Nothing renews them by
itself. Run this check each day and raise an alert when it prints `Renew now`,
which is ten days before the end:

<!-- upgrade: certificate-dates -->
```bash
for file in app-tls/app.crt issuer-tls/issuer.crt postgres/server.crt trust/https-ca.pem trust/postgres-ca.pem; do
  sudo openssl x509 -in "$REFERENCE_CONFIG/$file" -noout -subject -enddate -checkend 864000 || printf 'Renew now: %s\n' "$file"
done
```

To renew, run both blocks of [Use a new shell](#use-a-new-shell) and then this
one. It keeps the keys and the names and changes only the dates, so old and new
files fit together also when it stops halfway. It writes nothing to
`REFERENCE_CONFIG` before all new files are made and checked, and it refuses
certificates that the CA in `REFERENCE_CA` did not sign. It also works after the
certificates and the CA have ended. **It stops the whole
instance** for a minute or two, because every service reads these files only at
its start:

<!-- upgrade: renew-certificates -->
```bash
(
  set -euo pipefail
  umask 077
  same_instance
  ca=$REFERENCE_CA/reference-ca
  leaves=(app-tls/app.crt issuer-tls/issuer.crt postgres/server.crt)
  copies=(trust/https-ca.pem trust/postgres-ca.pem session/secrets/database-ca breg/rehearsal/secrets/database-ca)
  for product in breg casework coordinator messaging; do
    if sudo test -d "$REFERENCE_CONFIG/$product/runtime/secrets"; then copies+=("$product"/{admin,runtime}/secrets/database-ca); fi
  done
  for file in "${leaves[@]}" "${copies[@]}"; do
    if ! sudo test -f "$REFERENCE_CONFIG/$file"; then
      printf 'Stopped: %s is not there.\n' "$file" >&2
      exit 1
    fi
  done
  new=$(mktemp -d "$REFERENCE_CA/renewed.XXXXXX")
  openssl x509 -in "$ca.pem" -signkey "$ca.key" -days 30 -out "$new/ca.pem"
  for leaf in "${leaves[@]}"; do
    name=${leaf##*/}
    sudo cat "$REFERENCE_CONFIG/$leaf" >"$new/old-$name"
    openssl verify -no_check_time -CAfile "$new/ca.pem" "$new/old-$name"
    openssl x509 -x509toreq -copy_extensions copyall -in "$new/old-$name" -out "$new/$name.csr" \
      -signkey <(sudo cat "$REFERENCE_CONFIG/${leaf%.crt}.key")
    openssl x509 -req -copy_extensions copyall -in "$new/$name.csr" -CA "$new/ca.pem" -CAkey "$ca.key" -days 30 -out "$new/$name"
    openssl verify -purpose sslserver -CAfile "$new/ca.pem" "$new/$name"
  done

  # Each file keeps its owner and its mode.
  put() {
    local owner group mode
    read -r owner group mode < <(sudo stat -c '%u %g %a' "$2")
    sudo install -o "$owner" -g "$group" -m "$mode" "$1" "$2.renewed"
    sudo mv -T "$2.renewed" "$2"
  }
  for file in "${copies[@]}"; do put "$new/ca.pem" "$REFERENCE_CONFIG/$file"; done
  for leaf in "${leaves[@]}"; do put "$new/${leaf##*/}" "$REFERENCE_CONFIG/$leaf"; done
  put "$new/ca.pem" "$ca.pem"

  "${compose[@]}" stop
  "${compose[@]}" up --detach --wait --wait-timeout 120 --no-build

  # Connect to each service. It must show the new certificate.
  serves() { # serves NAME COMMAND...: the command prints what the service shows
    local name=$1 try wanted served
    shift
    wanted=$(openssl x509 -in "$new/$name.crt" -noout -fingerprint -sha256)
    for ((try = 0; try < 30; try++)); do
      served=$("$@" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null) || served=
      if [[ "$served" == "$wanted" ]]; then return 0; fi
      sleep 2
    done
    printf 'Stopped: %s does not serve its new certificate.\n' "$name" >&2
    return 1
  }
  app=$("${compose[@]}" port edge 8080)
  issuer=$("${compose[@]}" port edge 9443)
  serves app openssl s_client -connect "$app" -CAfile "$new/ca.pem" -verify_return_error
  serves issuer openssl s_client -connect "$issuer" -CAfile "$new/ca.pem" -verify_return_error
  serves server "${compose[@]}" exec -T postgres openssl s_client -starttls postgres -connect 127.0.0.1:5432
  "${run[@]}" breg-admin status --runtime-config /run/breg/runtime.yaml
  printf 'Certificates renewed until %s\n' "$(openssl x509 -in "$new/ca.pem" -noout -enddate)"
)
```

It ends with `Certificates renewed until`. Anything else is a failure. Correct
the cause and run the block again. Then check that each product has a new
`serving` line in its log, [take a backup](#back-up-without-a-stop), and delete
the folder `renewed.*` in `REFERENCE_CA`. A browser or a client that trusts
`trust/https-ca.pem` needs the new file before the old one ends.

The issuer has two more certificates, in the `issuer-certs` volume. They hold the
keys that sign the tokens. Look at their dates each day too:

<!-- upgrade: issuer-dates -->
```bash
for file in signing.cert ecdsa-signing.cert; do
  printf '%s ' "$file"
  "${compose[@]}" exec -T thunderid cat "config/certs/$file" | openssl x509 -noout -enddate -checkend 7776000 ||
    printf 'Ends within 90 days, or cannot be read: %s\n' "$file"
done
```

`signing.cert` ends one year after the installation, `ecdsa-signing.cert` after
ten. There is no tested way to renew them, here or in the documentation of
ThunderID. Sign-in goes on when they have ended: ThunderID 1.0.3 and the products
use the keys and not these dates, and the rehearsal below shows it. Before you
change the ThunderID version, check that on a copy. Do not delete the files to
get new ones: that also replaces the keys.

### Back up and restore the instance

This stops the instance. For the four products in one process, use
[Back up without a stop](#back-up-without-a-stop). There, the stopped backup is
only for an instance whose `pg_hba.conf` has no `local replication` line yet.

Back up the three project volumes and `REFERENCE_CONFIG` together, from one
stopped instance, for the reasons the base recipe gives in
[Back up and restore the instance](../README.md#back-up-and-restore-the-instance).
This overlay has no preview bundle or application image, so its
only inputs outside `REFERENCE_CONFIG` are `REFERENCE_ARTIFACTS` and
`REFERENCE_ENV`. Both archives use `--dereference`, so a link is stored as its
contents: `identity/service.yaml`, which links into `WORK` or the source
checkout, and a `REFERENCE_ARTIFACTS` path that links to a release directory.
They also use `--numeric-owner`, so the files keep the user IDs the containers
run as on a new host. Keep the backup directory private: it holds every
credential of the instance, and the backup makes each archive readable by root
only.

Run both blocks of [Use a new shell](#use-a-new-shell) first. They set `PROJECT`,
which is no longer `reviewed-notice` once you
[went back](#go-back-after-a-failed-upgrade):

```bash
backup=/srv/backups/$PROJECT-$(date -u +%Y%m%dT%H%M%SZ)
```

<!-- upgrade: stopped-backup -->
```bash
(
set -euo pipefail
same_instance
docker volume inspect "${PROJECT}_postgres-data" "${PROJECT}_issuer-certs" "${PROJECT}_issuer-secrets" >/dev/null
sudo install -d -m 0700 "$backup"
"${compose[@]}" stop
for volume in postgres-data issuer-certs issuer-secrets; do
  docker run --rm --network none --volume "${PROJECT}_${volume}:/from:ro" --volume "$backup:/to" \
    ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 \
    tar -C /from -cpzf "/to/$volume.tgz" .
done
sudo tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --exclude "./products-relay/*" --exclude "./functions/*" --exclude "./doors/*/*" --dereference --numeric-owner -cpzf "$backup/reference-config.tgz" .
sudo tar -C / --dereference --numeric-owner -cpzf "$backup/outside-inputs.tgz" "${REFERENCE_ARTIFACTS#/}" "${REFERENCE_ENV#/}"
sudo chmod 0600 "$backup"/{postgres-data,issuer-certs,issuer-secrets,reference-config,outside-inputs}.tgz
)
```

Then start the instance again:

```bash
"${compose[@]}" up --detach --wait --no-build
```

To restore, start from no instance, an empty `REFERENCE_CONFIG` at the same
path, the same `REFERENCE_UID` and `REFERENCE_GID`, and this recipe from the same source. Set
`RECIPE`, `REFERENCE_CONFIG`, `REFERENCE_ARTIFACTS`, `REFERENCE_ENV` and the
`compose` array as above. Stop any other copy of the instance first, and keep
the audit files of an instance you replace. Do not run the setup jobs: the
restored databases are already provisioned and activated. The restore first
makes any missing parent directory of the two inputs, owned by `REFERENCE_UID`
and `REFERENCE_GID` (1000 unless you set them, as for Compose) and private, so
`sudo tar` does not create it owned by root.

<!-- upgrade: stopped-restore -->
```bash
for dir in "${REFERENCE_ARTIFACTS%/*}" "${REFERENCE_ENV%/*}"; do
  [[ -d "$dir" ]] || sudo install -d -m 0700 -o "${REFERENCE_UID:-1000}" -g "${REFERENCE_GID:-1000}" "$dir"
done
sudo tar -C / --numeric-owner -xpzf "$backup/outside-inputs.tgz"
sudo tar -C "$REFERENCE_CONFIG" --numeric-owner -xpzf "$backup/reference-config.tgz"
"${compose[@]}" create
for volume in postgres-data issuer-certs issuer-secrets; do
  docker run --rm --network none --volume "${PROJECT}_${volume}:/to" --volume "$backup:/from:ro" \
    ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 \
    tar -C /to -xpzf "/from/$volume.tgz"
done
"${compose[@]}" up --detach --wait --no-build
```

The runner runs these commands on this overlay. It keeps `REFERENCE_ARTIFACTS`
as a link to a release directory and removes both before the restore. It then
checks that the restored executables and environment file match, that the
issuer keeps its signing keys, BReg its activation ledger and the run its
state, and that the restored instance files a new application.

## Run the four products in one process

[`compose.compact.yaml`](compose.compact.yaml) replaces the `breg`,
`casework`, `coordinator` and `messaging` containers with one container named
`compact`. It runs the `registry-compact` host, which serves the four products
that `service.yaml` declares in production posture. You run and update one
container instead of four, and the products give up the isolation between them.

Each product keeps its own runtime file, package, secrets, loopback listener,
database, database roles, authentication and audit file. PostgreSQL, the
issuer, the gateway, Session, the desk and the administration tools stay in
their own containers. The products still call each other over HTTP with their
own tokens.

### What sharing a process gives up

Read this before you choose the overlay.

- Code running in one product can read the memory of the others. A flaw in one
  product can expose the database passwords, signing keys and data of all of
  them. Separate containers prevent this.
- If you add Evidence to the process, code running in any shared product could
  use Evidence's signing access to sign false answers. Keep Evidence in its
  own container when that risk is not acceptable.
- The container mounts the serving secrets of all four products, and one user
  reads them. It never mounts the administrator or migration credentials.
- The products share one memory limit. If one product uses it up, all four
  stop together.
- A crash of the process, a new image or a restart of the container stops all
  four. When one product fails without crashing the process, the host restarts
  that product alone and the others keep serving. It exits, and Docker starts
  all four again, when a failed product left work running that a new instance
  could collide with.
- One refused file, setting or package keeps all four down. Separate containers
  would keep the other three serving.
- You cannot upgrade, stop or limit one product on its own.

### First run

Follow [Run a persistent instance](#run-a-persistent-instance) with three
changes.

**Get the image.** Numbered releases publish this image from v0.61.0. Take it
from the same release as the other executables and
[pull it by its verified digest](../../../../docs/site/src/content/docs/operate/one-process.mdx#use-the-container-image).
The overlay never pulls, so the image must be on the host. Record its ID:

```bash
REFERENCE_COMPACT_IMAGE=$(docker image inspect --format '{{.Id}}' "$compact_image")
```

To build the image instead, take the `registry-compact` executable for Linux
from that release or build it from the same source, then run:

```bash
context=$(mktemp -d)
mkdir -p "$context/dist/image-bin" "$context/release/scripts"
install -m 0755 /path/to/linux/registry-compact "$context/dist/image-bin/"
install -m 0755 "$REPO/release/scripts/install-runtime-packages.sh" "$context/release/scripts/"
install -m 0644 "$REPO/LICENSE" "$REPO/THIRD_PARTY_NOTICES" "$context/"
docker buildx build --load --provenance=false --tag localhost/registry-compact:local \
  --file "$REPO/release/docker/Dockerfile.registry-compact" "$context"
REFERENCE_COMPACT_IMAGE=$(docker image inspect --format '{{.Id}}' localhost/registry-compact:local)
```

**Add the overlay.** Add the image to the environment file and the overlay as
the last file of the `compose` array. Keep `native`, the array without the
overlay, for a rollback.

```bash
printf 'REFERENCE_COMPACT_IMAGE=%s\n' "$REFERENCE_COMPACT_IMAGE" >>"$REFERENCE_ENV"
native=("${compose[@]}")
compose+=(--file "$RECIPE/reviewed-notice/compose.compact.yaml")
run=("${compose[@]}" run -T --rm)
```

The memory limit is 1 GiB for the four products together. To change it, add
`REFERENCE_COMPACT_MEMORY_LIMIT`, for example `2g`, to the environment file.

**Stage the declaration.** At startup the host checks that each package
matches the project `service.yaml` names. Step 6 changes the Casework project
and the workflow in `WORK`, so the host must read those copies. After the
`stage-runtime.sh` commands of step 9, add:

```bash
bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" --workspace \
  reviewed-notice-service/service.yaml="$SERVICE/service.yaml" \
  reviewed-notice-service/breg="$SERVICE/breg" \
  reviewed-notice-service/casework="$WORK/projects/casework" \
  reviewed-notice-service/messaging="$SERVICE/messaging" \
  reviewed-notice="$WORK/projects/reviewed-notice"
```

This writes `compact/workspace/` in `REFERENCE_CONFIG`, with `service.yaml`
unchanged. It holds no secret. The backup of `REFERENCE_CONFIG` includes it.

Then start as in step 10. The prepared instance starts, and starts again after
a stop, with one `docker compose up`:

```bash
"${compose[@]}" up --detach --wait --wait-timeout 120
"${compose[@]}" logs compact
```

Compose reports the container as running before the products answer. The log
has one `serving` line for each product once it does. If a package does not
match its project, the log names the product and the container keeps
restarting until you correct it.

Watch the log of `compact`. The host retries a failed product without end and
waits up to 60 seconds between attempts, while the others serve. This includes
a product that cannot start because, for example, its database is unavailable.
It then logs `failed to start and is not serving` at error level. From the
fifth failure in a row it logs `keeps failing and is not serving`. Both lines
have the product and the reason. A product that starts but does not answer is
not restarted. It logs `started but is not serving` at error level every 60
seconds. Raise an alert on `is not serving`, because Compose still reports the
container as running. When you correct the cause of a failure, the next attempt
succeeds and the log has a new `serving` line. A changed `runtime.yaml` is the
exception: it needs `"${compose[@]}" restart compact`, which restarts all four
products.

Docker restarts the container when the host exits with an error. Like the other
containers of this recipe, it does not start again after a reboot of the
machine. Run the same `up` command then.

### Back up without a stop

With one backup a day you can lose up to one day of applications, decisions
and notices. This recipe keeps no archive of the write-ahead log, so nothing
brings back what came after the last backup.

**Decide first if that is enough.**

- **After a lost server, only a part of this recipe can serve again.** BReg,
  Casework and Messaging can. Coordinator normally starts no new case. See
  [Serve again after a lost server](#serve-again-after-a-lost-server).
- **Never start `registry-compact` on a restored database without
  `--restore-hold`.** It can send again what left after the backup, and
  Coordinator would accept cases that it may already have had. The two exceptions
  are the isolated [restore drill](#restore-drill) and
  [going back](#go-back-after-a-failed-upgrade) before a new release has served.
- A service that cannot live with this needs a continuous copy of the database
  on a second server, tested before going live. See the PostgreSQL
  documentation on
  [continuous archiving](https://www.postgresql.org/docs/17/continuous-archiving.html)
  and [standby servers](https://www.postgresql.org/docs/17/warm-standby.html).
  Such a copy can miss the last moments. Only a synchronous copy misses nothing
  that was confirmed.

**Prepare for a loss, whichever copy you choose.** After the loss it is too late.

- Copy the audit files to a second server all the time, not once a day. Keep
  all key files in a third place. The audit copy helps in one case only: when
  it surely reaches the moment of the loss and shows that nothing happened
  after the backup.
- Write down outside this server which applications came in, each with the
  `applicationId` and the `runId` that the intake gives, and which messages and
  payments went out. Only this shows after a loss which case belongs to whom.
- Agree now on what you do after a loss. Finish open cases by hand, and never
  confirm a complete history that you cannot show.

Nothing stops while the backup runs. All databases are in one PostgreSQL
instance, so one base backup holds every product, Session and the issuer at
the same moment.

**Before the first backup**

- Agree on a time when nobody changes the instance. Do not run `provision`,
  `apply` or a package change while a backup runs.
- Decide for how many days you keep a backup, and write it down. Each one is
  complete and needs about 1 GB plus your data, each day. It still holds the
  people, messages and history that you erased later, so delete it on its end
  date.
- Set `BACKUPS` to an absolute path on this server, for example `/srv/backups`.
- Start a dated list outside this server of each person, client and role you
  remove, each password or key you change, and each erasure you run. A
  restore brings all of them back, and only this list tells you what to repeat.

**1. Run the backup.** Run both blocks of [Use a new shell](#use-a-new-shell)
first. Before an upgrade, set `CHECKPOINT=fast` so that the backup does not wait
for a slow checkpoint.

For a scheduler, write a script that sets `REFERENCE_ENV` and `BACKUPS` and then
holds these three blocks. Run it as the user who installed the recipe, with
access to Docker and `sudo` without a password, and never as root.

The recipe only makes the backup. **It does not send it off this server, delete
an old one or warn you when none was made.** Your script or your own tools do
that.

<!-- online-backup: backup -->
```bash
(
  set -euo pipefail
  umask 077
  backup=$BACKUPS/$PROJECT-$(date -u +%Y%m%dT%H%M%SZ)
  data=$backup.partial/data
  keys=$backup.partial/keys

  # The values and the volumes must belong to one instance. Docker makes a
  # missing volume, empty, and the backup would then hold no keys.
  same_instance
  docker volume inspect "${PROJECT}_postgres-data" "${PROJECT}_issuer-certs" "${PROJECT}_issuer-secrets" >/dev/null

  # Free space: the databases, the files and 4 GB for the images and changes.
  sudo install -d -m 0700 "$BACKUPS"
  databases=$("${compose[@]}" exec -T --user postgres postgres psql --username postgres --tuples-only --no-align \
    --command 'SELECT (sum(pg_database_size(oid)) / 1024)::bigint FROM pg_database')
  files=$(sudo du -skcD "$REFERENCE_CONFIG" "$REFERENCE_ARTIFACTS" "$WORK" "$REFERENCE_CA" | tail -n 1 | cut -f 1)
  free=$(sudo df --output=avail -k "$BACKUPS" | tail -n 1)
  if ((free < databases + files + 4 * 1024 * 1024)); then
    printf 'No backup: only %s KB are free in %s.\n' "$free" "$BACKUPS" >&2
    exit 1
  fi
  sudo install -d -m 0700 "$backup.partial" "$data" "$data/postgres" "$data/audit" "$data/audit-torn" "$keys"

  # The images by their local ID, as a Compose file for the restore.
  services=$("${compose[@]}" --profile setup config --format json | jq -r '.services | to_entries[] | "\(.key) \(.value.image)"')
  while read -r service image; do
    id=$(docker image inspect --format '{{.Id}}' "$image")
    printf '%s %s\n' "$service" "$id"
  done <<<"$services" |
    jq -Rn '{services: ([inputs | split(" ") | {key: .[0], value: {image: .[1]}}] | from_entries)}' |
    sudo tee "$data/images.json" >/dev/null
  postgres=$(sudo jq -er '.services.postgres.image' "$data/images.json")

  # The databases, with the write-ahead log that the copy needs to start.
  "${compose[@]}" exec -T --user postgres postgres pg_basebackup --username=postgres --pgdata=- --format=tar \
    --wal-method=fetch --checkpoint="${CHECKPOINT:-spread}" --max-rate=50M |
    sudo tar -C "$data/postgres" --numeric-owner -xpf -
  sudo chown -R 999:999 "$data/postgres"
  docker run --rm --network none --user 999:999 --volume "$data/postgres:/backup:ro" "$postgres" pg_verifybackup /backup

  # The audit files, only after the databases. Of each journal the active file
  # comes first. For a moment during a rotation it does not exist.
  for product in breg casework coordinator messaging session; do
    to=$data/audit/$product
    sudo install -d -m 0700 -o "$REFERENCE_UID" -g "$REFERENCE_GID" "$to"
    for file in "$REFERENCE_CONFIG/$product"/audit/audit*.jsonl*; do
      printf '%s\n' "${file%%.jsonl*}.jsonl"
    done | sort -u | while read -r journal; do
      sudo cp -p "$journal" "$to/" || { sleep 1 && sudo cp -p "$journal" "$to/"; }
      for file in "$journal".[0-9]* "$journal.seq"; do
        if [[ -e "$file" ]]; then sudo cp -p "$file" "$to/"; fi
      done
      if [[ -e "$journal.torn" ]]; then sudo cp -p "$journal.torn" "$data/audit-torn/$product-${journal##*/}.torn"; fi
    done
  done

  # Configuration, keys, executables and project sources, apart from the data.
  for volume in issuer-certs issuer-secrets; do
    docker run --rm --network none --volume "${PROJECT}_$volume:/from:ro" --volume "$keys:/to" "$postgres" \
      tar -C /from -cpzf "/to/$volume.tgz" .
  done
  sudo tar -C "$REFERENCE_CONFIG" --exclude './relay/*' --exclude './products-relay/*' --exclude './functions/*' \
    --exclude './doors/*/*' --exclude ./breg/audit --exclude ./casework/audit --exclude ./coordinator/audit \
    --exclude ./messaging/audit --exclude ./session/audit \
    --dereference --numeric-owner -cpzf "$keys/reference-config.tgz" .
  sudo tar -C / --dereference --numeric-owner -cpzf "$keys/outside-inputs.tgz" \
    "${REFERENCE_ARTIFACTS#/}" "${REFERENCE_ENV#/}" "${WORK#/}" "${REFERENCE_CA#/}"
  commit=$(git -C "$REPO" rev-parse HEAD)
  git -C "$REPO" diff --binary HEAD | sudo tee "$keys/recipe.diff" >/dev/null
  store=$(docker info --format '{{.ServerVersion}}, {{.Driver}} {{.DriverStatus}}')
  printf 'Recipe commit: %s\nDocker: %s\n' "$commit" "$store" | sudo tee "$keys/server.txt" >/dev/null
  sudo jq -r '[.services[].image] | unique[]' "$data/images.json" | xargs docker image save |
    sudo tee "$data/images.tar" >/dev/null

  # A checksum list for each part. The final name is the last act.
  for part in "$data" "$keys"; do
    sudo bash -c 'set -euo pipefail; cd "$1"; find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS' bash "$part"
  done
  sudo sync -f "$backup.partial"
  sudo mv "$backup.partial" "$backup"
  printf 'Backup complete: %s\n' "$backup"
)
```

Its last line is `Backup complete:` and the path. Your script can read the path
from that line with `sed -n 's/^Backup complete: //p'`. Anything else is not a
backup: raise an alert when the command fails or the line is missing. A folder whose
name ends in `.partial` is left from a backup that failed. Correct the cause,
delete that folder and run the block again.

**2. Send it off this server, encrypted.** `data` alone shows all personal
data: applicants, messages, reviews and password hashes. `keys` also lets a
person act as the instance. So send them to two places with different access.
Set `backup` to the path that the backup printed, `DATA_HOST` and `KEYS_HOST` to
two servers that you reach with `ssh`, and `BACKUP_KEY` to a file with your
public GnuPG key. Nothing is written a second time on this server. The tests of
this recipe run the block with a small folder and without a network.

<!-- online-backup: send -->
```bash
(
  set -euo pipefail
  name=${backup##*/}
  sudo tar -C "$backup" --numeric-owner -cf - data |
    gpg --batch --encrypt --recipient-file "$BACKUP_KEY" | ssh "$DATA_HOST" "umask 077; cat >'$name-data.tar.gpg'"
  sudo tar -C "$backup" --numeric-owner -cf - keys |
    gpg --batch --encrypt --recipient-file "$BACKUP_KEY" | ssh "$KEYS_HOST" "umask 077; cat >'$name-keys.tar.gpg'"
)
```

Check each file where the private key is. This must end without an error:

<!-- online-backup: check-sent -->
```bash
(set -o pipefail; gpg --decrypt "$file" | tar -tf - >/dev/null)
```

Then delete the clear folder on this server. The private key must never be on
this server. Keep it in two places, and make sure that a second person can get
it: without it, every backup is lost.

**3. Prove it.** Run the [restore drill](#restore-drill) before you go live,
after each change to the backup, and on a date that you both know.

### Restore drill

The drill proves that you can read a backup and that an instance starts from it.
**It starts the ordinary Coordinator and Messaging, and both send at once. Run
it only where no outside send can reach a real person, and delete the copy
afterwards.** Step 6 keeps back the notices that waited in the queue at the
backup. Nothing keeps back Coordinator and the hooks of BReg and Casework: they
go on from the time of the backup and can send something a second time.

**Do not touch the live server.** Use a separate one with the same CPU
architecture and the same kind of Docker image store:
`docker info --format '{{.Driver}} {{.DriverStatus}}'` must print the same as
`keys/server.txt` records.

Unpack both parts of the backup into one folder and set `backup` to it. Check
out the recipe at the commit in `keys/server.txt`, and run
`git apply` with `keys/recipe.diff` if that file is not empty. Set `RECIPE`,
`REFERENCE_CONFIG`, `REFERENCE_ARTIFACTS`, `REFERENCE_ENV`, `WORK`,
`REFERENCE_CA`, `REFERENCE_UID` and `REFERENCE_GID` as on the old server. Set
`PROJECT=reviewed-notice-drill`. Then build the `compose` array as in
[First run](#first-run) and add `--file "$WORK/images.json"` as its last file.

**1. Stop every outside send first.** This holds for every restore, also when
you bring back only one product. Give the drill server no route out: no mail
service, no payment service, and no system that the products call. Then read in
the backup where Messaging sends:

<!-- online-backup: sink -->
```bash
sudo tar -xzOf "$backup/keys/reference-config.tgz" ./messaging/runtime/runtime.yaml |
  awk '/^[^ ]/ { show = /^providers:/ } show'
```

The recipe names only its `mail-relay` at `127.0.0.1`, which is a sink. If the
list has a real service, put a sink in its place in that file directly after
step 3.

**2. Check the backup and its certificates.**

<!-- online-backup: check -->
```bash
(
  set -euo pipefail
  for part in data keys; do
    sudo bash -c 'set -euo pipefail; cd "$1"; sha256sum --check --strict --quiet SHA256SUMS' bash "$backup/$part"
  done
  for certificate in app-tls/app.crt issuer-tls/issuer.crt postgres/server.crt trust/https-ca.pem trust/postgres-ca.pem; do
    if ! sudo tar -xzOf "$backup/keys/reference-config.tgz" "./$certificate" |
      openssl x509 -noout -subject -enddate -checkend 86400; then
      printf 'Stop: %s has ended or ends within a day. Use a backup whose certificates are still valid.\n' "$certificate" >&2
      exit 1
    fi
  done
)
```

If a file differs, use another backup. The certificates of this recipe, with
their CA, last 30 days. After that a backup does not start any more, and this
page has no tested way to renew the certificates inside it. So
[renew them](#renew-the-certificates) in the live instance in time, and take a
backup after that.

**3. Put the files, volumes and images back.** The block stops before it writes
anything if `PROJECT` already has a volume or `REFERENCE_CONFIG` is not empty.

<!-- online-backup: put-back -->
```bash
(
  set -euo pipefail
  if [[ " ${compose[*]} " != *" --project-name $PROJECT "* ]]; then
    printf 'Nothing restored: the compose array is not for the project %s.\n' "$PROJECT" >&2
    exit 1
  fi
  volumes=$(docker volume ls --quiet)
  if grep -q "^${PROJECT}_" <<<"$volumes"; then
    printf 'Nothing restored: the project %s already has volumes. Set another PROJECT.\n' "$PROJECT" >&2
    exit 1
  fi
  if [[ -e "$REFERENCE_CONFIG" && -n "$(sudo ls -A "$REFERENCE_CONFIG")" ]]; then
    printf 'Nothing restored: %s is not empty. Move it aside.\n' "$REFERENCE_CONFIG" >&2
    exit 1
  fi
  sudo cat "$backup/data/images.tar" | docker image load --quiet
  sudo jq -r '[.services[].image] | unique[]' "$backup/data/images.json" | xargs docker image inspect --format '{{.Id}}'
  for dir in "${REFERENCE_ARTIFACTS%/*}" "${REFERENCE_ENV%/*}" "${WORK%/*}" "${REFERENCE_CA%/*}" "$REFERENCE_CONFIG"; do
    [[ -d "$dir" ]] || sudo install -d -m 0700 -o "$REFERENCE_UID" -g "$REFERENCE_GID" "$dir"
  done
  sudo tar -C / --numeric-owner -xpzf "$backup/keys/outside-inputs.tgz"
  sudo tar -C "$REFERENCE_CONFIG" --numeric-owner -xpzf "$backup/keys/reference-config.tgz"
  for product in breg casework coordinator messaging session; do
    sudo cp -a "$backup/data/audit/$product" "$REFERENCE_CONFIG/$product/audit"
  done
  sudo install -m 0600 -o "$REFERENCE_UID" -g "$REFERENCE_GID" "$backup/data/images.json" "$WORK/images.json"

  "${compose[@]}" create --pull never
  postgres=$(jq -er '.services.postgres.image' "$WORK/images.json")
  docker run --rm --network none --volume "$backup/data/postgres:/from:ro" --volume "${PROJECT}_postgres-data:/to" \
    "$postgres" bash -c "cp -a /from/. /to/ && echo \"restore_command = '/bin/false'\" >>/to/postgresql.auto.conf &&
      install -o postgres -g postgres -m 0600 /dev/null /to/recovery.signal"
  for volume in issuer-certs issuer-secrets; do
    docker run --rm --network none --volume "$backup/keys:/from:ro" --volume "${PROJECT}_$volume:/to" "$postgres" \
      tar -C /to -xpzf "/from/$volume.tgz"
  done
)
```

The empty file `recovery.signal` gives the restored database a new timeline, so
that Coordinator can see that it was restored. PostgreSQL deletes the file at
the first start. A snapshot of the machine or a copied disk is never noticed, so
step 1 stays the first step.

PostgreSQL also needs `max_connections` at least as high as on the original. It
comes from [compose.yaml](../compose.yaml) at the recipe commit of the backup.
With a lower value it stops with `recovery aborted because of insufficient
parameter settings`. The line `the database system is starting up` is harmless.
It only means that a program connected before PostgreSQL was ready.

If an image is not found, the Docker image store differs from the old server.

**4. Start PostgreSQL alone and adopt the BReg copy.** The guide explains
[why a physical copy needs this](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#after-a-physical-restore).
The flag says that the original can no longer act on this data. In a drill it is
right only because this copy cannot reach production.

<!-- online-backup: adopt -->
```bash
"${compose[@]}" up --detach --wait --pull never postgres
"${compose[@]}" run -T --rm breg-admin --format json instance-claim adopt \
  --runtime-config /run/breg/runtime.yaml --acknowledge-original-retired
```

If your project uses [Record timers](../../../../docs/site/src/content/docs/configure/breg-record-timers.mdx),
BReg holds them after the adoption until you run `bregctl timer resume`.

**5. Take away again what came back.** The copy knows only the time of the
backup. A person whom you removed later can sign in and decide again, and an
old password works again. Take your dated list and repeat each removal, each
changed key or password and each erasure.
[Repeat what the backup undid](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#repeat-what-the-backup-undid)
has the BReg erasures. The gateway stays closed until step 7. Do the work that
needs a running product after step 6, and the work that needs a sign-in, such as
the staff of a queue, after step 7. After a real loss,
[Serve again](#serve-again-after-a-lost-server) does both before anybody else
reaches the server. This ends every old sign-in:

<!-- online-backup: sign-out -->
```bash
openssl rand 32 >"$REFERENCE_CONFIG/session/secrets/sealing-key"
```

**6. Mark what may have left, then start.** A notice that waited in the queue at
the backup may have left the old server later. The copy cannot show this, and
Messaging sends the queue as soon as it starts. So mark these notices before
anything starts. This needs `messagingctl` from v0.63.0 or later. Look first:

<!-- online-backup: park-check -->
```bash
"${compose[@]}" run -T --rm messaging-admin messages park-restored --runtime-config /run/messaging/runtime.yaml \
  --accepted-before "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

The last line of the result, `messages left as they are`, must end with 0. If
it does not, the clock of this server is behind. Correct the clock first. Then
mark them:

<!-- online-backup: park -->
```bash
"${compose[@]}" run -T --rm messaging-admin messages park-restored --runtime-config /run/messaging/runtime.yaml \
  --accepted-before "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --apply
```

Now list every notice that needs a decision:

<!-- online-backup: unknown -->
```bash
"${compose[@]}" run -T --rm messaging-admin messages list --runtime-config /run/messaging/runtime.yaml --status unknown --limit 500
```

Look for each one in the log of the mail service that the old server used, from
the time after `accepted` on. Set `message` to the identifier at the start of
the line. If the mail service took the notice, it does not leave again:

<!-- online-backup: settle-sent -->
```bash
"${compose[@]}" run -T --rm messaging-admin messages settle --runtime-config /run/messaging/runtime.yaml --outcome sent --apply "$message"
```

If the mail service never had it, Messaging sends it at the next start:

<!-- online-backup: settle-not-sent -->
```bash
"${compose[@]}" run -T --rm messaging-admin messages settle --runtime-config /run/messaging/runtime.yaml --outcome not-sent --apply "$message"
```

If you cannot find out, choose between a second notice and a missing one. List
again until the answer is `no messages`.
[Mark messages that may have left](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#mark-messages-that-may-have-left)
explains cancelled and scheduled messages.

This covers Messaging only. Go on only if step 1 is done, because the other
products still send on their own. Then start everything except the gateway:

<!-- online-backup: start -->
```bash
"${compose[@]}" up --detach --wait --wait-timeout 120 --pull never --no-build --scale gateway=0
"${compose[@]}" logs compact
```

The log has one `serving` line for each product. The sink gets the notices that
you settled as `not-sent` and those that Coordinator asks for now. Each of them
would have reached a real person.

**7. Open the gateway and finish.**

<!-- online-backup: open -->
```bash
"${compose[@]}" up --detach --wait --wait-timeout 120 --pull never --no-build
```

Sign in, read an application from before the backup and file a new one. Write
down how long the drill took and what was missing. Then remove the copy, by its
name and not with the `compose` array:

```bash
docker compose --project-name reviewed-notice-drill --profile setup down --volumes --remove-orphans
```

Delete the unpacked `$backup` folder, `REFERENCE_CONFIG`, `REFERENCE_ENV`,
`WORK`, `REFERENCE_CA` and `REFERENCE_ARTIFACTS` on the drill server, or wipe
the server. They hold every secret of the live instance.

### Serve again after a lost server

The guide has [the path in stages](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#start-again-in-stages)
and the reason for each step. This section has the commands of this recipe.

**It needs the shared process of v0.63.0 or later, and a backup from it.** Nothing
else can hold back what the products send. The tests of this recipe do not cover
the other two cases after a lost server:

- **Separate containers.** Do steps 2 to 5 of the [restore drill](#restore-drill)
  without the overlay in the array. A stopped backup has
  [its own block](#back-up-and-restore-the-instance): leave out its last line, which
  starts everything. Then follow the guide's way for products on their own servers:
  keep each one stopped until its checks are done, and start Messaging last.
- **A backup from v0.62.0.** This page has no complete commands for it on a new
  server, so take a new backup right after the upgrade, as its last step says. If
  you have only the old one, close the server in both directions first, as in step 1
  below and in step 1 of the drill. Its products send as soon as they start. Before
  you open anything:
  mark and settle the notices with the newer `messagingctl`, take away again what
  came back (step 5 of the drill), and cancel each case and each queued notice
  whose notice had already left.

| Part | After the loss |
| --- | --- |
| BReg, Casework, Messaging | They serve again from the time of the backup. `registry-compact` holds back what they send until you have checked it. |
| Coordinator | It starts held too. Its hold is in its database, so no step below ends it. Only a person releases it, with [`operate`](#operate-the-instance) and [its restore steps](../../../../docs/site/src/content/docs/operate/coordinator.mdx#back-up-and-restore). |

**Normally Coordinator takes no new case after such a loss.** For that you must
show every case that it had accepted, and this backup ends before the loss. Its
open cases go on only if you can show everything that it had sent. Without that,
people can still file and read applications and decide the reviews that waited
in the backup. Nothing asks for a review of a new application, and no decision
leads to a notice. Do that work by hand. `/ready` of Coordinator stays at `503`.

1. Close everything that leads people to this server, such as your proxy or a
   firewall rule. The gateway itself listens only on `127.0.0.1`.
2. Do steps 1 to 5 of the [restore drill](#restore-drill) on the new server, with
   your own `PROJECT`. Put no sink in place of your real mail service. The hold
   keeps the notices back instead. Adopt the copy only when the old server can
   never come back.

   Step 3 of the drill also brings back the old `REFERENCE_ENV`. If your
   `PROJECT` has another name now, change its line in that file. In each new
   shell, run the first block of [Use a new shell](#use-a-new-shell).
3. Mark and settle the notices as in step 6 of the drill. Stop before its last
   block, which starts everything. Then
   [check the certificates](#renew-the-certificates), because the next steps can
   take days. If it says `Renew now`, renew right after step 4 and never before:
   the renewal starts all products.
4. Start with everything held and the gateway closed. The block writes the hold
   into `REFERENCE_ENV`. From then on every start holds the same, in each shell,
   in your start script and when you renew the certificates. Never put an older
   copy of `REFERENCE_ENV` in its place, because that ends the hold. A backup that
   you take now has the line too, so its copy also starts held:

   <!-- online-backup: hold-all -->
   ```bash
   (
     set -euo pipefail
     umask 077
     { grep -v '^REFERENCE_RESTORE_HOLD=' "$REFERENCE_ENV"; echo 'REFERENCE_RESTORE_HOLD=all'; } >"$REFERENCE_ENV.new"
     "${compose[@]}" --env-file "$REFERENCE_ENV.new" config --format json |
       jq -e '.services.compact.command | arrays | index(["--restore-hold", "all"])' >/dev/null ||
       { printf 'Nothing changed or started: this shell would not hold all. %s %s\n' \
         'Run the first block of "Use a new shell" and try again.' \
         'If that does not help, the recipe of this backup has no hold, or it runs separate containers.' >&2; exit 1; }
     mv "$REFERENCE_ENV.new" "$REFERENCE_ENV"
     "${compose[@]}" up --detach --wait --wait-timeout 120 --pull never --no-build --scale gateway=0
     "${compose[@]}" logs compact
   )
   ```

   After a few seconds the log says `HELD AFTER A RESTORE` and names `breg`,
   `casework`, `coordinator` and `messaging`. If it does not yet, look again with
   `"${compose[@]}" logs compact`.
5. Open the gateway for this server alone, and first take away again whom you
   removed after the backup. To change the staff of a queue, sign in as its
   administrator from this server. Nobody else reaches the gateway while step 1
   holds:

   <!-- online-backup: hold-open -->
   ```bash
   "${compose[@]}" up --detach --wait --wait-timeout 120 --pull never --no-build --no-deps gateway
   ```

   Then do the rest of
   [stage 1](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#stage-1-everything-is-held).
6. Give the server its route to the systems that BReg and Casework call. Hold only
   Messaging:

   <!-- online-backup: hold-messaging -->
   ```bash
   (
     set -euo pipefail
     umask 077
     { grep -v '^REFERENCE_RESTORE_HOLD=' "$REFERENCE_ENV"; echo 'REFERENCE_RESTORE_HOLD=messaging'; } >"$REFERENCE_ENV.new"
     "${compose[@]}" --env-file "$REFERENCE_ENV.new" config --format json |
       jq -e '.services.compact.command | arrays | index(["--restore-hold", "messaging"])' >/dev/null ||
       { printf 'Nothing changed or started: this shell would not hold messaging. %s %s\n' \
         'Run the first block of "Use a new shell" and try again.' \
         'If that does not help, the recipe of this backup has no hold, or it runs separate containers.' >&2; exit 1; }
     mv "$REFERENCE_ENV.new" "$REFERENCE_ENV"
     "${compose[@]}" up --detach --wait --wait-timeout 120 --pull never --no-build --scale gateway=0
     "${compose[@]}" logs compact
   )
   ```

   Now `HELD AFTER A RESTORE` names `messaging` alone.

   Before you repeat a case of Coordinator, find out whether its notice had left
   before the loss. Neither Coordinator nor Messaging shows the applicant. Your own
   record of the intake gives the `applicationId` of the `runId`, the application in
   BReg gives the `email`, and the log of the old mail service shows what went there.

   - It had not left: repeat the case with `retry-same`.
   - It had left: end the case. This sends no notice, and withdraws a review that is
     still open:
     `operate cancel --run ID --reason-code settled-out-of-band --operator-reference TICKET`.
   - You cannot find out, for example without the record: end the case too. Nobody can
     take back a second notice. Then finish the applications in BReg by hand,
     because one of them may have had no notice.

   If you did step 5 of
   [Coordinator's page](../../../../docs/site/src/content/docs/operate/coordinator.mdx#back-up-and-restore)
   in stage 1, do its steps 6 to 8 now. What Coordinator asks for then waits in
   Messaging.

   Look at the queue, and once more right before step 7:

   <!-- online-backup: queued -->
   ```bash
   "${compose[@]}" run -T --rm messaging-admin messages list --runtime-config /run/messaging/runtime.yaml --status queued --limit 500
   ```

   [Stage 2](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#stage-2-only-messages-are-held)
   says why. Cancel each notice that must not leave. Set `message` to the
   identifier at the start of its line:

   <!-- online-backup: cancel -->
   ```bash
   "${compose[@]}" run -T --rm messaging-admin messages cancel --runtime-config /run/messaging/runtime.yaml --apply "$message"
   ```

7. Give the server its route to the mail service, and end the hold. Messaging
   sends what is queued:

   <!-- online-backup: release -->
   ```bash
   (
     set -euo pipefail
     umask 077
     grep -v '^REFERENCE_RESTORE_HOLD=' "$REFERENCE_ENV" >"$REFERENCE_ENV.new"
     mv "$REFERENCE_ENV.new" "$REFERENCE_ENV"
     "${compose[@]}" config --format json | jq -e '.services.compact.command | arrays | index("--restore-hold") == null' >/dev/null ||
       { printf 'Nothing started: this shell still holds. Run the first block of "Use a new shell" and repeat this block.\n' >&2; exit 1; }
     "${compose[@]}" up --detach --wait --wait-timeout 120 --pull never --no-build
   )
   ```

   As long as the hold of Coordinator stands, each start warns about it in the
   log.
8. Check that no start option holds a product any more, in the file and in the
   running process:

   <!-- online-backup: hold-ended -->
   ```bash
   (
     set -euo pipefail
     container=$("${compose[@]}" ps --quiet compact)
     if grep '^REFERENCE_RESTORE_HOLD=' "$REFERENCE_ENV" ||
       ! docker container inspect --format '{{json .Config.Cmd}}' "$container" | jq -e 'index("--restore-hold") == null' >/dev/null; then
       printf 'A product is still held, or the shared process does not run. Repeat step 7.\n' >&2
       exit 1
     fi
     printf 'The hold has ended.\n'
   )
   ```

   Then undo step 1, so that people reach the server again.
9. Take a [backup](#back-up-without-a-stop), and set up both daily jobs on this
   server: the backup and the [check of the certificates](#renew-the-certificates).

The test of this recipe runs these commands on a restored copy:

- While everything is held, a waiting notice, a waiting review result and the open
  cases of Coordinator stay where they are. The administrator can take a reviewer
  out of the queue.
- With only Messaging held, Coordinator takes the result and does nothing with it.
  It refuses a new case. After a person released it and repeated the open cases,
  the decided one goes on, and its notice waits in Messaging. A case that the
  person ended asks for no notice. A renewal of the certificates keeps the hold.
- After step 7 each waiting notice leaves once. A notice that had left before the
  restore, or that a person cancelled, does not leave.

It does not cover hooks of BReg, because this recipe has none, a gap in the
history of Coordinator, a restore on another server, or the other work that you
repeat by hand.

### What the backup holds

| State | Where it comes from | In the backup | Without it |
| --- | --- | --- | --- |
| Applications register, reviews, workflow runs, message queue | Databases `applications`, `review_casework`, `review_coordinator`, `notice_messaging` | `data/postgres` | The work is lost |
| Accounts, clients and grants of the issuer | Four databases `thunderid_*` | `data/postgres` | Nobody can sign in |
| Sign-ins | Database `session` | `data/postgres` | People sign in again |
| Database roles and passwords | PostgreSQL | `data/postgres` | No product can connect |
| Audit journals of the products, Session and the administration tools | `<product>/audit/` | `data/audit` | No proof of who asked for what |
| Every container image, with `registry-compact` | Docker | `data/images.tar`, `data/images.json` | A new server cannot start the recipe |
| Signing and encryption keys of the issuer | Volumes `issuer-certs`, `issuer-secrets` | `keys/` | Tokens stop working |
| Packages, settings, secrets, state keys, certificates, serving copies | `REFERENCE_CONFIG` | `keys/reference-config.tgz` | The products do not start, and stored run state cannot be read |
| Executables, environment file, project sources, CA key | `REFERENCE_ARTIFACTS`, `REFERENCE_ENV`, `WORK`, `REFERENCE_CA` | `keys/outside-inputs.tgz` | You need the exact release again, and new certificates need a new CA |
| Recipe commit, local changes to its files, Docker version | `REPO`, Docker | `keys/server.txt`, `keys/recipe.diff`. Not a file that you added | You must guess the matching recipe |

What to know about the copy:

- **The audit runs past the databases.** A product writes the entry for a
  request before it does the work, and the backup copies the audit files after
  the databases. So each change in the copy has its request entry. A few
  requests have no result in the copy, and some entries are in two files after
  a rotation. Remove doubles by `eventId`. This holds for the retention period
  of the journal, because older files are deleted.
- **A half-written last line is normal.** The product moves it to a `.torn`
  file at its next start.
- **A backup that falls behind fails.** PostgreSQL keeps 1 GB of its log for
  the backup (`wal_keep_size` in [compose.yaml](../compose.yaml)). If the
  service writes more than that during the copy, `pg_basebackup` ends with an
  error and the service goes on. Raise the value or choose a quieter time.
- **Damaged pages.** An instance that you create with this recipe has data
  checksums, so `pg_basebackup` finds a damaged page. An older instance has
  none, and its backup copies the damage without a warning.
  [`pg_checksums`](https://www.postgresql.org/docs/17/app-pgchecksums.html)
  can add them while PostgreSQL is stopped.

### Upgrade

All four products stop during an upgrade. Read each product's release notes
first, and try the upgrade on a restored copy of your instance.
[The rehearsal](#rehearse-the-upgrade) runs these steps on a small instance of
this example. It does not know your data or your changes.

**Before an upgrade from v0.62.0, every open case has to end.** The Coordinator
of this release starts with an empty database, so an open case would never
continue. A review can wait 14 days, so begin early: step 1 shows how many cases
are open, and new ones should not start. In a later release Coordinator may keep
its database. Then the check in step 1 prints a plan, and open cases continue.

1. If the instance was installed with v0.62.0 or earlier, `REFERENCE_ENV` lacks
   four lines. Set `REFERENCE_ENV`, and set `PROJECT`, `REPO`, `WORK` and
   `REFERENCE_CA` to the values of the running instance. `docker compose ls` shows
   its project and, with the paths of the Compose files, its checkout. Then add
   the lines. You can repeat this block, and it changes no line that is there:

   <!-- upgrade: env-lines -->
   ```bash
   for name in PROJECT REPO WORK REFERENCE_CA; do
     grep -q "^$name=." "$REFERENCE_ENV" || printf '%s=%s\n' "$name" "${!name:?Set it first}" >>"$REFERENCE_ENV"
   done
   ```

   Run the blocks of [Use a new shell](#use-a-new-shell) and the block of `tool`.
   They still use the running release.

   Verify the new release's executables and get the new image as above. Set these,
   all as absolute paths:

   | Variable | Value |
   | --- | --- |
   | `NEW_REPO` | The source checkout of the new release |
   | `NEW_ARTIFACTS` | The directory of the new executables |
   | `NEW_SESSION_DIGEST` | The new `registry-session` image digest. For a locally built executable, the 64 zeros as before |
   | `NEW_COMPACT_IMAGE` | The ID of the new image |
   | `NEW_WORK` | A folder that does not exist yet. It takes the place of `WORK` |

   Set `OPERATOR_REFERENCE` to the number of your change or ticket, without
   spaces, for example `OPS-1042`. BReg writes a keyed hash of it into its audit
   journal.

   Install the YAML module in the new checkout too:

   ```bash
   npm --prefix "$NEW_REPO/clients/typescript" ci --ignore-scripts --no-audit --no-fund
   ```

   With the block of `operate` from [Operate the instance](#operate-the-instance),
   which needs `NEW_REPO` here, look at the cases:

   <!-- upgrade: open-cases -->
   ```bash
   operate counts --format json |
     jq '{openCases: ([.groups[].count] | add // 0), officeWork: ([.officeWork[].count] | add // 0), unconfirmedMessages: .runsWithUnconfirmedReminder}'
   operate list --current --limit 100 --format json | jq -r '.runs[] | "\(.runId) \(.state) \(.step)"'
   ```

   The schema test needs an empty test database, and it still holds the last
   run. With it, `bregctl test` answers `schema-test database is not clean`.
   Drop it. The next block creates it again. This is not the live database,
   which is `applications`. It is on the same PostgreSQL server, and the next
   block uses the administrator credential of that server. That is fine for a
   person who follows this page. A pipeline builds the package on a separate
   PostgreSQL server of the same major version, which it deletes afterwards,
   because a role belongs to the whole server:

   <!-- upgrade: schema-test -->
   ```bash
   "${compose[@]}" exec -T --user postgres postgres psql --username postgres \
     --command 'DROP DATABASE IF EXISTS applications_schema_test'
   ```

   Build the four packages. These are the commands of steps 3, 5 and 6 with the
   new executables. They write to `NEW_WORK` and not to the running instance.
   The BReg package is built against the active one, as
   [Upgrade the release](../README.md#upgrade-the-release) describes.

   The block builds from the projects of the running instance, which
   `compact/workspace` in `REFERENCE_CONFIG` holds with your own changes. So
   the upgrade changes the programs and not your service. Change the service at
   another time. If the release notes ask for a change to a project, or you want
   a change that the new example has, make it as a separate, reviewed step.

   The test tokens of the installation ended 30 minutes after it, so the block
   writes new ones. With old ones, `bregctl test` answers
   `the fixture credential failed token verification`. The block replaces the
   tokens and their key set in `breg/rehearsal`. Only the schema test reads them,
   no running product. Before you repeat this block, drop the test database again
   and move `NEW_WORK` aside.

   BReg requires `listener.tlsTermination` in its runtime file from v0.63.0 on,
   and v0.62.0 refuses it. So the block writes copies of the two BReg runtime
   files with that line into `NEW_WORK`. The new `bregctl` reads the copies, and
   the running release keeps its own files. Step 4 adds the line to the file of
   the instance. A file that has the line keeps its value:

   <!-- upgrade: build -->
   ```bash
   (
     set -euo pipefail
     mkdir -m 0700 "$NEW_WORK"
     mkdir "$NEW_WORK/projects" "$NEW_WORK/rehearsal"
     REPO=$NEW_REPO WORK=$NEW_WORK
     running="$REFERENCE_CONFIG/compact/workspace"
     cp -R "$running/reviewed-notice-service"/{service.yaml,breg,casework,messaging} \
       "$running/reviewed-notice" "$WORK/projects/"
     node "$REPO/deploy/examples/business-registration/schema-test-credentials.mjs" \
       "$REFERENCE_CONFIG/breg/rehearsal" "$YAML_MODULE" "$WORK/projects/breg"
     node "$REPO/deploy/examples/business-registration/state-tls-termination.mjs" "$YAML_MODULE" \
       "$REFERENCE_CONFIG/breg/admin/runtime.yaml" "$WORK/breg-runtime.yaml"
     node "$REPO/deploy/examples/business-registration/state-tls-termination.mjs" "$YAML_MODULE" \
       "$REFERENCE_CONFIG/breg/rehearsal/runtime.yaml" "$WORK/breg-rehearsal-runtime.yaml"
     rehearse=("${run[@]}" --volume "$NEW_ARTIFACTS/bregctl:/opt/native/bregctl:ro"
       --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro"
       --volume "$WORK/breg-rehearsal-runtime.yaml:/run/breg/runtime.yaml:ro"
       --volume "$REFERENCE_CONFIG/breg/admin/package:/run/active:ro"
       --volume "$WORK/rehearsal:/run/rehearsal" --volume "$WORK/projects/breg:/run/project:ro" breg-admin)
     "${rehearse[@]}" provision /run/project --posture production --runtime-config /run/breg/runtime.yaml \
       --admin-url-file /run/breg/secrets/admin-database-url
     "${rehearse[@]}" test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
       --credentials /run/breg/credentials.yaml --baseline-package /run/active --output /run/rehearsal/receipt.json
     "${rehearse[@]}" package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
       --baseline-package /run/active --output /run/rehearsal/build --format json >"$WORK/breg-package.json"

     # Only `tool` uses the new executables from here on. `run` stays with the old ones.
     REFERENCE_ARTIFACTS=$NEW_ARTIFACTS
     tool /opt/native/messagingctl package "$WORK/projects/messaging" --output "$WORK/messaging-package"
     tool /opt/native/caseworkctl package "$WORK/projects/casework" --posture production --output "$WORK/casework-package"
     tool /opt/native/caseworkctl check "$WORK/projects/casework" --format json >"$WORK/casework-check.json"
     node "$REPO/deploy/examples/business-registration/reviewed-notice/bind-review-policy.mjs" \
       "$WORK/casework-check.json" "$WORK/projects/reviewed-notice"
     tool /opt/native/coordinatorctl --format json package "$WORK/projects/reviewed-notice" \
       --output "$WORK/coordinator-package" >"$WORK/coordinator-package.json"
   )
   ```

   Ask the new Coordinator if it can use its database. This changes nothing:

   <!-- upgrade: coordinator-check -->
   ```bash
   "${run[@]}" --volume "$NEW_ARTIFACTS/coordinatorctl:/opt/native/coordinatorctl:ro" \
     coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml plan
   ```

   If it prints a plan, set `NEW_COORDINATOR_NAMESPACE` to an empty value. Open
   cases continue after the upgrade. If it refuses with
   `Another version created this namespace`, open cases do not continue. Set
   `NEW_COORDINATOR_NAMESPACE` to a name that the database does not use yet, for
   example `coordinator_review_2`, and do this while the old Coordinator runs. The
   guide has [the reasons and the special cases](https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#upgrade-coordinator-to-v0630):

   1. Stop your intake backend, or whatever else starts cases.
   2. Let the reviewers decide each open case. A case in `attention` needs
      [a recovery](https://docs.registrystack.org/operate/coordinator/#recover-a-run).
      Run the block with the numbers again until `openCases` is 0.
   3. Close the work that ended cases leave. `operate list --office review` shows
      it. When the office has done it, record its ticket:
      `operate resolve-follow-up --run ID --operator-reference TICKET`. For an
      unconfirmed message, `operate list --unknown-reminders` names the case, and
      [the guide](https://docs.registrystack.org/operate/coordinator/#messages-about-a-correction)
      says how to settle it. In `operate doctor`, each number under
      `dependentRuns` must be 0. Write down every case that you cannot close.
   4. Erase what the ended cases hold. After the switch nothing erases data in the
      old database. First look, which changes nothing:

      <!-- upgrade: retain-check -->
      ```bash
      before=$(date -u +%Y-%m-%dT%H:%M:%SZ)
      operate retain --before "$before" --limit 100
      ```

      Then erase, 100 cases at a time, and look again. It must find none:

      <!-- upgrade: retain -->
      ```bash
      while erased=$(operate retain --before "$before" --limit 100 --apply --format json | jq -er .erased) && ((erased > 0)); do
        printf 'Erased: %s\n' "$erased"
      done
      operate retain --before "$before" --limit 100
      ```

      It leaves out the cases that you could not close. Set a date on which you
      delete the old namespace.
2. Ask the new `bregctl` if a person has to decide about the BReg package, while
   the old release still serves. The other three products have no such question:
   you read their plans in step 6. The block changes nothing, and it does not use
   the administrator credential. BReg can try the package in the live database
   and take it back. Requests to BReg wait during that time, for 15 seconds at
   most, and some can get `503`. So choose a quiet time, and not the time of a
   backup:

   <!-- upgrade: breg-check -->
   ```bash
   "${run[@]}" --volume "$NEW_ARTIFACTS/bregctl:/opt/native/bregctl:ro" \
     --volume "$NEW_WORK/breg-runtime.yaml:/run/breg/runtime.yaml:ro" \
     --volume "$NEW_WORK/rehearsal/build/package:/run/successor:ro" \
     breg-admin plan --posture production --runtime-config /run/breg/runtime.yaml --package /run/successor
   ```

   Look for `applies unattended` in the answer:

   - **`yes`:** Nobody has to compare the packages: your service is unchanged,
     apart from what the new release adds to BReg itself. This is no decision about
     the new release. Read its release notes for that. Then go on with step 3.
   - **`no`:** A person has to decide. Under `needs a person because` is every
     reason with its code, and
     [the guide explains the codes](https://docs.registrystack.org/operate/breg-changes/#decide-whether-a-plan-applies-unattended).
     The old release still serves, so take the time now. If the reasons are what
     you expect, for example from the release notes, go on. Step 6 has the command
     for this case. If not, stop here and find out what changed.
     The code `breg.unattended.trial-not-finished` is no reason to decide: BReg
     could not finish its look, for example because a backup runs. Ask again at a
     quiet time.
     With the code `breg.unattended.open-hook-answers-refused`, first let the open
     events of your own `url` hooks end. The hook can answer such an event with a
     change, and BReg refuses the answer after the upgrade. Wait until
     `bregctl hook list` shows no pending or leased event of the hook, and ask
     again. A dead letter does not count and does not end by itself, so first
     replay the ones that matter.
   - **An error instead of a plan:** Do what the message says, and ask again. With
     the code `apply.database.prerequisite-missing`, a PostgreSQL role is missing.
     BReg runs each access profile under its own roles, and an unchanged service
     has them already. So first find out why one is missing. Then a person who may
     use the administrator credential creates it with the next block.

   Only for a missing role, and only after that decision:

   <!-- upgrade: roles -->
   ```bash
   "${run[@]}" --volume "$NEW_ARTIFACTS/bregctl:/opt/native/bregctl:ro" \
     --volume "$NEW_WORK/breg-runtime.yaml:/run/breg/runtime.yaml:ro" \
     --volume "$NEW_WORK/rehearsal/build/package:/run/breg/package:ro" \
     breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
     --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package
   ```

   If it prints `DROP ROLE` statements, keep them for step 8.
3. Stop the gateway and the products. PostgreSQL keeps running. The host may
   need up to 90 seconds to finish work in progress.

   <!-- upgrade: stop -->
   ```bash
   "${compose[@]}" stop gateway compact
   ```

   Run the block of step 2 that asks BReg once more, because work went on until
   the stop. If the answer now has the code
   `breg.unattended.open-hook-answers-refused`, the events cannot end while BReg is
   stopped. Start the old release again with
   `"${compose[@]}" up --detach --wait --wait-timeout 120`, let the events end, and
   repeat this step. Or a person decides that the change can be made by hand later.

   Now make a backup, still with the shell values and the checkout of the running
   release, because the backup records both.

   - **If `pg_hba.conf` of the running recipe has no `local replication` line**,
     as in v0.62.0 and earlier, take the
     [backup of a stopped instance](#back-up-and-restore-the-instance). Do not
     start the instance again. Start only `postgres` for the dumps:
     `"${compose[@]}" up --detach --wait postgres`. That backup does not hold
     `WORK`, so keep that folder.
   - Otherwise run [the backup](#back-up-without-a-stop) with `CHECKPOINT=fast`,
     until `Backup complete:` appears.

   Then dump the database of each product. The backup brings the whole instance back at
   one moment. A dump can bring back one product alone.

   <!-- online-backup: dump -->
   ```bash
   dumps=$BACKUPS/$PROJECT-dumps-$(date -u +%Y%m%dT%H%M%SZ)
   sudo install -d -m 0700 "$dumps"
   for database in applications review_casework review_coordinator notice_messaging; do
     (
       set -euo pipefail
       "${compose[@]}" exec -T --user postgres postgres pg_dump --username postgres --format=custom "$database" |
         sudo tee "$dumps/$database.dump" >/dev/null
       printf 'Dump complete: %s\n' "$dumps/$database.dump"
     )
   done
   sudo bash -c 'cd "$1" && sha256sum -- *.dump >SHA256SUMS' bash "$dumps"
   ```

   Expect four lines `Dump complete:`. The dumps show all personal data. Encrypt
   and send them like the backup, and delete them on the same end date. The
   products were stopped before this backup, so it misses no work.
4. Switch the environment file to the new release. The block keeps the old one as
   `REFERENCE_ENV.before-upgrade`, for the way back:

   <!-- upgrade: switch -->
   ```bash
   (
     set -euo pipefail
     umask 077
     same_instance
     if [[ "$WORK" == "$NEW_WORK" ]]; then
       printf 'Nothing changed: %s already names the new release.\n' "$REFERENCE_ENV" >&2
       exit 1
     fi
     cp -p "$REFERENCE_ENV" "$REFERENCE_ENV.before-upgrade"
     sed -e "s|^REPO=.*|REPO=$NEW_REPO|" -e "s|^WORK=.*|WORK=$NEW_WORK|" \
       -e "s|^REFERENCE_ARTIFACTS=.*|REFERENCE_ARTIFACTS=$NEW_ARTIFACTS|" \
       -e "s|^REFERENCE_SESSION_DIGEST=.*|REFERENCE_SESSION_DIGEST=$NEW_SESSION_DIGEST|" \
       -e "s|^REFERENCE_COMPACT_IMAGE=.*|REFERENCE_COMPACT_IMAGE=$NEW_COMPACT_IMAGE|" \
       "$REFERENCE_ENV.before-upgrade" >"$REFERENCE_ENV.new"
     mv "$REFERENCE_ENV.new" "$REFERENCE_ENV"
   )
   ```

   Run the blocks of [Use a new shell](#use-a-new-shell) again. The shell and the
   arrays now use the new release.

   Then put the new packages in place. For Casework, Coordinator and Messaging,
   this moves the old package aside. For BReg, `breg/admin/package` stays as it
   is, because `bregctl` compares it with the active package. The new one goes
   beside it, as `successor`. Run this as the operator and not as root. It also
   adds `listener.tlsTermination` to the BReg runtime file, if it lacks it, and
   sets the new workflow digest and, if you chose one, the new namespace:

   <!-- upgrade: packages -->
   ```bash
   (
     set -euo pipefail
     if [[ -e "$REFERENCE_CONFIG/breg/admin/successor" ]]; then
       printf 'Nothing changed: breg/admin/successor already exists. Move it aside.\n' >&2
       exit 1
     fi
     stamp=$(date -u +%Y%m%dT%H%M%SZ)
     for product in casework coordinator messaging; do
       mv "$REFERENCE_CONFIG/$product/admin/package" "$REFERENCE_CONFIG/$product/admin/package-$stamp"
       cp -R "$WORK/$product-package" "$REFERENCE_CONFIG/$product/admin/package"
     done
     cp -R "$WORK/rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/successor"
     node "$RECIPE/state-tls-termination.mjs" "$YAML_MODULE" \
       "$REFERENCE_CONFIG/breg/admin/runtime.yaml" "$REFERENCE_CONFIG/breg/admin/runtime.yaml"
     coordinator_digest=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$WORK/coordinator-package.json")
     node --input-type=module - "$YAML_MODULE" "$REFERENCE_CONFIG/coordinator/admin/runtime.yaml" \
       "$coordinator_digest" "$NEW_COORDINATOR_NAMESPACE" <<'JS'
   import { readFileSync, writeFileSync } from 'node:fs'
   import { pathToFileURL } from 'node:url'
   const [yaml, path, digest, namespace] = process.argv.slice(2)
   const { parse, stringify } = await import(pathToFileURL(yaml))
   const runtime = parse(readFileSync(path, 'utf8'))
   runtime.deployment.workflows['reviewed-notice'].package.expectedDigest = digest
   if (namespace) runtime.namespace = namespace
   writeFileSync(path, stringify(runtime))
   JS
   )
   ```
5. If the new recipe names another digest for the `postgres` image,
   [check the text sorting](../README.md#check-the-text-sorting-after-a-new-postgresql-image)
   before a product uses the database.
6. Plan every change and read the plans. Then apply them. `apply` uses the
   migration role, which only the administration containers can read.

   <!-- upgrade: plan -->
   ```bash
   "${run[@]}" casework-admin plan --posture production --runtime-config /run/casework/runtime.yaml
   "${run[@]}" messaging-admin plan --posture production --runtime-config /run/messaging/runtime.yaml
   "${run[@]}" coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml plan
   "${run[@]}" breg-admin plan --posture production --runtime-config /run/breg/runtime.yaml \
     --package /run/breg/successor
   ```

   BReg answers `Planned a successor activation`, also when it counts no
   changes. If it says that the database already runs this package, you copied
   the old one. In a new namespace, Coordinator lists one schema version as
   pending. BReg answers the question of step 2 again. If the answer is not the one
   of step 3, stop here and find out what changed in the database. Do not start the
   old release now, because step 4 changed its files. Either a person decides, or
   you [go back](#go-back-after-a-failed-upgrade) with the backup.

   The last command below is the one of BReg. With `--unattended`, BReg looks once
   more and applies the package only if nobody has to decide:

   <!-- upgrade: apply -->
   ```bash
   BREG_PACKAGE_DIGEST=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$WORK/breg-package.json")
   "${run[@]}" casework-admin apply --posture production --runtime-config /run/casework/runtime.yaml
   "${run[@]}" messaging-admin apply --posture production --runtime-config /run/messaging/runtime.yaml
   "${run[@]}" coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml apply
   "${run[@]}" breg-admin apply --unattended --posture production --runtime-config /run/breg/runtime.yaml \
     --package /run/breg/successor --expected-digest "$BREG_PACKAGE_DIGEST" \
     --operator-reference "${OPERATOR_REFERENCE:?Set it to the number of your ticket}"
   ```

   - **Done:** BReg answers `Activated the package over its predecessor`. Leave out
     the next block, which is only for a refusal.
   - **Refused:** BReg answers `this package does not apply unattended, and nothing
     was changed`, with every reason. The other three products are done. BReg still
     has the old package, and nothing serves yet. Read the reasons. If they are the
     ones that you accepted in step 2, run the next block. If not, find out what
     changed first, or [go back](#go-back-after-a-failed-upgrade).
   - **No answer yet:** BReg says `No activation was started`, or its only reason is
     `breg.unattended.trial-not-finished`. The database changed in between, or BReg
     could not finish its look. Run the BReg command of the plan again, and then the
     BReg command of this block.

   This block applies the package although BReg says `no`. Run it only after a
   person has read the reasons and accepted them, because BReg does not ask again:

   <!-- upgrade: apply-as-a-person -->
   ```bash
   BREG_PACKAGE_DIGEST=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$WORK/breg-package.json")
   "${run[@]}" breg-admin apply --posture production --runtime-config /run/breg/runtime.yaml \
     --package /run/breg/successor --expected-digest "$BREG_PACKAGE_DIGEST" \
     --operator-reference "${OPERATOR_REFERENCE:?Set it to the number of your ticket}"
   ```

   When BReg has activated the package, make it the active one on disk too:

   <!-- upgrade: activate -->
   ```bash
   mv "$REFERENCE_CONFIG/breg/admin/package" "$REFERENCE_CONFIG/breg/admin/package-$(date -u +%Y%m%dT%H%M%SZ)"
   mv "$REFERENCE_CONFIG/breg/admin/successor" "$REFERENCE_CONFIG/breg/admin/package"
   ```

7. Move the old serving copies aside, outside `REFERENCE_CONFIG`, and stage them
   again. They hold secrets. Delete them when you no longer need to go back.

   <!-- upgrade: stage -->
   ```bash
   (
     set -euo pipefail
     aside=$WORK/serving-$(date -u +%Y%m%dT%H%M%SZ)
     mkdir -m 0700 "$aside"
     for product in breg casework coordinator messaging; do
       mv "$REFERENCE_CONFIG/$product/runtime" "$aside/$product"
     done
     mv "$REFERENCE_CONFIG/compact/workspace" "$aside/workspace"
     bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" breg cursor-key
     bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" casework review-completion-key
     bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" messaging
     bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" coordinator review-completion-key application-reader-jwk \
       review-producer-jwk notices-jwk state-key-1 admission-key
     bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" --workspace \
       reviewed-notice-service/service.yaml="$WORK/projects/service.yaml" \
       reviewed-notice-service/breg="$WORK/projects/breg" \
       reviewed-notice-service/casework="$WORK/projects/casework" \
       reviewed-notice-service/messaging="$WORK/projects/messaging" \
       reviewed-notice="$WORK/projects/reviewed-notice"
   )
   ```

8. Start the instance:

   <!-- upgrade: serve -->
   ```bash
   "${compose[@]}" up --detach --wait --wait-timeout 120
   "${compose[@]}" logs compact
   ```

   Check that the log has one `serving` line for each product. Then review the
   `DROP ROLE` statements from step 2, if there were any, and run them yourself.
   If Coordinator has a new namespace, tell its callers not to repeat a start
   from before the upgrade. It would open a second case.
9. Copy the blocks of the new page into the script of your scheduler and run the
   script once. It takes the values of the new release from `REFERENCE_ENV`. A
   script that sets `REPO`, `WORK` or `REFERENCE_ARTIFACTS` itself still names the
   old release, and the backup now refuses that. This new backup is the first one
   that you can [serve again after a lost server](#serve-again-after-a-lost-server)
   with everything held.

If the upgrade fails, [go back](#go-back-after-a-failed-upgrade). Once
`breg-admin apply` has run, never start an older BReg against that database,
neither in this container nor in its own. Restoring the backup is the only way
back to the earlier release.

### Go back after a failed upgrade

This is only for the time before the new release has served. Nothing happened
after the backup then, so the old release can go on from it. Once the new
release has served, going back loses that work, and the rules for a loss in
[Back up without a stop](#back-up-without-a-stop) apply.

**Did you run step 8 of the upgrade?** If not, nothing left the server after the
backup, and no notice needs a mark. If you did, notices may have left, also when
the start failed: Messaging can serve and send while another product in the same
container fails. Then mark and settle the notices as in step 6 of the
[restore drill](#restore-drill) before anything starts on the copy.
Coordinator and the hooks of BReg and Casework may have sent too, and that step
does not mark them. Compare their audit files with the systems that they call.

1. In the shell of the failed upgrade, stop it and move its files aside. This
   keeps its volumes. Write down who did it and when.

   <!-- online-backup: retire -->
   ```bash
   stopped=$(date -u +%Y%m%dT%H%M%SZ)
   "${compose[@]}" --profile setup down --remove-orphans &&
     mv -T "$REFERENCE_CONFIG" "$REFERENCE_CONFIG.retired-$stopped" &&
     mv -T "$REFERENCE_ENV" "$REFERENCE_ENV.retired-$stopped"
   ```

2. Open a new shell. Set `REFERENCE_ENV`, set `backup` to the backup of the
   upgrade, and set `NEW_PROJECT` to a name that has no volumes yet, for example
   `reviewed-notice-2`. This takes the values of the old release from the file
   that step 4 of the upgrade kept:

   <!-- upgrade: previous -->
   ```bash
   (
     set -euo pipefail
     umask 077
     sed "s|^PROJECT=.*|PROJECT=${NEW_PROJECT:?}|" "$REFERENCE_ENV.before-upgrade" >"$REFERENCE_ENV.new"
     mv "$REFERENCE_ENV.new" "$REFERENCE_ENV"
   )
   ```

   Then run the blocks of [Use a new shell](#use-a-new-shell). For a backup that
   was made without a stop, add the list of its images, which step 3 brings back:
   `compose+=(--file "$WORK/images.json")`.
3. Run the blocks of the [restore drill](#restore-drill) on this server: check
   the backup (step 2) and put it back (step 3). The backup brings its own
   `REFERENCE_ENV` with the old project name, so run the block of step 2 here and
   the blocks of [Use a new shell](#use-a-new-shell) again. Then adopt the copy
   (step 4). The flag is right because you stopped the original in step 1.

   For the backup of a stopped instance, run
   `install -d -m 0700 "$REFERENCE_CONFIG"` and then the restore block of
   [Back up and restore the instance](#back-up-and-restore-the-instance)
   instead, and then the same blocks again. It also starts the instance. Skip
   step 5. If you ran step 8 of the
   upgrade, leave out the last line of that block, which starts everything. Run
   `"${compose[@]}" up --detach --wait postgres`, adopt the copy (step 4 of the
   drill), mark and settle the notices, and then go on with step 4 here. If you
   did not, the copy needs no adoption, because nothing ran after it.

   To mark the notices for a release v0.61.0 or v0.62.0, use the `messagingctl`
   of the new release: add
   `--volume "$NEW_ARTIFACTS/messagingctl:/opt/native/messagingctl:ro"` before
   `messaging-admin` in each command. For an older release,
   [upgrade the copy first](../../../../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#mark-messages-that-may-have-left).
4. The audit files of the failed upgrade are newer than the copy. Keep them.
5. Start everything except the gateway (step 6), look at the log, then open the
   gateway (step 7).
6. **Do not delete anything.** Skip the end of step 7. This is your live instance
   now. `REFERENCE_ENV` names its new project. Take a backup. If the page of the
   old release has other blocks, put those back into the script of your scheduler.

### Return to separate containers

The native containers use the same databases, runtime files, secrets and audit
files, so this needs no migration. Never run both layouts at once. The block
stops the gateway first, so that no request arrives during the change. It refuses
while a [hold after a restore](#serve-again-after-a-lost-server) stands, because
separate containers would send:

<!-- upgrade: separate -->
```bash
(
  set -euo pipefail
  if grep '^REFERENCE_RESTORE_HOLD=' "$REFERENCE_ENV"; then
    printf 'Nothing changed: separate containers cannot hold anything back. Finish "Serve again after a lost server" first.\n' >&2
    exit 1
  fi
  "${compose[@]}" stop gateway
  "${compose[@]}" stop compact
  "${native[@]}" up --detach --remove-orphans --wait --wait-timeout 120
)
```

`--remove-orphans` removes the stopped `compact` container. Use the `native`
array from then on, also for backups. Delete the line `REFERENCE_COMPACT_IMAGE`
from `REFERENCE_ENV`, so that a new shell uses it too. To go the other way, stop the four
product containers and run `up` with the `compose` array and
`--remove-orphans`.

This changes the layout only, so use executables of the same release. To go
back to an earlier release, restore the backup you took before the upgrade.

### Run the journey with this overlay

The runner checks this layout with the local image ID. After the stopped
backup and restore it runs the commands of
[Back up without a stop](#back-up-without-a-stop) and the
[restore drill](#restore-drill), under writes and with a journal that rotates
during the copy. It needs a Linux host for that. Two notices wait in the queue
at the backup, and one of them leaves the old instance afterwards. The restored
instance sends only the other one. Hooks are not part of this check. Add
`REFERENCE_COMPACT_ROLLBACK=1` to switch to the four native containers while an
application awaits review, and back after the notice is delivered. The runner
then restarts the container while Messaging may not log in to its database. It
checks that the other three serve and that Messaging serves once it may log in.

```bash
REFERENCE_COMPACT_IMAGE="$image" REFERENCE_COMPACT_ROLLBACK=1 \
  bash "$recipe/tests/run-reviewed-notice.sh" /path/to/linux/binaries \
    "$client/node_modules/yaml/dist/index.js" "$PWD/reviewed-notice-compact-receipt.json"
```

The receipt records the image ID and the four products in `compact`.

### Rehearse the upgrade

`tests/rehearse-upgrade.sh` installs a published release with the recipe of that
release, upgrades it to this checkout with the command blocks of
[Upgrade](#upgrade), goes back once, and upgrades again. For the first upgrade
it changes one line in the BReg project. BReg then refuses to apply the package
without a person, and the block for a person applies it. For the second upgrade
the service is unchanged, and the script does what `plan` answers. From release
`v0.63.0` on, BReg has to answer `yes` there, or the run fails. In an upgrade from
an earlier release, BReg may ask for a person. The report says in
`unchangedService` how the package was applied. The `workflow-upgrade`
profile of the reference host job in CI runs it from the release in
`tests/upgrade-from.txt`. It needs a Linux amd64 host and the ten executables and the image of this
source. Fetch the published release first. `--fetch-only` checks its signature
with cosign and names the image by digest:

```bash
old_release=$(<"$recipe/tests/upgrade-from.txt")
source=$PWD/upgrade-source
python3 release/scripts/rehearse-upgrade.py --fetch-only --compact-set --from-tag "$old_release" \
  --platform linux-amd64 --work-dir "$source" --report "$source.json"
old_image=$(jq -er .compactImage "$source.json")
docker pull "$old_image"
bash "$recipe/tests/rehearse-upgrade.sh" "$old_release" "$source/from-bin" "$old_image" \
  /path/to/linux/binaries "$REFERENCE_COMPACT_IMAGE" \
  "$client/node_modules/yaml/dist/index.js" "$PWD/upgrade-report.json"
```

The report names both releases, their digests and the downtime. The programs of
this source do not name their commit. Set `NEW_PROGRAMS_COMMIT` to the commit
that you built them from, and the report shows it beside the commit of the page
and the test files. The script cannot check this value. The report's list
`doesNotShow` names what the run leaves open.

## What the runner sets at deploy time

The service projects stay deployment-neutral. The runner fills in what only
the deployment knows:

- Casework's trusted producer takes the issuer and the review-producer subject
  from the identity receipt. Coordinator's intake and operations profiles take
  the subjects of their clients.
- The workflow's review policy binding takes the digest `caseworkctl check`
  reports for that exact Casework project, trusted producer included, and the
  Coordinator runtime pins the resulting package digest.

## Coordinator reads BReg on its public path

BReg names its public path in each record's profile link, and the BReg client
Coordinator uses refuses a link whose path differs from its own base path.
BReg serves at `/registry/applications/` behind the gateway, so a loopback
listener in `upstreams` serves the same path on the private namespace at
`127.0.0.1:8110` and Coordinator's `applications` connection points there.

## Not covered

- Recovery of Coordinator with an incomplete history. It takes no new case then.
  [Serve again after a lost server](#serve-again-after-a-lost-server) says what
  its test leaves out.
- Upgrade of the separate containers of this composition.
  [The rehearsal](#rehearse-the-upgrade) covers the shared process alone, and
  each product's operate page covers its own upgrade.
- Evidence. This service declares no Evidence project, so neither layout runs
  it and the recipe has no signing service for it.
- A staff application. The desk page proves sign-in only; the journey calls
  the Casework API through the gateway as a browser would.
- The workflow's other branches (changed application, withdrawn notice
  permission, rejection and review timeout).
