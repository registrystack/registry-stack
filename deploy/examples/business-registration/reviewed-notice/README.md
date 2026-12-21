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
administrator and the four machine clients exist because the service declares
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
them placeholders that nothing reads, as the runner does.

```bash
cat >"$REFERENCE_ENV" <<EOF
REFERENCE_CONFIG=$REFERENCE_CONFIG
REFERENCE_ARTIFACTS=$REFERENCE_ARTIFACTS
REFERENCE_SESSION_DIGEST=$REFERENCE_SESSION_DIGEST
REFERENCE_UID=$REFERENCE_UID
REFERENCE_GID=$REFERENCE_GID
REGISTRY_FUNCTIONS_BUNDLE=/nonexistent/unused
REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused
EOF
compose=(docker compose --project-name reviewed-notice --env-file "$REFERENCE_ENV"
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
static key standing in for the issuer's.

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
from the identity receipt, and Coordinator's `intake-starter` profile admits
the intake client's subject:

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
writeFileSync(runtimePath, stringify(runtime))
JS
tool /opt/native/caseworkctl package "$WORK/projects/casework" --posture production \
  --output "$REFERENCE_CONFIG/casework/admin/package"
```

The workflow pins the review policy digest that `caseworkctl check` reports
for that exact Casework project, trusted producer included. The Coordinator
runtime then pins the workflow's package digest:

```bash
tool /opt/native/caseworkctl check "$WORK/projects/casework" --format json >"$WORK/casework-check.json"
node --input-type=module - "$WORK/casework-check.json" "$WORK/projects/reviewed-notice/functions.rhai" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
const [report, functions] = process.argv.slice(2)
const bindings = JSON.parse(readFileSync(report, 'utf8')).policyBindings ?? []
const binding = bindings.find(item => item.id === 'application-review')
if (binding?.version !== '1' || !/^sha256:[0-9a-f]{64}$/.test(binding.digest ?? '')) {
  throw new Error('Casework did not report the application-review policy binding.')
}
const pattern = /policy:\s*#\{id:\s*"application-review",\s*version:\s*"1",\s*digest:\s*"sha256:[0-9a-f]{64}"\}/g
const source = readFileSync(functions, 'utf8')
if ((source.match(pattern) ?? []).length !== 1) throw new Error('The workflow must hold one review policy binding.')
writeFileSync(functions, source.replace(pattern, `policy: #{id: "application-review", version: "1", digest: "${binding.digest}"}`))
JS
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
# Expect exactly four generated machine clients: stop here if index is not 84.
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

### Back up and restore the instance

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

```bash
PROJECT=reviewed-notice
backup=/srv/backups/reviewed-notice-$(date -u +%Y%m%dT%H%M%SZ)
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

## What the runner sets at deploy time

The service projects stay deployment-neutral. The runner fills in what only
the deployment knows:

- Casework's trusted producer takes the issuer and the review-producer subject
  from the identity receipt, and Coordinator's intake profile takes the intake
  client's subject.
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

- Upgrade of this composition: no runner rehearses the products' upgrades
  together on this host, and each product's operate page covers its own.
- A staff application. The desk page proves sign-in only; the journey calls
  the Casework API through the gateway as a browser would.
- The workflow's other branches (changed application, withdrawn notice
  permission, rejection and review timeout).
