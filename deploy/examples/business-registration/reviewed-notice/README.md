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
PROJECT=reviewed-notice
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
tool beside `intake`, in the machine clients' namespace. This overlay has no
such tool.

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

```bash
PROJECT=reviewed-notice
backup=/srv/backups/reviewed-notice-$(date -u +%Y%m%dT%H%M%SZ)
```

<!-- upgrade: stopped-backup -->
```bash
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
and notices. Everything after the last backup is gone.

**Decide first if that is enough.**

- **After a lost server, this recipe has no tested way to serve again.** The
  backup keeps the registers and the reviews as they were, so that you can read
  them.
- **Do not start the ordinary Coordinator on a restored database**, and so not
  `registry-compact`, which includes it. Nobody can prove what it accepted
  after the backup, and nothing in this layout stops it from accepting more.
  The two exceptions are the isolated [restore drill](#restore-drill) and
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
- Write down outside Coordinator which applications came in and which messages
  and payments went out, so that you can compare after a loss.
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

**1. Run the backup.** The block needs the variables and the `compose` array
of this page. Before an upgrade, set `CHECKPOINT=fast` so that it does not wait
for a slow checkpoint.

For a scheduler, put the block in a script after the lines that set them. Run
it as the user who installed the recipe, with access to Docker and `sudo`
without a password, and never as root. Take `REFERENCE_UID` and `REFERENCE_GID`
from `REFERENCE_ENV` and not from `id`: with the wrong owner, a restored product
cannot write its audit file.

<!-- online-backup: backup -->
```bash
(
  set -euo pipefail
  umask 077
  backup=$BACKUPS/$PROJECT-$(date -u +%Y%m%dT%H%M%SZ)
  data=$backup.partial/data
  keys=$backup.partial/keys

  # The array and the volumes must belong to one instance. Docker makes a
  # missing volume, empty, and the backup would then hold no keys.
  if [[ " ${compose[*]} " != *" --project-name $PROJECT "* ]]; then
    printf 'No backup: the compose array is not for the project %s.\n' "$PROJECT" >&2
    exit 1
  fi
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

It ends with `Backup complete:` and the path. Anything else is not a backup:
raise an alert when the command fails or the line is missing. A folder whose
name ends in `.partial` is left from a backup that failed. Correct the cause,
delete that folder and run the block again.

**2. Send it off this server, encrypted.** `data` alone shows all personal
data: applicants, messages, reviews and password hashes. `keys` also lets a
person act as the instance. So send them to two places with different access.
Set `backup` to the path that the backup printed, `DATA_HOST` and `KEYS_HOST` to
two servers that you reach with `ssh`, and `BACKUP_KEY` to a file with your
public GnuPG key. Nothing is written a second time on this server.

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
page has no tested way to renew the certificates inside it. So make new ones in
the live instance in time, and take a backup after that.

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
has the BReg erasures. The gateway stays closed until step 7, so do the work
that needs a running product after step 6. This ends every old sign-in:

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

1. Verify the new release's executables and get the new image as above. Keep
   the shell of the running instance, with its values and its `run` array, and
   set these, all as absolute paths:

   | Variable | Value |
   | --- | --- |
   | `NEW_REPO` | The source checkout of the new release |
   | `NEW_ARTIFACTS` | The directory of the new executables |
   | `NEW_SESSION_DIGEST` | The new `registry-session` image digest. For a locally built executable, the 64 zeros as before |
   | `NEW_COMPACT_IMAGE` | The ID of the new image |
   | `NEW_WORK` | A folder that does not exist yet. It takes the place of `WORK` |

   The schema test needs an empty test database, and it still holds the last
   run. Drop it. This is not the live database, which is `applications`:

   <!-- upgrade: schema-test -->
   ```bash
   "${compose[@]}" exec -T --user postgres postgres psql --username postgres \
     --command 'DROP DATABASE applications_schema_test'
   ```

   Build the four packages. These are the commands of steps 3, 5 and 6 with the
   new executables. They write to `NEW_WORK` and not to the running instance.
   The BReg package is built against the active one, as
   [Upgrade the release](../README.md#upgrade-the-release) describes:

   <!-- upgrade: build -->
   ```bash
   (
     set -euo pipefail
     mkdir -m 0700 "$NEW_WORK"
     mkdir "$NEW_WORK/projects" "$NEW_WORK/rehearsal"
     REPO=$NEW_REPO WORK=$NEW_WORK
     SERVICE="$REPO/products/coordinator/examples/reviewed-notice-service"
     rehearse=("${run[@]}" --volume "$NEW_ARTIFACTS/bregctl:/opt/native/bregctl:ro"
       --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro"
       --volume "$REFERENCE_CONFIG/breg/admin/package:/run/active:ro"
       --volume "$WORK/rehearsal:/run/rehearsal" --volume "$SERVICE/breg:/run/project:ro" breg-admin)
     "${rehearse[@]}" provision /run/project --posture production --runtime-config /run/breg/runtime.yaml \
       --admin-url-file /run/breg/secrets/admin-database-url
     "${rehearse[@]}" test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
       --credentials /run/breg/credentials.yaml --baseline-package /run/active --output /run/rehearsal/receipt.json
     "${rehearse[@]}" package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
       --baseline-package /run/active --output /run/rehearsal/build --format json >"$WORK/breg-package.json"

     # Only `tool` uses the new executables from here on. `run` stays with the old ones.
     REFERENCE_ARTIFACTS=$NEW_ARTIFACTS
     cp -R "$SERVICE/casework" "$WORK/projects/casework"
     cp -R "$REPO/products/coordinator/examples/reviewed-notice" "$WORK/projects/reviewed-notice"
     node --input-type=module - "$YAML_MODULE" "$REFERENCE_CONFIG/thunderid/identity-receipt.json" \
       "$WORK/projects/casework/casework.yaml" <<'JS'
   import { readFileSync, writeFileSync } from 'node:fs'
   import { pathToFileURL } from 'node:url'
   const [yaml, receiptPath, casework] = process.argv.slice(2)
   const { parse, stringify } = await import(pathToFileURL(yaml))
   const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'))
   const subject = receipt.clients['coordinator-review-producer']?.sub
   if (!subject) throw new Error('The identity receipt has no client coordinator-review-producer.')
   const policy = parse(readFileSync(casework, 'utf8'))
   Object.assign(policy.trustedProducers.coordinator, { issuer: receipt.issuer, subject })
   writeFileSync(casework, stringify(policy))
   JS
     tool /opt/native/messagingctl package "$SERVICE/messaging" --output "$WORK/messaging-package"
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
   `Another version created this namespace`, open cases do not continue. Finish
   them now, while the old Coordinator still runs, as steps 1 and 2 of
   [Replace the Coordinator database](https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#replace-the-coordinator-database)
   say. Set `NEW_COORDINATOR_NAMESPACE` to a name that the database does not use
   yet, for example `coordinator_review_2`.
2. Create the PostgreSQL roles that the new BReg package needs, while the old
   release still serves. BReg runs each access profile under its own roles, and
   `plan`, `apply` and BReg itself refuse a database that lacks them. This is
   the command of step 9 with the new `bregctl` and the new package mounted for
   this one run. It uses the administrator credential, which only the
   administration container reads.

   <!-- upgrade: roles -->
   ```bash
   "${run[@]}" --volume "$NEW_ARTIFACTS/bregctl:/opt/native/bregctl:ro" \
     --volume "$NEW_WORK/rehearsal/build/package:/run/breg/package:ro" \
     breg-admin provision --posture production --runtime-config /run/breg/runtime.yaml \
     --admin-url-file /run/breg/secrets/admin-database-url --package /run/breg/package
   ```

   If it prints `DROP ROLE` statements, keep them for the last step.
3. Stop the gateway and the products. PostgreSQL keeps running. The host may
   need up to 90 seconds to finish work in progress.

   <!-- upgrade: stop -->
   ```bash
   "${compose[@]}" stop gateway compact
   ```

   Run [the backup](#back-up-without-a-stop) with `CHECKPOINT=fast`. Use the
   shell values and the source checkout of the running release until
   `Backup complete:` appears, because the backup records both. Then dump the
   database of each product. The backup brings the whole instance back at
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

   If `pg_hba.conf` of the running recipe has no `local replication` line, the
   backup block cannot connect. Then take the
   [backup of a stopped instance](#back-up-and-restore-the-instance), do not
   start the instance again, and start only `postgres` for the dumps:
   `"${compose[@]}" up --detach --wait postgres`. That backup does not hold
   `WORK`, so keep that folder.
4. Switch the shell and the environment file to the new release. The shell needs
   it too, because its exported values win over the file:

   <!-- upgrade: switch -->
   ```bash
   REPO=$NEW_REPO WORK=$NEW_WORK REFERENCE_ARTIFACTS=$NEW_ARTIFACTS
   REFERENCE_SESSION_DIGEST=$NEW_SESSION_DIGEST REFERENCE_COMPACT_IMAGE=$NEW_COMPACT_IMAGE
   RECIPE="$REPO/deploy/examples/business-registration"
   SERVICE="$REPO/products/coordinator/examples/reviewed-notice-service"
   WORKFLOW="$REPO/products/coordinator/examples/reviewed-notice"
   sed -i -e "s|^REFERENCE_ARTIFACTS=.*|REFERENCE_ARTIFACTS=$REFERENCE_ARTIFACTS|" \
     -e "s|^REFERENCE_SESSION_DIGEST=.*|REFERENCE_SESSION_DIGEST=$REFERENCE_SESSION_DIGEST|" \
     -e "s|^REFERENCE_COMPACT_IMAGE=.*|REFERENCE_COMPACT_IMAGE=$REFERENCE_COMPACT_IMAGE|" "$REFERENCE_ENV"
   ```

   Build the `compose`, `native` and `run` arrays again as in
   [First run](#first-run), so that they use the new recipe. Leave out a file
   `$WORK/images.json` from an earlier restore. It names the old images.

   Then put the new packages in place. For Casework, Coordinator and Messaging,
   this moves the old package aside. For BReg, `breg/admin/package` stays as it
   is, because `bregctl` compares it with the active package. The new one goes
   beside it, as `successor`. Run this as the operator and not as root. It also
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
   pending.

   <!-- upgrade: apply -->
   ```bash
   BREG_PACKAGE_DIGEST=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$WORK/breg-package.json")
   "${run[@]}" casework-admin apply --posture production --runtime-config /run/casework/runtime.yaml
   "${run[@]}" messaging-admin apply --posture production --runtime-config /run/messaging/runtime.yaml
   "${run[@]}" coordinator-admin --posture production --runtime-config /run/coordinator/runtime.yaml apply
   "${run[@]}" breg-admin apply --posture production --runtime-config /run/breg/runtime.yaml \
     --package /run/breg/successor --expected-digest "$BREG_PACKAGE_DIGEST"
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
       reviewed-notice-service/service.yaml="$SERVICE/service.yaml" \
       reviewed-notice-service/breg="$SERVICE/breg" \
       reviewed-notice-service/casework="$WORK/projects/casework" \
       reviewed-notice-service/messaging="$SERVICE/messaging" \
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

2. Set every shell value and the source checkout back to the old release, also
   `WORK`. Set `backup` to the backup of the upgrade and `PROJECT` to a new name,
   for example `reviewed-notice-2`. Build the `compose` and `run` arrays again and
   add `--file "$WORK/images.json"` as the last file. Leave that file out for the
   backup of a stopped instance, which has none.
3. Run the blocks of the [restore drill](#restore-drill) on this server: check
   the backup (step 2), put it back (step 3) and adopt it (step 4). The flag is
   right because you stopped the original in step 1.

   For the backup of a stopped instance, run
   `install -d -m 0700 "$REFERENCE_CONFIG"` and then the restore block of
   [Back up and restore the instance](#back-up-and-restore-the-instance)
   instead. It also starts the instance. Skip step 5. If you ran step 8 of the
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
   now. Use the new `PROJECT` and this `compose` array from now on, also in the
   script of your scheduler, and take a backup.

### Return to separate containers

The native containers use the same databases, runtime files, secrets and audit
files, so this needs no migration. Never run both layouts at once. Stop the
gateway first, so that no request arrives during the change:

```bash
"${compose[@]}" stop gateway
"${compose[@]}" stop compact
"${native[@]}" up --detach --remove-orphans --wait --wait-timeout 120
```

`--remove-orphans` removes the stopped `compact` container. Use the `native`
array from then on, also for backups. To go the other way, stop the four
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
instance sends only the other one. Hooks are not part of this check, and
Coordinator is not held. Add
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
[Upgrade](#upgrade), goes back once, and upgrades again. The `workflow-upgrade`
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

- Recovery of a lost server. The [restore drill](#restore-drill) proves the
  backup on an isolated copy only.
- Upgrade of the separate containers of this composition.
  [The rehearsal](#rehearse-the-upgrade) covers the shared process alone, and
  each product's operate page covers its own upgrade.
- Evidence. This service declares no Evidence project, so neither layout runs
  it and the recipe has no signing service for it.
- A staff application. The desk page proves sign-in only; the journey calls
  the Casework API through the gateway as a browser would.
- The workflow's other branches (changed application, withdrawn notice
  permission, rejection and review timeout).
