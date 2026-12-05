# Reference ThunderID identity prerequisite

This reference pins the upstream ThunderID 1.0.1 OCI chart and image and
prepares them for Restricted admission and recovery for any registry
project's `identity-deployment.yaml`. That covers browser apps, `sessionApps`,
users and machine clients, including a deployment with zero machine clients.
Its defaults are a test identity that signs in one synthetic App Kit user and
issues one machine token against the same-release BReg.

## Default test identity

| Input | Value |
| --- | --- |
| Namespace | `registry-identity-qualification` |
| OIDC issuer | `https://identity.registry-qualification.test` |
| App Kit origin | `https://app.registry-qualification.test` |
| Browser client | `app-kit`, confidential, exact callback `/auth/callback` |
| Synthetic user | `qualification-officer` |
| Machine client | `qualification-client`, ES256 `private_key_jwt` |
| Chart | `oci://ghcr.io/thunder-id/helm-charts/thunderid`, version `1.0.1` |
| Chart manifest | `sha256:f54599dc3715fe054576c4a8351b7346f153205d17f6b553f82fab11c4536218` |
| Image | `ghcr.io/thunder-id/thunderid@sha256:d3c0613ff447a551fd440768a15bdfb6668948e80809cbb50f82d6752f22ab3e` |
| PostgreSQL role | `registry_identity` |
| PostgreSQL databases | `thunderid_config`, `thunderid_runtime_transient`, `thunderid_entity`, `thunderid_runtime_persistent` |

The issuer string is an identity key. Do not change its spelling, port, or
trailing slash after generation without treating every generated `sub` as a
migration.

## Deployment names

Do not edit kit files for your names. `prepare-material.sh` reads the issuer
and the required environment from the generated `identity-receipt.json`, and
these variables for the rest. Unset variables keep the defaults shown. The
commands below use the same shell variables.

```bash
export IDENTITY_NAMESPACE=registry-identity-qualification
export IDENTITY_CREDENTIALS_SECRET=registry-identity-fixture-credentials
export POSTGRES_NAMESPACE=directory
export POSTGRES_HOST=registry-postgres.directory.svc.cluster.local
IDENTITY_ISSUER=https://identity.registry-qualification.test
```

The script writes `helm/values.deployment.yaml`, which sets the issuer, public
URL, server identifier (the namespace), the PostgreSQL host of all four
databases, and both `secretEnv` lists. Helm replaces a list whole, so pass it
after `values.reference.yaml` and the lists name exactly the receipt's
`requiredEnvironment`. It also writes `manifests/` with the kit's
`edge.yaml`, `front-gateway.yaml`, `network-policy.yaml`,
`postgres-network-policy.yaml` and, when
the deployment has a machine client, `schema-bootstrap-job.yaml`, each with
these names. Apply the rendered copies, not the kit files.

## Environment prerequisites

Create the identity namespace and enforce the Restricted Pod Security
profile before anything is placed in it:

```bash
sudo k3s kubectl create namespace "$IDENTITY_NAMESPACE"
sudo k3s kubectl label namespace "$IDENTITY_NAMESPACE" \
  pod-security.kubernetes.io/enforce=restricted
```

These objects must already exist in the identity namespace. The chart
references them and never creates their values.

- `registry-identity-postgres`, key `password`, for the dedicated
  `registry_identity` role. The four databases are owned by that role.
- `registry-identity-admin`, keys `username` and `password`.
- The Secret named by `IDENTITY_CREDENTIALS_SECRET`, with one key for each
  variable in the receipt's `requiredEnvironment`. The key is the variable
  name in lowercase with `-` for `_`: `APP_KIT_CLIENT_SECRET` reads
  `app-kit-client-secret` and `QUALIFICATION_OFFICER_PASSWORD` reads
  `qualification-officer-password`. List the variables with
  `jq -r '.requiredEnvironment[]' /absolute/private/identity-out/identity-receipt.json`.
  Use synthetic values only.
  File-backed values must not contain a trailing newline or other surrounding
  whitespace. Kubernetes preserves those bytes in an environment variable,
  while an HTML password input cannot submit a newline. Normalise and compare
  byte digests before creating both the identity and App Kit or Session
  Secrets.
- `registry-identity-tls`, keys `tls.crt` and `tls.key`. The leaf must have the
  issuer DNS SAN, critical `CA:FALSE`, and `serverAuth`, and must be signed by
  a private test CA. Do not use a self-signed leaf as its own trust
  anchor.
- The corresponding pure CA certificate, without the leaf or private key,
  available as `qualification-root-ca.pem` to Registry Stack workloads and
  local test clients.
- PostgreSQL serving a certificate for `POSTGRES_HOST`, by default
  `registry-postgres.directory.svc.cluster.local`, the service in the
  `directory` namespace used by the [main guide](../README.md). Its CA becomes
  the `postgres-ca.pem` member of both `registry-identity-material` and
  `registry-identity-postgres-ca`.
- The database owner has applied each matching upstream schema from ThunderID
  commit `12f517c4384004e360e26eb7eb1ab0501b678bb2`: `backend/dbscripts/configdb/postgres.sql`
  to `thunderid_config`, `backend/dbscripts/runtime_transient/postgres.sql` to
  `thunderid_runtime_transient`, `backend/dbscripts/entitydb/postgres.sql` to
  `thunderid_entity`, and `backend/dbscripts/runtime_persistent/postgres.sql`
  to `thunderid_runtime_persistent`. The ThunderID 1.0.1 chart's database
  init container covers SQLite. Apply the PostgreSQL schemas separately, as
  below.
- DNS, or hosts entries for the test only, mapping the issuer hostname and
  each application hostname to the K3s Traefik endpoint.

### Identity databases

The pinned image ships the same schemas at
`/opt/thunderid/dbscripts/<db>/postgres.sql`. Copy them out of the exact image
with Docker:

```bash
image=ghcr.io/thunder-id/thunderid@sha256:d3c0613ff447a551fd440768a15bdfb6668948e80809cbb50f82d6752f22ab3e
schemas=/absolute/private/thunderid-schemas
install -d -m 0700 "$schemas"
for db in configdb runtime_transient entitydb runtime_persistent; do
  docker run --rm --entrypoint cat "$image" "/opt/thunderid/dbscripts/$db/postgres.sql" >"$schemas/$db.sql"
done
```

On the K3s host without Docker, pull the image into containerd and run the
same read with `k3s ctr run`:

```bash
sudo k3s ctr images pull "$image"
for db in configdb runtime_transient entitydb runtime_persistent; do
  sudo k3s ctr run --rm "$image" "thunderid-schema-$db" \
    cat "/opt/thunderid/dbscripts/$db/postgres.sql" >"$schemas/$db.sql"
done
```

`deploy/postgres/postgres.yaml` admits the `postgres` superuser only over
local peer authentication on the Unix socket, and rejects it over the
network. Run the superuser steps through `kubectl exec` into
`registry-postgres-0`. Only `registry_identity` may connect to the four
databases. PostgreSQL lets every role connect to a new database until that is
revoked. Create the role and the databases, then revoke and grant:

```bash
sudo k3s kubectl -n "$POSTGRES_NAMESPACE" exec -i registry-postgres-0 -c postgres -- \
  psql -X -U postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE registry_identity LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE DATABASE thunderid_config OWNER registry_identity;
CREATE DATABASE thunderid_runtime_transient OWNER registry_identity;
CREATE DATABASE thunderid_entity OWNER registry_identity;
CREATE DATABASE thunderid_runtime_persistent OWNER registry_identity;
REVOKE ALL ON DATABASE thunderid_config, thunderid_runtime_transient, thunderid_entity, thunderid_runtime_persistent FROM PUBLIC;
GRANT CONNECT ON DATABASE thunderid_config, thunderid_runtime_transient, thunderid_entity, thunderid_runtime_persistent TO registry_identity;
SQL
```

Set the role's password from the owner-only file that also becomes the
`registry-identity-postgres` Secret. psql reads it twice from standard input
and sends only its SCRAM hash, so it never appears in a command line:

```bash
password_file=/absolute/private/registry-identity-postgres-password
{ cat "$password_file"; printf '\n'; cat "$password_file"; printf '\n'; } |
  sudo k3s kubectl -n "$POSTGRES_NAMESPACE" exec -i registry-postgres-0 -c postgres -- \
    psql -X -U postgres -v ON_ERROR_STOP=1 -c '\password registry_identity'
```

Apply each schema as the owning role, so every table belongs to
`registry_identity`:

```bash
for pair in configdb:thunderid_config runtime_transient:thunderid_runtime_transient \
  entitydb:thunderid_entity runtime_persistent:thunderid_runtime_persistent; do
  { printf 'SET ROLE registry_identity;\n'; cat "$schemas/${pair%%:*}.sql"; } |
    sudo k3s kubectl -n "$POSTGRES_NAMESPACE" exec -i registry-postgres-0 -c postgres -- \
      psql -X -U postgres -v ON_ERROR_STOP=1 --single-transaction -d "${pair#*:}"
done
```

`values.reference.yaml` uses `sslmode=verify-full` for every database. lib/pq
reads `PGSSLROOTCERT`, and the upstream chart's declarative-resource ConfigMap
volume places the CA at the named path in setup and runtime. There is no
`require` or plaintext fallback.

## Generate exact identity resources

Start from your project's `identity-deployment.yaml` and `service.yaml`. The
files in this directory are the App Kit example. For the business-registration
service on the chart, start from the copy `deploy/one_host_config.py` writes
with `--identity-deployment`: the Compose file names the loopback origin
`https://127.0.0.1:8443`, and the copy names the `--public-origin` you pass.
Put that copy and the project's `service.yaml` in one directory before you
generate. For a machine client, create an owner-only synthetic key directory.
It must not exist.

```bash
node deploy/identity/generate-qualification-key.mjs /absolute/private/qualification-key
mkdir -p deploy/identity/keys
cp /absolute/private/qualification-key/qualification-client.jwks.json deploy/identity/keys/
```

Do not commit the generated `keys/` directory or private JWK. Configure BReg
with the exact HTTPS issuer, its resource audience, and every client the
deployment names in `allowedClients`. The App Kit example uses
`allowedClients: [app-kit, qualification-client]` and the `directory-editor`
profile from `products/breg/examples/minimal`: `registry:directory:write`,
purpose `directory-administration`, and the literal `jurisdiction` row claim.
The sibling `service.yaml` defines the roles used by
`identity-deployment.yaml`. The profile gives each role its scopes and purpose.
The deployment holds each principal’s `registry_principal` and `jurisdiction`
values.

The generator reads the BReg runtime file on this host. A runtime file shaped
for the chart names Pod paths: package root `/var/lib/breg/package` and file
secrets `/etc/breg-secrets`. Generation then fails with
`breg.runtime.package-root-unavailable`. Write a host copy whose
`package.root` and `secretProviders.file.root` point at the staged inputs:

```bash
sed -e 's|/var/lib/breg/package|/absolute/breg/staged/package|' \
  -e 's|/etc/breg-secrets|/absolute/breg/staged/secrets|' \
  /absolute/breg/runtime.yaml >/absolute/private/breg-runtime.host.yaml
```

Run the same-release generator. The output directory must not exist.
`rstack identity check` reads the deployment file alone and does not evaluate
BReg facts, so it can accept a file that `generate` then refuses with
`client-not-admitted` or `actor-kind-mismatch`. Run `generate` before relying
on a passing check.

```bash
rstack identity check deploy/identity/identity-deployment.yaml
rstack identity generate thunderid \
  --deployment deploy/identity/identity-deployment.yaml \
  --output /absolute/private/identity-out \
  --breg-project /absolute/breg/project \
  --breg-runtime-config /absolute/private/breg-runtime.host.yaml \
  --breg-production \
  --expected-issuer "$IDENTITY_ISSUER"
```

For App Kit only, add its role attributes:

```bash
node deploy/identity/augment-app-kit-resources.mjs \
  /absolute/private/identity-out/resources/resources.yaml \
  /absolute/private/identity-out/resources/resources.app-kit.yaml
```

When `resources.app-kit.yaml` exists, `prepare-material.sh` uses it as the
`resources` key. Any other project skips this step and the script uses the
generated `resources.yaml` unchanged. The narrow augmentation accepts only
the App Kit example. It adds the App Kit-only `registry_role=contact-editor`
and `registry_scopes=registry:directory:write` user attributes to ThunderID's
upstream declarative input and token attributes. App Kit selects the
configured role from the former and checks the configured BReg scope against
the latter. BReg facts remain the authority for principal, purpose, scope and
row claims.

For a `sessionApps` project, Registry Session and its Envoy gateway run from
the Registry Stack Helm chart's `session` values, as
[Session, gateway and application input contract](../helm/registry-stack/README.md#session-gateway-and-application-input-contract)
describes. Pass this issuer's HTTPS origin as the Session issuer origin, and
put the Session client secret in the credentials Secret under the key derived
from its `requiredEnvironment` name.

For a service with machine or Coordinator callable functions, set
`publicOrigin` to the service's HTTPS origin. Each Session app uses that
same origin. Set `coordinatorProject` on the client that each Coordinator
project uses to call the machine door.

The generator gives the default caller access to functions whose
`callers.machine` has no roles. Use a client holding a listed role when the
function declares `callers.machine.roles`.

Run `rstack function call --caller /absolute/private/identity-out/secrets/caller/function-caller.yaml <functionId>`.
The launcher uses a product CLI from the selected installation to generate
function keys and make authenticated calls.
Copy only `secrets/caller/` to the cron host and set the file provider root
to its absolute directory there. The caller file uses an explicit provider
and an issuer identifier copied from the product facts. Its key reference
matches the filename generated for that client's active key.

```yaml
apiVersion: id.registrystack.org/formats/rstack/function-caller/v1alpha1
kind: RStackFunctionCaller
baseUrl: https://permits.example.org/
tokenEndpoint: https://id.example.org/oauth2/token
clientAssertionAudience: https://id.example.org
clientId: permits-functions-caller
audience: urn:registry:service:permits:functions
signingKeyRef: secret:file/caller-key.jwk
secretProviders:
  file:
    root: /run/secrets/registry-functions
```

Deliver the service-role keys under `secrets/session/` only to Session.
Set Session's file provider root to its mounted key directory and take each
`serviceIdentities[].signingKeyRef` from the matching client in
`identity-receipt.json`. The issuer material is prepared from the public
agent documents in `registry-schema/agents/`.

### Regenerate and rotate function keys

Keep the current private output bundle. On every regeneration, give the
identity command a fresh `--output` and pass the current bundle with
`--reuse-keys-from /absolute/private/identity-current`. The generator
preserves the existing pairs and generates keys only for new function
clients. A missing or mismatched key in a previous client entry blocks
generation. Keep the previous bundle until the rollout succeeds.

1. Generate a new bundle from the current one using
   `--rotate-function-key <clientId>`. Apply its issuer material first.
   The client's public JWKS includes both the old and new key.
2. Copy the new active private file and switch to the new `signingKeyRef`.
   For a Session identity, restart Session to load the reference. For a
   cron caller, deploy the new caller directory and set its file provider
   root on the cron host. Confirm the caller can fetch a token with the new
   key before retiring the old one.
3. Generate from the rotated bundle with
   `--retire-function-key <clientId> <oldKid>` and a fresh `--output`.
   Apply the resulting issuer material. The active key is preserved.
   The generator refuses to retire it or remove the final public key.

## Issuer front gateway

The generator also writes `front-gateway/envoy.yaml`, the issuer front
gateway. `front-gateway.yaml` runs it unedited in front of ThunderID, and the
ingress routes to the front, never to ThunderID's port 8090. The front
refuses method-override headers, forwards only its allow-list and answers 404
otherwise. People cannot change their own user record through the identity
provider's self-service API. Administrators manage it.

- `prepare-material.sh` puts the generated file in the
  `thunderid-front-gateway` ConfigMap (`front-gateway-config.yaml`) and writes
  its SHA-256 digest on the front's Pod template, so regenerating the file and
  reapplying both rolls the Pods.
- The front runs the pinned Envoy image that the Compose reference host uses,
  as a non-root user with a read-only root filesystem and no service-account
  token, in two replicas behind the `thunderid-front` Service on 8080.
- The generated file names its provider `thunderid:8090`. The `thunderid`
  ExternalName Service gives that name to the chart's `thunderid-service`.
- `network-policy.yaml` admits only the ingress controller to the front on
  8080, and only the front to ThunderID on 8090. The front may reach only
  cluster DNS and ThunderID.

`identity-receipt.json` must pin the image digest in `chart-lock.json`. Its
`requiredEnvironment` lists every variable ThunderID needs, and
`prepare-material.sh` copies exactly that list into the Helm values and the
schema Job. The App Kit example lists only `APP_KIT_CLIENT_SECRET` and
`QUALIFICATION_OFFICER_PASSWORD`. Preserve the receipt as deployment
evidence. The database, TLS and key custody remain environment-owned.

Prepare Kubernetes material from the generated public resources and PostgreSQL
CA. This command prints no value. It writes two ConfigMaps. One holds the
resources with the CA, and the other holds the CA alone for the first install.
With one machine client it also writes the two Secrets for the registry
schema. It writes `helm/values.deployment.yaml` and `manifests/` as described
in [Deployment names](#deployment-names). It needs `node`, and `kubectl` or
`k3s`. Treat its output as private
deployment material even though the generated identities contain only public
keys and secret placeholders. The output folder must not exist. The command
writes into a temporary folder beside it and moves it into place only on
success, so a failed run can be repeated.

```bash
deploy/identity/prepare-material.sh \
  /absolute/private/identity-out \
  /absolute/private/postgres-ca.pem \
  /absolute/private/identity-k8s-material
```

## Render and install in the isolated namespace

Verify the exact OCI chart content before rendering. `helm pull` does not
create its destination folder, so create it first:

```bash
install -d -m 0700 /absolute/private/chart
/usr/local/lib/registry-stack/helm pull oci://ghcr.io/thunder-id/helm-charts/thunderid \
  --version 1.0.1 --destination /absolute/private/chart
printf '%s  %s\n' \
  f6fd424047932405d3d8f50d6ef69798f10626563828c1d1bed186efba99dc4d \
  /absolute/private/chart/thunderid-1.0.1.tgz | shasum -a 256 -c -
/usr/local/lib/registry-stack/helm template thunderid /absolute/private/chart/thunderid-1.0.1.tgz \
  --namespace "$IDENTITY_NAMESPACE" \
  --values deploy/identity/values.reference.yaml \
  --values /absolute/private/identity-k8s-material/helm/values.deployment.yaml \
  >/absolute/private/thunderid-rendered.yaml
```

ThunderID chart 1.0.1 spells the dropped capability as lowercase `all`.
Restricted Pod Security requires canonical `ALL`. Helm 4 no longer accepts an
executable post-renderer, so prepare a reviewed local chart directory. The
script first verifies the exact upstream content digest, then changes only the
two lowercase scalars in the Deployment and setup Job templates. It needs
`grep`, `perl`, `tar` and `shasum`. It writes into a temporary folder beside
the output and moves it into place only on success.

```bash
deploy/identity/prepare-restricted-chart.sh \
  /absolute/private/chart/thunderid-1.0.1.tgz \
  /absolute/private/chart-restricted
/usr/local/lib/registry-stack/helm template thunderid /absolute/private/chart-restricted/thunderid \
  --namespace "$IDENTITY_NAMESPACE" \
  --values deploy/identity/values.reference.yaml \
  --values /absolute/private/identity-k8s-material/helm/values.deployment.yaml \
  >/absolute/private/thunderid-rendered-restricted.yaml
```

Review the restricted render, then apply only inside the new namespace.
The material includes the namespace-scoped ConfigMaps and Secrets, among
them the front gateway's. The NetworkPolicies admit only the ingress
controller to the issuer front gateway, and only the front gateway to
ThunderID's plain-HTTP port 8090. Registry Stack Pods reach ThunderID through
its HTTPS origin at the ingress and the front. Edit the rendered selectors if your ingress controller differs. Apply it before the first install. The additive
rendered PostgreSQL policy admits the identity namespace to the
PostgreSQL workload in `POSTGRES_NAMESPACE`, which otherwise admits only
Registry Stack database clients.

```bash
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/network-policy.yaml
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/postgres-network-policy.yaml
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml \
  /usr/local/lib/registry-stack/helm install thunderid \
  /absolute/private/chart-restricted/thunderid \
  --namespace "$IDENTITY_NAMESPACE" \
  --values deploy/identity/values.reference.yaml \
  --values /absolute/private/identity-k8s-material/helm/values.deployment.yaml \
  --values deploy/identity/values.bootstrap-defaults.yaml \
  --wait --wait-for-jobs --timeout 10m
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml \
  /usr/local/lib/registry-stack/helm upgrade thunderid \
  /absolute/private/chart-restricted/thunderid \
  --namespace "$IDENTITY_NAMESPACE" \
  --values deploy/identity/values.reference.yaml \
  --values /absolute/private/identity-k8s-material/helm/values.deployment.yaml \
  --wait --timeout 10m
```

The first install deliberately requests zero serving replicas, disables
declarative resources and makes the explicit stores mutable. It mounts only the
PostgreSQL CA into the setup Job from the `registry-identity-postgres-ca`
ConfigMap that `prepare-material.sh` created. This creates ThunderID's built-in password
flow before the upgrade starts the declarative applications. Combining
both stages on a fresh database fails because an application references that
flow before it exists.

The generator's `registry-schema/` output needs one additional stateful setup
that the 1.0.1 chart does not run. Stop serving, mount the generated agent
documents alongside ThunderID's shipped bootstrap bundle, run the pinned
upstream `setup.sh` Job once, then resume one replica. The prepare script
stores the generated public agent documents under `agent.yaml`, `agent-2.yaml`
and subsequent keys in the `registry-identity-agents` Secret. Regenerate the
material when the issuer or client list changes. Review upstream bootstrap
semantics before rerunning the Job against retained state.

A deployment with zero machine clients has no agent document. The script
then writes no agent Secrets and no schema Job. Skip the scale-down, the Job
and the scale-up below, and apply only `manifests/front-gateway.yaml` and
`manifests/edge.yaml`.

```bash
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" scale deployment/thunderid-deployment --replicas=0
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" rollout status deployment/thunderid-deployment --timeout=2m
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/schema-bootstrap-job.yaml
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" wait \
  --for=condition=complete job/thunderid-registry-schema --timeout=5m
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" scale deployment/thunderid-deployment --replicas=1
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/front-gateway.yaml
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" rollout status deployment/thunderid-front --timeout=2m
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/edge.yaml
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" rollout status deployment/thunderid-deployment --timeout=5m
```

ThunderID exits when PostgreSQL is unreachable at start, and Kubernetes
restarts it. `kubectl rollout status` can therefore report success before the
issuer serves. Wait for the issuer's discovery document over HTTPS, not only
the rollout. Add `--resolve` when the issuer hostname is not in DNS.

```bash
for attempt in $(seq 60); do
  curl --fail --silent --cacert /absolute/private/qualification-root-ca.pem \
    --output /dev/null "$IDENTITY_ISSUER/.well-known/openid-configuration" && break
  [[ "$attempt" -lt 60 ]] || { printf 'issuer discovery is not served\n' >&2; false; }
  sleep 5
done
```

## Test a real token and browser session

For a machine client, the token driver signs a one-minute client assertion, requests a resource-bound
token, verifies its JWT signature, issuer, audience and expiry, then discards
it. It never prints the assertion, key, bearer token or response body.

```bash
NODE_EXTRA_CA_CERTS=/absolute/private/qualification-root-ca.pem \
IDENTITY_ISSUER="$IDENTITY_ISSUER" \
IDENTITY_CLIENT_ID=qualification-client \
IDENTITY_PRIVATE_JWK_FILE=/absolute/private/qualification-key/qualification-client.private.jwk \
IDENTITY_RESOURCE=urn:registry:qualification:breg \
IDENTITY_SCOPES='registry:directory:write' \
deploy/identity/qualify-oidc.sh
```

When the test DNS must remain unchanged, set
`IDENTITY_CONNECT_ADDRESS` and optionally `IDENTITY_CONNECT_PORT`. The driver
still sends and verifies TLS for the stable issuer hostname. The override
selects the test socket. Port 80 must not serve issuer discovery.

The browser driver is for the App Kit example and uses App Kit's installed
Playwright. For a `sessionApps` project, sign in through the Session
gateway's public origin instead. It opens App Kit and
follows its real Authorization Code with PKCE redirect. It signs in the synthetic
officer, waits for the callback and confirms App Kit created a server session.
The password stays in an owner-only file.

```bash
NODE_EXTRA_CA_CERTS=/absolute/private/qualification-root-ca.pem \
APPKIT_PROJECT=/absolute/registry-app-kit/project \
APPKIT_LIVE_URL=https://app.registry-qualification.test \
APPKIT_EXPECTED_ISSUER=https://identity.registry-qualification.test \
APPKIT_SYNTHETIC_USERNAME=qualification-officer \
APPKIT_SYNTHETIC_PASSWORD_FILE=/absolute/private/qualification-officer-password \
node deploy/identity/browser-login.mjs
```

When the stable hostnames are not in DNS, start a scoped SOCKS proxy to the
cluster and set `APPKIT_PROXY_SERVER`, `APPKIT_HOST_RESOLVER_RULES`, and
`APPKIT_TLS_SPKI`. The SPKI value is the base64 SHA-256 digest of the exact
test leaf certificate's public key. Chromium then accepts only that pinned private
certificate, rather than disabling certificate validation globally. The
driver first proves an anonymous `/api/model` request is refused with 401,
then proves the authenticated session and model read are allowed. It performs
no application write by default.

For restored-state acceptance, set `APPKIT_RETAINED_RECORD_IDS` to the
comma-separated synthetic contact UUIDs that must survive. After sign-in the
same browser session reads every retained record, creates and reads one new
`zone-a` contact, and requires a `403` for an otherwise identical `zone-b`
create. This mode intentionally writes one synthetic permitted record. Its
diagnostics contain only the retained and created record IDs and fixed phase
results. They never contain URLs, cookies, authorization codes, state, tokens,
response bodies or raw Playwright errors.

## Before a pilot

This profile is a test fixture. It keeps a synthetic password login
for `qualification-officer` with directory write access, and injects its
password into the serving Deployment. Before a pilot, change the following.

- Remove the `qualification-officer` user and its `QUALIFICATION_OFFICER_PASSWORD`
  reference from `identity-deployment.yaml`, then regenerate the resources.
- Rerun `prepare-material.sh` into a new folder. The receipt no longer lists
  `QUALIFICATION_OFFICER_PASSWORD`, so the generated `secretEnv` lists and
  schema Job no longer reference it.
- Delete the `qualification-officer-password` key from the fixture Secret.
- Replace the test hostnames, CA and App Kit client secret with your
  own. Connect staff sign-in to your institutional identity provider.

## Backup and restore inputs

A clean-target restore needs a transactionally consistent backup of all four
ThunderID PostgreSQL databases and both chart PVCs. The certificates PVC owns
ThunderID encryption and signing keys. The secrets PVC owns the direct-auth
secret. The certs archive contains `crypto.key`, `ecdsa-signing.cert`,
`ecdsa-signing.key`, `server.cert`, `server.key`, `signing.cert` and
`signing.key`. The secrets archive contains `direct_auth_secret`. Also retain
the ingress TLS leaf, key and pure CA. Retain the generated declarative bundle
and receipt, the registry schema and the public client JWK. Retain the
external admin, App Kit, synthetic user, PostgreSQL and CA inputs. The
machine client's private JWK is needed only when that synthetic client must
retain its identity.

A matching signing-key JWK thumbprint plus a fresh login proves signing-key
continuity and new authentication. When session retention is required, verify
that a pre-backup browser cookie resolves against the restored ThunderID and
App Kit state. Do this before the fresh login.

### Clean-target restored-state sequence

Wait until the PostgreSQL owner confirms all four identity databases are
restored and reachable with `sslmode=verify-full`. Repeat the `REVOKE` and
`GRANT` from the prerequisites on the restored databases. Recreate the referenced
Secrets and ConfigMaps from normalised fixture inputs, the PostgreSQL CA, the
augmented declarative bundle and the CA-signed issuer leaf. Preserve the
issuer hostname and callback exactly.

Prepare the digest-verified Restricted chart as above, apply
the rendered `manifests/network-policy.yaml` and
`manifests/postgres-network-policy.yaml`, then make a restore-only
copy. This prepares both durable claims and their runtime mounts independently
of `setup.enabled`. Keep the setup Job disabled during recovery.

```bash
deploy/identity/prepare-restored-state-chart.sh \
  /absolute/private/chart-restricted/thunderid \
  /absolute/private/chart-restored-state
```

Install the restore-only chart with zero serving replicas and setup disabled.
Its pre-install hooks create the two empty claims without changing restored
database state:

```bash
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml \
  /usr/local/lib/registry-stack/helm install thunderid \
  /absolute/private/chart-restored-state \
  --namespace "$IDENTITY_NAMESPACE" \
  --values deploy/identity/values.reference.yaml \
  --values /absolute/private/identity-k8s-material/helm/values.deployment.yaml \
  --values deploy/identity/values.restore-create.yaml \
  --wait --timeout 5m
```

With the Deployment still at zero, restore the complete certs archive into
`thunderid-certs-pvc` and the complete secrets archive into
`thunderid-secrets-pvc`, preserving ownership and mode. Confirm the expected
filenames listed above. Keep `setup.sh` and the fresh schema Job disabled
against restored state.

Start the retained state with setup still disabled, then expose only the
issuer front gateway through the HTTPS Ingress:

```bash
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml \
  /usr/local/lib/registry-stack/helm upgrade thunderid \
  /absolute/private/chart-restored-state \
  --namespace "$IDENTITY_NAMESPACE" \
  --values deploy/identity/values.reference.yaml \
  --values /absolute/private/identity-k8s-material/helm/values.deployment.yaml \
  --values deploy/identity/values.restored-state.yaml \
  --wait --timeout 5m
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/front-gateway.yaml
sudo k3s kubectl -n "$IDENTITY_NAMESPACE" rollout status deployment/thunderid-front --timeout=2m
sudo k3s kubectl apply -f /absolute/private/identity-k8s-material/manifests/edge.yaml
```

Before connecting App Kit or Session, wait for HTTPS discovery as above, then verify the exact issuer, HTTP
refusal, and the signing JWK thumbprint. Then issue a fresh synthetic machine
token and run the real browser driver. Prove a pre-backup browser cookie
separately when session retention is a restore acceptance criterion.
