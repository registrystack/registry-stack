# Deploy Registry Stack with Helm

This folder is a reference. It shows one way to run Registry Stack on a single
K3s server.

Keep existing Registry Coordinator cases, data and backups on the original
installation. Use its matching chart, operator and recovery guide. There is
no supported migration to Registry Flow. Start new Flow projects separately.
Flow is a single-office development preview. Its programs ship from v0.63.0.

It is outside the Registry Stack 1.0 compatibility promise. Release tags carry
this folder in the source tree, and no packaged chart is published as a release
artifact. Its values, templates, and scripts can change in any release with no
deprecation period. See the chart README for
[what CI tests and does not test](helm/registry-stack/README.md#tested-scope)
and
[what a supported Kubernetes profile requires](helm/registry-stack/README.md#what-a-supported-kubernetes-profile-requires)
([GH#497](https://github.com/registrystack/registry-stack/issues/497)). If your
institution requires Kubernetes, treat this chart as a starting point that you
own and rehearse install, upgrade, backup, restore, and node failure on your
own infrastructure before relying on it. For a first deployment, start from the
[Compose reference host](examples/business-registration/README.md), which Stack
release candidates that ship `registry-session` run against in the
`reference-host` workflow job.

Use the Registry Stack chart on Ubuntu 24.04 or 26.04 amd64 with K3s. On an existing Kubernetes cluster, give it the same inputs. The chart runs Base Registry Engine (BReg), Casework, Evidence, a prebuilt App Kit host, and Registry Session with its gateway in front of one service project's page and function host. Each component is opt-in. Use the same Stack release for the products, tools and clients in one installation.

Use v0.63.0 for fresh installations only. Keep earlier installations on their matching chart and recovery procedures.

The chart's `appVersion` gives the reference product image and tool versions. Read it with `helm show chart deploy/helm/registry-stack | yq -r '.appVersion'` from the repository root. Authenticate that release's manifest using the [release verification procedure](../release/VERIFY.md), then use the product image digests it lists. The local BReg values include the reference release's BReg digest. For v0.63.0 and later, replace it with [the two verified service image pins](helm/registry-stack/README.md#images-and-workload-security). Use this checkout for the chart, preparation scripts, and reference host image build. Full deployment with a release's published images and tools on the chart is not tested in CI. See [Tested scope](helm/registry-stack/README.md#tested-scope). For a source build, use the tools and product images from the same commit, push each image to a registry your cluster can pull from, and set its repository and digest in the values. Record the chart revision and the image digests with the installation.

The deployment commands use Python 3.11 or newer. Both Ubuntu releases provide a suitable Python version. The chart and scripts are tested with Helm 4 only. The install section installs a pinned Helm 4 binary.

## Plan one installation

Choose a namespace and release name, an HTTPS hostname for each public component, an institutional OIDC issuer, and an encrypted backup destination on another system. Start with one BReg registry per release. A partner can deploy additional registries as separate releases with their own names, credentials and storage.

Use PostgreSQL 17 with one database and distinct runtime and migration roles per product. On the shared reference PostgreSQL, revoke CONNECT on each product database from PUBLIC and grant it only to that product's roles. `prepare_local.py` does this for BReg. The single-server example runs PostgreSQL on the same server with a retained local volume. Reserve space for database, packages, audits and backup staging. Four cores, 8 GiB RAM and SSD storage are a starting point for a small registry. Size from the expected records, writes and enabled components before accepting traffic.

The single-server preparation stores retained application volumes below `/var/lib/registry-stack/storage`. When the server has a dedicated data filesystem, mount it there persistently before running `prepare_local.py`. Otherwise those volumes use the operating-system filesystem.

| Component | Deployment input |
| --- | --- |
| BReg | Shared runtime and tools images, sealed BReg package, runtime config and audit claim |
| Casework | Same shared images, sealed package, separate PostgreSQL database and audited producer and reviewer identities |
| Evidence | Same shared images, sealed bundle, retained authority and audit, and an institution-operated Vault Transit signer reached through the chart's Transit proxy. Evidence in this chart cannot serve without it. |
| Evidence OpenID4VP verifier | Shared runtime image, separate credentials, audit volume and network policy |
| App Kit | Partner-built OCI image with matching Stack client, host config, PostgreSQL state and its OIDC client |
| Session and gateway | Session image from the same commit or release, a pinned Envoy image, and a runtime file and gateway generated from the [Compose reference host](examples/business-registration/README.md) source with `one_host_config.py` |
| Page and function host | Partner-built OCI image of the reference host and a frozen preview bundle claim |
| Notifications | Same shared images, a sealed package, a PostgreSQL database, machine clients and the institution's mail relay |
| Document Store | Same shared images, sealed package, its own PostgreSQL database and machine clients, the institution's content verifier, and optional S3-compatible storage |
| Optional object storage | Operator-owned S3-compatible service. See the [SeaweedFS profile](examples/seaweedfs/README.md). |
| Extension endpoints | Partner-built OCI images. Bind their names and paths in the chart's `extensions` values and deploy them as a [separate release of the same chart](examples/intake-status/README.md). |

Booking, Discovery, Document Generation and Flow also use the shared images from v0.63.0. The experimental `registry-mcp` and `confirmation` services and the Evidence OID4VCI service use the shared runtime image. Run each in a separate container with its own secrets and network rules. None of these services has a module in this chart. Check the selected release manifest for Adapter binaries or images and any other additional services.

## Install one Ubuntu server

Decide now whether you may add servers later. A server installed without a private API DNS name can never join a cluster, because the bootstrap records its inputs and refuses changed ones. Pass the name now if you might expand. The name must already resolve to the server or to an operator-provided load balancer. The bootstrap installs a pinned K3s version. You do not choose it.

On the new server, from a checkout of that commit, install K3s and Helm. Add the API DNS name after `--install` if you need it.

```bash
sudo bash deploy/bin/bootstrap-k3s.sh --install
sudo bash deploy/bin/install-helm.sh /usr/local/lib/registry-stack
sudo k3s kubectl -n kube-system wait --for=create job/helm-install-traefik --timeout=3m
sudo k3s kubectl -n kube-system wait --for=condition=complete job/helm-install-traefik --timeout=5m
sudo k3s kubectl apply -f deploy/k3s/traefik-https.yaml
sudo k3s kubectl -n kube-system rollout status deployment/traefik --timeout=3m
```

The bootstrap waits only for the node to be ready. K3s installs Traefik afterwards through a Job, so the two `wait` commands make the rollout check start after that Job exists and has finished. Applying the configuration restarts Traefik, so the last command waits for the new rollout. If a command reports that the resource is not found, wait a minute and run it again.

Point the application DNS names at the ingress address. Permit inbound 80 and 443 only, 80 for the HTTPS redirect. Admit everything else, SSH and the Kubernetes API included, from the administrative network only. Install a certificate trusted by your clients and include any issuing intermediates. Use an existing certificate renewal mechanism and replace the TLS Secret before expiry. The chart uses the ingress controller for TLS termination. Choose a controller or load balancer policy that drops or redirects HTTP before it can reach an application.

### Prepare and start BReg

Do this step on a build workstation, not the server. Install the `bregctl` built from the same commit or release, and Docker, `jq`, `yq` (v4) and OpenSSL. The [BReg package and runtime instructions](https://docs.registrystack.org/operate/breg/#check-test-package) explain each command. Work in a private directory that holds your serving `runtime.yaml`, and set `PROJECT` to the absolute path of the registry project.

For the business-registration project that [Serve a service project through Session](#serve-a-service-project-through-session) adds, `PROJECT` is the `project/` directory of the preview copy that section names, and `runtime.yaml` comes from the Compose reference host's [`breg-runtime.yaml`](examples/business-registration/breg-runtime.yaml). Run that section's `one_host_config.py` command first, in this directory. Its `one-host/breg-runtime.yaml` carries the chart's fixed paths and the public and issuer origins you pass. Then set this installation's instance and database IDs and the role names `prepare_local.py` creates:

```bash
yq '.identity.instanceId = "directory" | .identity.databaseId = "directory-db"
  | .database.roles = {"runtime": "registry_runtime", "migration": "registry_migration"}' \
  one-host/breg-runtime.yaml > runtime.yaml
```

```bash
umask 077
PROJECT=/absolute/path/to/project
bregctl check "$PROJECT" --runtime-config "$PWD/runtime.yaml" --posture production --require-package-closure
```

`bregctl test` needs two things this server does not have yet: a PostgreSQL 17 database you delete afterwards, and tokens for the journey's authorisation bindings. No issuer is running yet, so the test uses a copy of `runtime.yaml` whose issuer reads a static JWKS for a synthetic signing key. Keep that key, the copy and the database off the server, and never point them at the installation's database.

Start a disposable PostgreSQL on the workstation's loopback, with the image the chart's PostgreSQL uses. Pick a free local port for `PG_PORT`:

```bash
T="$PWD/schema-test"
install -d -m 0700 "$T" "$T/secrets" "$T/package"
PG_PORT=55432
PG_PASSWORD=$(openssl rand -hex 24)
docker run --detach --rm --name breg-schema-test -p "127.0.0.1:$PG_PORT:5432" \
  -e POSTGRES_PASSWORD="$PG_PASSWORD" \
  docker.io/library/postgres@sha256:ff87138949ad9a46f32ff23bd6852b52ce024a13dffe9b4087be98292cdd3b4f
until docker exec breg-schema-test pg_isready -U postgres -h 127.0.0.1; do sleep 1; done
DB=127.0.0.1:$PG_PORT
RUNTIME_ROLE=$(yq '.database.roles.runtime // "registry_runtime"' runtime.yaml)
MIGRATION_ROLE=$(yq '.database.roles.migration // "registry_migration"' runtime.yaml)
printf 'postgresql://postgres:%s@%s/postgres' "$PG_PASSWORD" "$DB" > "$T/admin-database-url"
printf 'postgresql://%s:%s@%s/registry_breg_test' "$RUNTIME_ROLE" "$(openssl rand -hex 24)" "$DB" > "$T/secrets/runtime-database-url"
printf 'postgresql://%s:%s@%s/registry_breg_test' "$MIGRATION_ROLE" "$(openssl rand -hex 24)" "$DB" > "$T/secrets/migration-database-url"
openssl rand -hex 32 | tr -d '\n' > "$T/secrets/audit-key"
openssl rand -hex 32 | tr -d '\n' > "$T/secrets/cursor-key"
unset PG_PASSWORD
```

The two URLs use the role names `database.roles` in `runtime.yaml` sets, or the guide's `registry_runtime` and `registry_migration`. Copy into `$T/secrets` any other secret file `runtime.yaml` references, with a test value where you can. Make the test copy of the runtime file. It keeps everything else from the serving file, so the test checks the same issuer, audience and clients:

```bash
T="$T" yq '.identity.databaseId = "directory-schema-test"
  | .listener.bind = "127.0.0.1:0"
  | .database.transport = "loopback-plaintext" | del(.database.caBundleRef)
  | .secretProviders.file.root = strenv(T) + "/secrets"
  | .package.root = strenv(T) + "/package" | del(.package.expectedDigest)
  | .audit.path = strenv(T) + "/audit.jsonl"
  | .authentication.oidc.issuers[].jwksSource = {"type": "static", "documentRef": "secret:file/oidc-jwks"}' \
  runtime.yaml > "$T/runtime.yaml"
```

Make the synthetic signing key, its JWKS and one test token. The token's claims must pass the serving file's issuer rules and the package's authorisation bindings: `iss` is the issuer, `aud` the audience, `client_id` one of `allowedClients`, `scope` the scope the journeys need, `sub` the principal the project's test fixtures act as (otherwise `test` refuses the fixture authority reference), and any claim the package reads, as [What a token must carry](https://docs.registrystack.org/operate/breg/#what-a-token-must-carry) lists. The block reads the issuer, audience and client from `runtime.yaml`, and takes the principal, scope and claims from the business-registration project's `tests/journeys.yaml`: its steps act as `sub` `00000000-0000-4000-8000-000000000201` with scope `registry:business:register`, actor kind `human` and the direct claim `registry_office: central`. For another project, use its journeys' values. This sketch signs RS256, so it needs `allowedAlgorithm: RS256`:

```bash
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$T/signing.key"
N=$(openssl rsa -in "$T/signing.key" -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)
printf '{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"schema-test","n":"%s","e":"AQAB"}]}' "$N" \
  > "$T/secrets/oidc-jwks"
ISSUER=$(yq -e '.authentication.oidc.issuers[].issuer' runtime.yaml)
AUDIENCE=$(yq -e '.authentication.oidc.issuers[].audience' runtime.yaml)
CLIENT=$(yq -e '.authentication.oidc.issuers[].allowedClients[0]' runtime.yaml)
NOW=$(date +%s)
HEADER=$(printf '{"alg":"RS256","kid":"schema-test","typ":"at+jwt"}' | b64url)
CLAIMS=$(jq -cn --argjson now "$NOW" --arg iss "$ISSUER" --arg aud "$AUDIENCE" --arg client "$CLIENT" '{
  iss: $iss, aud: $aud, client_id: $client, azp: $client,
  sub: "00000000-0000-4000-8000-000000000201", scope: "registry:business:register",
  registry_actor_kind: "human", registry_office: "central",
  iat: $now, exp: ($now + 1800), jti: "schema-test-1"}' | b64url)
SIGNATURE=$(printf '%s.%s' "$HEADER" "$CLAIMS" | openssl dgst -sha256 -sign "$T/signing.key" -binary | b64url)
printf '%s.%s.%s' "$HEADER" "$CLAIMS" "$SIGNATURE" > "$T/secrets/test-token"
```

Bind every journey step to that token. When journeys act as different people, make one token per principal and bind each step to its own:

```bash
yq -o=json "$PROJECT/tests/journeys.yaml" | jq '{
  apiVersion: "id.registrystack.org/formats/breg/schema-test-credentials/v1",
  kind: "BRegSchemaTestCredentials",
  bindings: [.journeys[] as $journey | $journey.steps[] | {journeyId: $journey.id, stepId: .id,
    credential: {type: "bearer", tokenRef: "secret:file/test-token"}}]}' > "$T/credentials.yaml"
```

Provision the test database, run the test, then build the package from its receipt. `bregctl package --format json` reports the digest as `packageDigest`. Save it next to the package as `package-digest`, and pin it as `package.expectedDigest` in the serving `runtime.yaml`, which the chart requires to equal `breg.package.expectedDigest`. The last `provision` prints the plan for the finished package without connecting. BReg runs each access profile under its own PostgreSQL role, and `policy-roles.json` lists those roles for `prepare_local.py` to create:

```bash
bregctl provision "$PROJECT" --posture production --runtime-config "$T/runtime.yaml" --admin-url-file "$T/admin-database-url"
bregctl test "$PROJECT" --posture production --runtime-config "$T/runtime.yaml" \
  --credentials "$T/credentials.yaml" --output "$T/receipt.json"
bregctl package "$PROJECT" --posture production --test-receipt "$T/receipt.json" \
  --output "$PWD/build" --format json > package-report.json
cp -R build/package package
jq -er '.packageDigest' package-report.json > package-digest
DIGEST=$(cat package-digest) yq -i '.package.expectedDigest = strenv(DIGEST)' runtime.yaml
bregctl provision --package "$PWD/build/package" --posture production \
  --runtime-config "$T/runtime.yaml" --print-sql --format json \
  | jq -e '[.statements[] | select(.step == "role.policy") | .sql
      | capture("CREATE ROLE \"(?<role>[^\"]+)\"").role]' > policy-roles.json
docker stop breg-schema-test
```

`test` refuses a database it already used. To run it again, start a new container. Stopping the container deletes the database, because it ran with `--rm`. Delete `schema-test/` once the package is built: it holds the synthetic key. The [Compose reference host](examples/business-registration/README.md#prepare-the-breg-deployment-inputs-manually) prepares the same test inputs for the reference project. Copy the sealed `package/` root, its digest, `policy-roles.json` and the serving `runtime.yaml` to the server.

A plain `tar` on macOS adds `._*` files and extended attributes to the archive. Make the archive without them, then copy it to the server.

```bash
COPYFILE_DISABLE=1 tar --no-xattrs -cf breg-inputs.tar package package-digest policy-roles.json runtime.yaml
scp breg-inputs.tar admin@server.example.org:
```

On the server, unpack it into the private directory and check the package against its checksums.

```bash
sudo install -d -m 0700 /srv/registry-directory/inputs
sudo tar --no-same-owner -xf breg-inputs.tar -C /srv/registry-directory/inputs
rm breg-inputs.tar
sudo sh -c 'cd /srv/registry-directory/inputs/package && sha256sum -c --quiet SHA256SUMS'
```

Copy [the example values](examples/local-breg/values.json) into that directory as `values.json`. Set the hostname, package digest, versioned input names and namespace selectors for your installation. From v0.63.0, remove `breg.image` from the example and supply `serviceRuntime` and `serviceTools` with the verified `repository` and `digest` of each image. For earlier individual images, pin `breg.image` to the matching release or your own verified build. `prepare_local.py` uses this layout.

| Path inside the private input directory | Contents |
| --- | --- |
| `values.json` | Helm bindings with no credential values |
| `runtime.yaml` | BReg runtime file with the [chart's fixed listener and mount paths](helm/registry-stack/README.md#breg-input-contract), exact issuer, audience and clients, and stable database and instance IDs |
| `package/` | Closed package reported by the matching release of `bregctl package` |
| `policy-roles.json` | Policy role names `bregctl provision` prints for that package |
| `breg-runtime/` | `runtime-database-url`, `database-ca`, `audit-key`, `cursor-key`, and any other reviewed runtime files |
| `breg-migration/` | `migration-database-url` and any files needed only by migration Jobs |
| `pg-server.crt`, `pg-server.key` | PostgreSQL server certificate with the Service DNS name and matching key |
| `pg-bootstrap` | A random, owner-only initial PostgreSQL administrative password file |
| `ingress.crt`, `ingress.key` | HTTPS server certificate chain and key for BReg |

Create the certificates, keys and passwords on the server. You choose the two role passwords. `prepare_local.py` sets them on the PostgreSQL roles. Hexadecimal passwords need no URL encoding. Replace `directory` with your namespace. Run the block as root, for example from `sudo -i`, so that only root can read the files.

```bash
IN=/srv/registry-directory/inputs
umask 077
install -d -m 0700 "$IN" "$IN/breg-runtime" "$IN/breg-migration"

# Private CA for PostgreSQL. The CA certificate is the database trust root.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$IN/pg-ca.key"
openssl req -x509 -new -key "$IN/pg-ca.key" -sha256 -days 3650 \
  -subj "/CN=Registry PostgreSQL CA" -out "$IN/breg-runtime/database-ca"

# PostgreSQL server certificate for its Service DNS name.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$IN/pg-server.key"
openssl req -new -key "$IN/pg-server.key" -subj "/CN=registry-postgres" -out "$IN/pg-server.csr"
printf 'subjectAltName=DNS:registry-postgres.directory.svc.cluster.local\n' > "$IN/pg-server.ext"
openssl x509 -req -in "$IN/pg-server.csr" -CA "$IN/breg-runtime/database-ca" -CAkey "$IN/pg-ca.key" \
  -CAserial "$IN/pg-ca.srl" -CAcreateserial -days 365 -sha256 -extfile "$IN/pg-server.ext" -out "$IN/pg-server.crt"

# Keys and passwords. Files carry no trailing newline.
openssl rand -hex 32 | tr -d '\n' > "$IN/pg-bootstrap"
openssl rand -hex 32 | tr -d '\n' > "$IN/breg-runtime/audit-key"
openssl rand -hex 32 | tr -d '\n' > "$IN/breg-runtime/cursor-key"
RUNTIME_PASSWORD=$(openssl rand -hex 24)
MIGRATION_PASSWORD=$(openssl rand -hex 24)
URL_HOST=registry-postgres.directory.svc.cluster.local:5432/registry_breg
printf 'postgresql://registry_runtime:%s@%s' "$RUNTIME_PASSWORD" "$URL_HOST" > "$IN/breg-runtime/runtime-database-url"
printf 'postgresql://registry_migration:%s@%s' "$MIGRATION_PASSWORD" "$URL_HOST" > "$IN/breg-migration/migration-database-url"
unset RUNTIME_PASSWORD MIGRATION_PASSWORD
```

Every file in `breg-runtime/` and `breg-migration/` becomes a key of a Kubernetes Secret, so keep other files out of those folders. Move `pg-ca.key` off the server once the certificate is issued, and keep it with your other CA keys.

For the HTTPS certificate, use one issued by a CA your clients trust. Save its chain as `ingress.crt` and its key as `ingress.key`. A self-signed certificate works for a test, but clients will refuse it. Make one in the same root shell. The `subjectAltName` extension is required, because clients ignore the common name.

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 30 \
  -subj "/CN=directory.example.org" -addext "subjectAltName=DNS:directory.example.org" \
  -keyout /srv/registry-directory/inputs/ingress.key -out /srv/registry-directory/inputs/ingress.crt
```

Keep credential and private-key files owner-only. The two database URLs name `registry_runtime` and `registry_migration`, respectively, on `registry-postgres.<namespace>.svc.cluster.local:5432/registry_breg`. Encode any reserved characters in passwords as URL components. Put the PostgreSQL CA in `breg-runtime/database-ca`. Reference it from the `database.caBundleRef` field of the BReg `runtime.yaml`. That field is part of the BReg runtime file, not a chart value. If the OIDC issuer uses a private CA, also supply its CA with the chart's `breg.caBundleKey`. Configure the issuer's exact HTTPS origin and a network policy that admits the actual issuer endpoint. On K3s, traffic to a Service can be matched at its destination Pod and target port.

The example values admit only PostgreSQL. Helm replaces a list as a whole, so add the issuer rule to `breg.networkPolicy.dependencyEgress` and keep the PostgreSQL rule. This rule admits an issuer at one address on port 443:

```json
{
  "to": {"ipBlock": {"cidr": "203.0.113.10/32"}},
  "ports": [{"port": 443, "protocol": "TCP"}]
}
```

When the issuer runs in this cluster behind its own ingress, as the [ThunderID reference](identity/README.md) does, three settings work together:

- `breg.hostAliases` maps the issuer's HTTPS host name to the ClusterIP of the ingress controller's Service, so BReg reaches it inside the cluster. Read it with `kubectl -n kube-system get service traefik -o jsonpath='{.spec.clusterIP}'`.
- `breg.caBundleKey` names the issuer's CA in `breg-runtime/`, unless clients already trust it.
- The egress rule admits the ingress controller's Pods at their target port, not the Service port. K3s Traefik serves HTTPS on Pod port 8443:

```json
{
  "to": {
    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}
  },
  "ports": [{"port": 8443, "protocol": "TCP"}]
}
```

Session uses the same three settings: `session.hostAliases`, `session.caBundleKey` and `session.networkPolicy.dependencyEgress`.

Pass the `--database-id` below the same value as `identity.databaseId` in `runtime.yaml`. The claim check refuses an install when the two differ. Pass `--operator-reference` with the change or ticket reference for this installation. BReg records a keyed hash of it with the first activation, so its runtime audit profile must be keyed. Running `install` again later, for example to reopen after `stop`, activates nothing and needs no reference.

Install in three steps, in this order. First prepare the database, storage and inputs:

```bash
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/prepare_local.py \
  --kube-context default --namespace directory --release directory \
  --inputs /srv/registry-directory/inputs
```

Then start the issuer. The `install` below runs BReg's doctor check, which refuses with `startup.oidc.refused` unless the issuer is reachable, trusted and publishing keys. The [ThunderID reference](identity/README.md) uses the PostgreSQL that `prepare_local.py` just created. Wait until the issuer's discovery document answers over HTTPS. Then install BReg:

```bash
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
  --helm-bin /usr/local/lib/registry-stack/helm --kube-context default \
  --namespace directory --release directory --database-id directory-db \
  --values /srv/registry-directory/inputs/values.json \
  install --operator-reference CHANGE-1234

curl --fail https://directory.example.org/ready
```

`prepare_local.py` prepares the local database and retained storage, then stages immutable named inputs. `install` checks the BReg plan, applies the exact initial package, verifies the ledger and doctor report, and starts serving. Reuse the same inputs to retry. If the doctor check refused because the issuer was not ready, the initial activation is already recorded: start the issuer and run the same `install` again, which activates nothing new. Use a new package claim and versioned input names for a changed package.

Before DNS exists, send the check to the server's address. Add `--cacert /srv/registry-directory/inputs/ingress.crt` for a self-signed certificate.

```bash
curl --fail --resolve directory.example.org:443:<address> https://directory.example.org/ready
```

Register the exact clients in your identity provider and return the claims the package requires. Test with one allowed and one denied request before opening the service. The [ThunderID reference](identity/README.md) illustrates the identity contracts with synthetic users and secrets. Its ThunderID namespace is `registry-identity-qualification`, separate from the product namespace (`directory` in this guide).

### Enable other components

Prepare their database, immutable configuration, Secrets and retained claims using the [chart inputs](helm/registry-stack/README.md). Use the product operation Jobs before enabling traffic for Casework or Evidence. The [Casework and Evidence checks](examples/casework-evidence/README.md) show those sequences with synthetic data. Evidence also needs a Vault Transit signer reached through the chart's Transit proxy. It will not serve without one.

For App Kit, apply the state schema as its database owner and use the chart's documented host config paths. A runtime client gets only its own narrow role, audience and scope. Treat a generated App Kit UI model as an input to the image build and host configuration.

PostgreSQL admits only Pods labelled `registrystack.org/database-client: "true"`. The chart sets that label on BReg, Casework, Notifications, the Document Store, App Kit and Session. Anything else that connects to the database needs its own NetworkPolicy, as [`identity/postgres-network-policy.yaml`](identity/postgres-network-policy.yaml) does.

### Seed a deployed synthetic registry

After install and readiness checks, submit the synthetic records using the
published Actions of your deployed BReg package. Obtain a token through the
configured issuer flow for the project's seed actor. For a human Action,
sign in as that actor through the application's normal flow. For automation,
use a dedicated issuer client only if the deployed BReg profile grants that
client the required Action. The synthetic tokens used to test a package against
a disposable database belong to that test environment.

Resolve fixture identities to the subjects assigned by the deployed issuer
before preparing the Action inputs. Submit each input through the application's
signed-in route or the authorised BReg Action endpoint. Keep a stable
`Idempotency-Key` per seed submission and retry uncertain results with the
same actor, key and complete Action request, including any required target
conditions. Where an Action returns Record identifiers, retain them for later
steps. Confirm the seeded data through the intended read profile. Repeat
the process only on deployments reserved for synthetic data.
[See the Action and retry example.](https://docs.registrystack.org/configure/breg/#register-and-transfer-a-facility)

## Serve a signed-in page without service functions

Use this manual preparation path and install a standalone page via Helm. For a
release that includes BReg, you can pass the manually prepared inputs to the
ordinary [Stack operator install](#prepare-and-start-breg) with
`--values`. The reviewed bundle workflow requires a BReg project and generates
its own Session files. A reviewed bundle for a page-only service with BReg
would need to generate and review the container-private Session runtime and
matching Envoy gateway, verify the page upstreams against the service, and
bind the empty-function manifest and deployment values. Use the manual path
for this recipe.

Use your service's exported preview bundle with an empty `functions` array
in its manifest. Follow the [host build and bundle digest steps](#build-and-pin-the-reference-host)
with your own preview project, using the reference host Dockerfile from this
checkout. Pin the resulting host image digest. Upgrading an existing
page-only deployment to v0.56.1 also needs a v0.56.1 host, the published
`functions-host` image or one rebuilt from the v0.56.1 checkout, with its
digest re-pinned, because a host built from v0.56.0 exits at startup without a
functions door.

Start with your service's Session runtime file. In its `listener` block,
explicitly declare `networkExposure`. Define each page with its `signIn`,
upstream cluster and prefix rewrite. Use `/run/session-secrets` for the
runtime's file secret provider and the Session audit claim at
`/var/lib/session` for its audit file. Set `RELEASE` to the checkout,
`SESSION_BIN` to the matching Session CLI, `SERVICE_SESSION` to the runtime
file and `INPUTS` to the private input directory. With TLS terminated at
the ingress, generate the two files with:

```bash
umask 077
python3 "$RELEASE/deploy/one_host_config.py" \
  --session-bin "$SESSION_BIN" --source "$SERVICE_SESSION" --chart-pages \
  --listen 127.0.0.1:8443 --upstream pages=127.0.0.1:8200 \
  --upstream account-pages=127.0.0.1:8201 --output "$INPUTS/one-host"
```

This example has two page clusters, `pages` and `account-pages`. Give each
cluster a distinct Session Pod loopback relay port in the command and values.
Both routes reach the same application Service port 9200. Its relay forwards
to the page host on the application Pod's loopback at port 8200. For a single
page cluster, omit the second entry in both places. If the service has product
routes, the chart accepts served `breg` and `casework` targets. Set a distinct
Session relay port for each such route and enable the target workload.

Create the release namespace before provisioning claims. Archive the bundle
directory and the generated `one-host` directory together. Unpack on the
server and use the [claim preparation steps](#provision-the-session-audit-and-bundle-claims).
Use the [Session Secret and ingress TLS steps](#provide-session-secrets-and-ingress-tls)
to create the ConfigMap, runtime Secret and TLS Secret. The ConfigMap
`directory-session-v1` holds `session.yaml` and `envoy.json` from
`$SESSION_IN/one-host`. Use the secret file names your runtime refers to in
the runtime Secret `directory-session-v1`, and the HTTPS ingress certificate
in `apply-tls`. Supply the issuer's CA in the runtime Secret and set
`session.caBundleKey` if it uses a private CA. Session also needs its own
PostgreSQL database and the four database and sealing files those steps
list. When this server runs the PostgreSQL of
[Prepare and start BReg](#prepare-and-start-breg), `prepare_local.py` creates
the database as described there. Otherwise create it on your own PostgreSQL,
owned by a migration role, with a runtime role that may only connect, and add
that server to `session.networkPolicy.dependencyEgress`.

Save these settings as `values.json`. Substitute your image and bundle
digests, HTTPS origin, ingress selectors and issuer address. The bundle
digest is the bare 64-character digest from the export report.

```json
{
  "staging": {"image": {
    "repository": "docker.io/library/busybox",
    "digest": "sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
  }},
  "envoy": {"image": {
    "repository": "docker.io/envoyproxy/envoy",
    "digest": "sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed"
  }},
  "session": {
    "enabled": true,
    "serve": true,
    "image": {"repository": "ghcr.io/registrystack/registry-session", "digest": "sha256:<session digest>"},
    "runtimeConfig": {"configMapName": "directory-session-v1"},
    "runtimeSecrets": {"secretName": "directory-session-v1"},
    "audit": {"existingClaim": "directory-session-audit"},
    "gateway": {"config": {"configMapName": "directory-session-v1"}},
    "upstreams": [
      {"cluster": "pages", "listenPort": 8200, "target": "pages"},
      {"cluster": "account-pages", "listenPort": 8201, "target": "pages"}
    ],
    "ingress": {
      "enabled": true,
      "className": "traefik",
      "host": "apply.example.org",
      "tls": {"secretName": "apply-tls"}
    },
    "networkPolicy": {
      "ingress": [{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}
      }],
      "dependencyEgress": [
        {"to": {"ipBlock": {"cidr": "203.0.113.10/32"}}, "ports": [{"port": 443, "protocol": "TCP"}]}
      ]
    }
  },
  "application": {
    "enabled": true,
    "serve": true,
    "publicOrigin": "https://apply.example.org",
    "image": {"repository": "registry.example.org/directory/page-host", "digest": "sha256:<host digest>"},
    "bundle": {"existingClaim": "directory-bundle-v1", "expectedDigest": "<bundle digest>"}
  }
}
```

Set `SESSION_IN` to the directory holding the staged inputs and `NS` to the
release namespace. Add the exact manifest from the exported bundle and install:

```bash
jq --rawfile manifest "$SESSION_IN/bundle/manifest.json" \
  '.functions.manifest = $manifest' values.json > values-with-manifest.json
helm upgrade --install directory "$RELEASE/deploy/helm/registry-stack" \
  --namespace "$NS" --values values-with-manifest.json
kubectl -n "$NS" rollout status deployment/directory-registry-stack-session --timeout=3m
kubectl -n "$NS" rollout status deployment/directory-registry-stack-application --timeout=3m
```

Omit the function upstream, connection mappings, and proxy readiness check.
The page-only application admits traffic from Session and has an empty egress
policy. Open a protected page while signed out and confirm that it redirects
to sign-in. Sign in with an authorised account and check the page and its assets.

## Serve a service project through Session

Use [Generate and review a Helm service bundle](#generate-and-review-a-helm-service-bundle) to prepare the files for this installation.

This walkthrough adds the business-registration service project (the [Compose reference host](examples/business-registration/README.md)'s project) to the single server: Registry Session and its gateway as the public front, and the page and function host behind it. The chart's [Session, gateway and application input contract](helm/registry-stack/README.md#session-gateway-and-application-input-contract) defines each input. The path-gated `chart-cluster` CI job runs `deploy/helm/registry-stack/tests/cluster/run-one-host.sh` as a serving smoke on a disposable single-node K3s cluster in k3d (Traefik disabled) with CI-profile binaries built from the same commit. ThunderID and PostgreSQL run in Compose outside the cluster, where BReg and Casework databases are provisioned. `stack_operator.py` installs the release (running the BReg plan, initial apply, status, and doctor Jobs), checks status, stops the release, and reopens it with `install`. Through `kubectl port-forward`, the run probes signed-out refusals, the sign-in redirect, a browser business-registration and Casework review-door journey, and function egress (`prove-egress.sh`) with NetworkPolicy enabled. It then runs a chart-only Helm upgrade with unchanged values and checks that `install` and `stop` refuse the stale bundle while retaining the Helm revision, which is distinct from a release-to-release upgrade. The chart contract tests render every operator Job from these one-host values, including the successor plan and apply. See [Tested scope](helm/registry-stack/README.md#tested-scope) for exact triggers and limitations. The examples use the namespace and release `directory`, the public origin `https://apply.example.org` and the issuer `https://identity.example.org`.

Add the Session and application values below to `values.json` before the first `install`. `install` refuses changed inputs for an existing release. To add them to a running installation, run `upgrade` with the changed `values.json`, as [Upgrade a release](OPERATIONS.md#upgrade-a-release) describes; it keeps the active package and activates nothing.

### Build and pin the reference host

On the build workstation, work in a private directory. Set `RELEASE` to the absolute path of a checkout of the same commit or release, and `PREVIEW` to a copy of its `products/platform/examples/service-previews/business-registration` with the client archive in place, as the [Compose reference host](examples/business-registration/README.md) describes, and `BREGCTL` to the matching `bregctl`, which the export uses. Export the preview bundle and build the host image. Push the image to a registry the server can pull from, and pin it by digest:

```bash
umask 077
export RSTACK_BREGCTL_BIN="$BREGCTL"
npm --prefix "$PREVIEW" ci
rstack --format json dev export-preview "$PREVIEW" --output "$PWD/bundle" | tee export.json
BUNDLE_SHA256=$(jq -er 'select(.status == "exported") | .bundleDigest' export.json)
HOST=registry.example.org/directory/business-host:1
docker build --platform linux/amd64 --tag "$HOST" "$RELEASE/deploy/examples/business-registration"
[[ "$(docker run --rm --network none --platform linux/amd64 \
  --mount "type=bind,source=$PWD/bundle,target=/run/bundle,readonly" "$HOST" --digest /run/bundle)" == "$BUNDLE_SHA256" ]]
docker push "$HOST"
docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$HOST"
```

The `[[ ... ]]` line fails unless the host computes the bundle digest the export reported. The last command prints `registry.example.org/directory/business-host@sha256:...`. Record that digest and `BUNDLE_SHA256` for `values.json`.

From v0.56.1, `application.image` can instead be
`ghcr.io/registrystack/functions-host` at the digest in the verified release
manifest (Linux amd64, default UID and GID 65532), in place of the
`docker build` and `docker push` steps, and the chart's
`application.securityContext` still decides the workload UID.

Generate the Session runtime file and its gateway from the Compose source with the matching `registry-session`, together with the chart's copies of the Compose BReg runtime file and identity deployment. The ingress controller terminates TLS, so generate without TLS and with the public HTTPS origin. If you already ran this for [Prepare and start BReg](#prepare-and-start-breg), reuse that `one-host/`: the command refuses an existing output directory.

```bash
umask 077
python3 "$RELEASE/deploy/one_host_config.py" --session-bin /path/to/registry-session \
  --source "$RELEASE/deploy/examples/business-registration/session.yaml" \
  --breg-runtime "$RELEASE/deploy/examples/business-registration/breg-runtime.yaml" \
  --identity-deployment "$RELEASE/deploy/examples/business-registration/identity-deployment.yaml" \
  --chart-functions-door --public-origin https://apply.example.org --issuer-origin https://identity.example.org \
  --listen 127.0.0.1:8443 --upstream registry=127.0.0.1:8100 \
  --upstream pages=127.0.0.1:8200 \
  --output "$PWD/one-host"
```

`one-host/` then holds `session.yaml` and `envoy.json` for the Session ConfigMap, `breg-runtime.yaml`, from which [Prepare and start BReg](#prepare-and-start-breg) makes `runtime.yaml`, and `identity-deployment.yaml` with the public origin in its client redirects, the deployment file the [ThunderID reference](identity/README.md) generates the issuer from. Each source file must name `session.yaml`'s origins in the members that hold them, so a file from another deployment is refused: BReg's `listener.publicOrigin`, the `issuer` of each entry under `authentication.oidc.issuers`, and each session app's `origin`, `redirectUris` and `postLogoutRedirectUris`. Write `listener.publicOrigin`, each `issuer` and each `origin` as one value on its own line, each redirect list as a one-line list or a block list of URIs (a block list when a URI holds a comma), and each issuer entry as a block mapping with its `issuer`. The generator refuses the file, naming the line, when one of these members is written another way: as a list where one value belongs, one value where a list belongs, an empty or nested list, or with an anchor, alias, tag, flow mapping, quoted key, wrapped value or inline comment. Other malformed YAML may be refused without a line number, or left to the release's own checks named below. Every other line of an issuer entry must also be plain block YAML, and a second document anywhere in the file is refused the same way. The generator also refuses the file when an issuer entry has no `issuer`, when the file has no `listener.publicOrigin`, or when a session app has no `origin` or one of its redirect lists. The generator reads these members line by line, the way the examples write them, to catch a file copied from another deployment. It is not a YAML validator, so check the generated files with the matching release's own tools before you apply them: `bregctl check` with `--runtime-config` for the BReg runtime file, as [Prepare and start BReg](#prepare-and-start-breg) does, and `rstack identity check` for the identity deployment, as the [ThunderID reference](identity/README.md#generate-exact-identity-resources) shows.

Copy the bundle and the generated files to the server as for BReg. The archive holds no secrets: you create them on the server below.

```bash
COPYFILE_DISABLE=1 tar --no-xattrs -cf session-inputs.tar bundle one-host
scp session-inputs.tar admin@server.example.org:
```

### Provision the Session audit and bundle claims

On the server, unpack the inputs, then create the two claims the chart mounts: `session.audit`, which Session writes as UID 65532, and `application.bundle`, which holds the frozen bundle read-only for the host's UID 1000. They follow the layout `prepare_local.py` uses for BReg: local volumes below `/var/lib/registry-stack/storage/<namespace>/<claim>`, bound to this node. Give the bundle claim a versioned name, because a changed bundle needs a new claim.

```bash
SESSION_IN=/srv/registry-directory/session
NS=directory
NODE=$(hostname -s)
STORE=/var/lib/registry-stack/storage/$NS
sudo install -d -m 0700 "$SESSION_IN"
sudo tar --no-same-owner -xf session-inputs.tar -C "$SESSION_IN"
rm session-inputs.tar
sudo k3s kubectl get node "$NODE"
sudo install -d -m 0700 -o 65532 -g 65532 "$STORE/directory-session-audit"
sudo install -d -m 0700 -o 1000 -g 1000 "$STORE/directory-bundle-v1"
sudo cp -R "$SESSION_IN/bundle/." "$STORE/directory-bundle-v1/"
sudo chown -R 1000:1000 "$STORE/directory-bundle-v1"
sudo chmod -R go-w "$STORE/directory-bundle-v1"
for claim in directory-session-audit directory-bundle-v1; do
  sudo k3s kubectl apply -f - <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: registry-local-$NS-$claim
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  volumeMode: Filesystem
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  claimRef: {namespace: $NS, name: $claim}
  local: {path: $STORE/$claim}
  nodeAffinity:
    required:
      nodeSelectorTerms:
        - matchExpressions:
            - {key: kubernetes.io/hostname, operator: In, values: [$NODE]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $claim
  namespace: $NS
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  volumeName: registry-local-$NS-$claim
  resources: {requests: {storage: 1Gi}}
EOF
done
```

`sudo k3s kubectl get node` must name this server. If K3s registered it under another name, set `NODE` to that name.

### Provide Session secrets and ingress TLS

Session reads these secret files:

- `registrar-client`, the `business-registrar` client secret your issuer holds.
- `audit-key`, a random audit hash key.
- `call-context.jwk`, the dedicated private P-256 JWK with `alg: ES256` (or an AKP JWK with `alg: ML-DSA-65` as an opt-in) and its own `kid` that signs call contexts, as the [Compose reference host](examples/business-registration/README.md#prepare-the-breg-deployment-inputs-manually) describes. Keep it separate from every other key.
- `migration-database-url` and `runtime-database-url`, one URL for each of Session's two database roles, `session_migration` and `session_runtime`, both to the `session` database on this server's PostgreSQL.
- `database-ca`, the PostgreSQL CA, a copy of `breg-runtime/database-ca`.
- `sealing-key`, 32 random raw bytes. Session seals the sessions it keeps in its database with it.

Session runs as one replica and keeps sessions and sign-ins in progress in its database, so a restart keeps people signed in. Add `https-ca.pem`, the issuer's CA certificate, when the issuer's certificate chains to a private CA. Create the files on the server, as for BReg's secrets, once: a new sealing key signs everyone out, and `prepare_local.py` refuses database passwords that differ from the ones it already set. Run the block as root, for example from `sudo -i`, so that only root can read the files. `read -rs` takes the client secret without echoing it or keeping it in the shell history:

```bash
SESSION_IN=/srv/registry-directory/session
umask 077
install -d -m 0700 "$SESSION_IN/session-secrets"
read -rs -p 'business-registrar client secret: ' CLIENT_SECRET
printf '%s' "$CLIENT_SECRET" > "$SESSION_IN/session-secrets/registrar-client"
unset CLIENT_SECRET
openssl rand -hex 32 | tr -d '\n' > "$SESSION_IN/session-secrets/audit-key"
URL_HOST=registry-postgres.directory.svc.cluster.local:5432/session
for role in migration runtime; do
  printf 'postgresql://session_%s:%s@%s' "$role" "$(openssl rand -hex 24)" "$URL_HOST" \
    > "$SESSION_IN/session-secrets/$role-database-url"
done
install -m 0600 /srv/registry-directory/inputs/breg-runtime/database-ca "$SESSION_IN/session-secrets/database-ca"
openssl rand 32 > "$SESSION_IN/session-secrets/sealing-key"
```

Place `call-context.jwk` in the same directory, owner-only. Then create Session's database and roles with the `prepare_local.py` command from [Prepare and start BReg](#prepare-and-start-breg), the same inputs and one more argument. It checks both URLs before it changes anything, creates the `session` database owned by `session_migration`, lets `session_runtime` only connect, and sets both passwords. Run again with the same files, it changes nothing. It refuses a role that already has another password. Session creates its tables and grants `session_runtime` their privileges itself when it starts.

```bash
sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/prepare_local.py \
  --kube-context default --namespace directory --release directory \
  --inputs /srv/registry-directory/inputs --session-secrets "$SESSION_IN/session-secrets"
```

Then create the Session ConfigMap, which holds both generated files, the Session Secret and the ingress certificate for the public origin. Save that certificate's chain and key as `apply.crt` and `apply.key` in `$SESSION_IN`, from a CA your clients trust, as for BReg's `ingress.crt`. For a test, make a self-signed one as root with `umask 077` and `subjectAltName=DNS:apply.example.org`, like the BReg command above:

```bash
sudo k3s kubectl -n "$NS" create configmap directory-session-v1 \
  --from-file=session.yaml="$SESSION_IN/one-host/session.yaml" --from-file=envoy.json="$SESSION_IN/one-host/envoy.json"
sudo k3s kubectl -n "$NS" create secret generic directory-session-v1 \
  --from-file="$SESSION_IN/session-secrets/registrar-client" --from-file="$SESSION_IN/session-secrets/audit-key" \
  --from-file="$SESSION_IN/session-secrets/call-context.jwk" \
  --from-file="$SESSION_IN/session-secrets/migration-database-url" \
  --from-file="$SESSION_IN/session-secrets/runtime-database-url" \
  --from-file="$SESSION_IN/session-secrets/database-ca" --from-file="$SESSION_IN/session-secrets/sealing-key" \
  --from-file=https-ca.pem="$SESSION_IN/session-secrets/https-ca.pem"
sudo k3s kubectl -n "$NS" create secret tls apply-tls --cert="$SESSION_IN/apply.crt" --key="$SESSION_IN/apply.key"
```

Leave out the `https-ca.pem` line, and `caBundleKey` below, when clients already trust the issuer. Add these members to `values.json`. Take the Envoy digest from the [Compose reference host](examples/business-registration/compose.yaml). For `session.image`, use the `registry-session` digest from the matching release manifest, or set `repository` and `digest` to the registry you pushed your build to and its digest. Session's `dependencyEgress` must admit the issuer and this server's PostgreSQL, and an issuer in this cluster also needs `session.hostAliases`, as described above for BReg:

```json
{
  "envoy": {
    "image": {
      "repository": "docker.io/envoyproxy/envoy",
      "digest": "sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed"
    }
  },
  "session": {
    "enabled": true,
    "serve": true,
    "image": {"repository": "ghcr.io/registrystack/registry-session", "digest": "sha256:<registry-session digest>"},
    "nodeSelector": {"kubernetes.io/arch": "amd64"},
    "runtimeConfig": {"configMapName": "directory-session-v1"},
    "runtimeSecrets": {"secretName": "directory-session-v1"},
    "caBundleKey": "https-ca.pem",
    "audit": {"existingClaim": "directory-session-audit"},
    "gateway": {"config": {"configMapName": "directory-session-v1"}},
    "upstreams": [
      {"cluster": "registry", "listenPort": 8100, "target": "breg"},
      {"cluster": "pages", "listenPort": 8200, "target": "pages"},
      {"cluster": "functions", "listenPort": 8300, "target": "functions"}
    ],
    "ingress": {
      "enabled": true,
      "className": "traefik",
      "host": "apply.example.org",
      "tls": {"secretName": "apply-tls"}
    },
    "networkPolicy": {
      "ingress": [
        {
          "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
          "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}
        }
      ],
      "dependencyEgress": [
        {"to": {"ipBlock": {"cidr": "203.0.113.10/32"}}, "ports": [{"port": 443, "protocol": "TCP"}]},
        {
          "to": {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "directory"}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "registry-postgres"}}
          },
          "ports": [{"port": 5432, "protocol": "TCP"}]
        }
      ]
    }
  },
  "application": {
    "enabled": true,
    "serve": true,
    "publicOrigin": "https://apply.example.org",
    "image": {"repository": "registry.example.org/directory/business-host", "digest": "sha256:<host image digest>"},
    "nodeSelector": {"kubernetes.io/arch": "amd64"},
    "networkPolicy": {"clusterCidrs": ["10.42.0.0/16", "10.43.0.0/16"]},
    "bundle": {"existingClaim": "directory-bundle-v1", "expectedDigest": "<BUNDLE_SHA256>"}
  }
}
```

The example uses the default K3s Pod and Service CIDRs. Use the actual IPv4
ranges for this cluster and confirm that its network plugin enforces ingress
and egress. See the [function network policy](helm/registry-stack/README.md#function-network-access).

Copy the exported manifest into the operator's values before installing. Set
`SESSION_IN` to the directory where you unpacked the bundle above.

```bash
jq --rawfile manifest "$SESSION_IN/bundle/manifest.json" \
  '.functions.manifest = $manifest' values.json > values-with-manifest.json
mv values-with-manifest.json values.json
```

For a service that declares connections, add its deployment mappings.
[Chart connection configuration](helm/registry-stack/README.md#configure-function-connections)

`listenPort` and the upstream clusters match the `--listen` and `--upstream` arguments above. `expectedDigest` is the bare 64-character `BUNDLE_SHA256`. BReg's network policy admits the Session and application Pods without further values. Then run `install` as above. It starts Session and the host only after BReg and the other products are ready. `stop`, and `upgrade` with it, stops Session and the host before the products, so nothing serves in front of a stopped BReg, and starts them again last.

Check that Session, the host and the egress proxy are ready and that the front answers through the ingress. A signed-out request for the page redirects to the issuer, and a signed-out registry call is refused:

```bash
sudo k3s kubectl -n directory rollout status deployment/directory-registry-stack-session --timeout=3m
sudo k3s kubectl -n directory rollout status deployment/directory-registry-stack-application --timeout=3m
sudo k3s kubectl -n directory rollout status deployment/directory-registry-stack-function-egress --timeout=3m
curl --silent --output /dev/null --write-out '%{http_code}\n' https://apply.example.org/apply/
curl --silent --output /dev/null --write-out '%{http_code}\n' -H 'Registry-Client: page' \
  https://apply.example.org/registry/businesses/v1/records/businesses
```

The first `curl` prints `302` and the second `401`. Then sign in at `https://apply.example.org/apply/` as a registrar and register one test business. The Compose recipe's `tests/smoke.sh` holds the full set of signed-out checks the CI job runs.

## Generate and review a Helm service bundle

Use this command for a service that declares a BReg project and a UI in `service.yaml`.
Use the chart, product images, `rstack` and `registry-session` from the same verified source.
Install Helm and mikefarah yq v4 on the build workstation. The reference chart serves one project per product.

Reviewed bundles can include BReg, Casework and Evidence.
Use the ordinary chart procedure for Notifications, Document Store and the
Evidence OpenID4VP verifier. Follow the shutdown order for in-flight work.
[Chart inputs](helm/registry-stack/README.md#notifications-input-contract) · [Document Store chart inputs](helm/registry-stack/README.md#document-store-input-contract) · [Coordinated shutdown](OPERATIONS.md#back-up-a-consistent-installation)

Prepare the deployment inputs on your build workstation.

- Export the built application with `rstack --format json dev export-preview`. Save its JSON report and its output directory.
- Generate an identity receipt and prepare the Session runtime file for that identity. [Generate Session's functions block](../docs/site/src/content/docs/configure/run-a-project-with-rstack-dev.mdx#generate-sessions-functions-block)
- Write the Helm values in JSON using the [chart input contract](helm/registry-stack/README.md#ownership-boundary). Give the staged BReg package's claim and digest. Supply verified OCI image digests and existing Secret and volume names.
- Declare every served product in `service.yaml`. The generator refuses deployment settings that enable an undeclared product.
- Supply every IPv4 Pod and Service range in `application.networkPolicy.clusterCidrs` so the function egress proxy denies requests to those ranges.
- Set `application.publicOrigin` and `session.upstreams`. Map each Session product route to its declared product and each page route to `pages`. Use `session.ingress` for public ingress. If the gateway terminates TLS, stage `app.crt` and `app.key` in the named gateway TLS Secret.

The command derives `functions.manifest` and `application.bundle.expectedDigest` from the checked export. You can omit both fields from the input values.
It checks the export's declaration digest against `deploymentDeclarationDigest`
from `rstack service plan --format json`. The SHA-256 digest covers the validated
`service.yaml` bytes with only `ui.dev` omitted. The plan prints it as 64
lowercase hex digits. You can use the same declaration for local development and
Helm. If the deployed declaration has changed, export the preview again before
generating the Helm bundle.

```bash
python3 -B deploy/helm_service_bundle.py \
  --service-runtime-image "$runtime_image" --service-tools-image "$tools_image" \
  --service "$PREVIEW/service.yaml" \
  --values ./deployment-values.json \
  --session-runtime ./session.yaml \
  --identity-receipt ./identity/identity-receipt.json \
  --preview-bundle ./preview-bundle --preview-report ./export.json \
  --namespace directory --release directory --database-id directory-db \
  --output ./helm-bundle
```

From v0.63.0, set `runtime_image` and `tools_image` to the verified
`repository@sha256:…` references from the same
[authenticated release](../release/VERIFY.md#verify-release-identity-and-image-bindings)
or approved source build. Omit both options only for earlier releases or
local builds with individual images. Leave `serviceRuntime` and `serviceTools` out
of the settings. The compiler selects the products from `service.yaml`.
With either image choice, the bundle generator compares exported Function
grants and effective limits with the service plan and access report. The
application host keeps its deployment declaration pin across an image change.
Keep one-time `functions.provided.operation` settings out of every reviewed
bundle so stopping or reopening the service cannot provision a database.

For an older bundle with a Functions provisioning Job or an enabled
`evidenceOid4vp` workload, use `status` to check the reviewed product state.
The bundle operator refuses `install` and `stop` for those values. Replaying
the old stages could rerun provisioning or leave the presentation verifier
serving. Before switching, use the ordinary chart procedure to review a
shutdown with provisioning omitted and the verifier stopped. Drain ingress
first and confirm that no old workers remain. Keep the original bundle
intact and review a fresh one for the supported workloads.

Use the BReg runtime file's `identity.databaseId` for `--database-id`. Review
`bundle.json` for the namespace, release, database ID, service digest and file
hashes. Review the serving manifest in `workloads.yaml`, both stopped stages,
the checked files under `config/`, and the BReg plan, initial activation,
status and doctor manifests under `operations/`. Record the printed bundle
manifest SHA-256 with your review.

Stage the sealed product packages and runtime ConfigMaps. Prepare the audit
volumes and Secrets using the installation procedure. Stage `application/` in
the claim named in `application.bundle.existingClaim`. Give the generated Session
and gateway ConfigMaps new names when their content changes.

Give the bundle and reviewed digest to the operator. Its Kubernetes identity
needs permission to get and create ConfigMaps in the recorded namespace.
The operator checks the hashes and the live database plan, then creates the
generated immutable ConfigMaps or verifies that existing immutable copies
match. It runs the required operation Jobs before opening the public service.

```bash
python3 -B deploy/stack_operator.py --kube-context "$KUBE_CONTEXT" \
  --bundle ./helm-bundle --bundle-manifest-sha256 "$REVIEWED_MANIFEST_SHA256" \
  install --operator-reference "$CHANGE_REFERENCE"
```

Use the same bundle for `status`, `stop`, and `install` to reopen the exact
release. Before changing an existing release, the operator checks its saved
chart's bundle digest, Helm values, and workload manifest against one reviewed
stage. Use the ordinary operator path if the release has moved to another
chart or values. Follow the [upgrade](OPERATIONS.md#upgrade-a-release) or
[restore](OPERATIONS.md#restore-to-a-clean-target) procedure as appropriate.

## Use a Restricted namespace

On the single server, `prepare_local.py` creates the namespace with the Restricted Pod Security level. On an existing cluster, create it yourself:

```bash
kubectl create namespace directory
kubectl label namespace directory pod-security.kubernetes.io/enforce=restricted
```

Then provision the named inputs in that namespace. The chart's Pods run as non-root with a read-only root filesystem, so they pass the Restricted level. An image that needs more privilege is refused at admission.

## Expand to a small cluster

Use three K3s servers with embedded etcd on independent machines or failure domains. Establish a private load-balanced API address and a stable HTTPS ingress address. Install the first server with the API DNS name, as described in the install section. Pass the same API DNS name to each peer. Copy the first server's `/var/lib/rancher/k3s/server/token` directly into a root-only file on each peer through an encrypted administrative channel.

```bash
sudo bash deploy/bin/bootstrap-k3s.sh \
  --join https://api.example.org:6443 /etc/rancher/k3s/server-token api.example.org
sudo k3s kubectl get nodes
```

Size for quorum and storage separately. The application chart still has a single serving BReg replica per registry. A retained local PostgreSQL or audit volume stays on its node. For service continuity through a node outage, supply an existing highly available PostgreSQL service. Also supply a storage class that can reattach the required volumes on another node. Test the ingress and each storage dependency under a real node outage before you commit to a recovery time.

On a standard Kubernetes cluster, use its existing ingress, storage and encryption controls. Create a Restricted namespace as shown above, provision the same named inputs, and use the same chart and operator. Ensure the CNI enforces NetworkPolicy. An empty ingress list admits no other Pod. On K3s, the node itself and `hostNetwork` Pods on that node still reach the Pod. Treat access to the node as access to its service ports. Place current Linux amd64-only product artifacts on eligible nodes. Standard Kubernetes deployment does not require K3s-specific CRDs.

The status and doctor Jobs mount the BReg audit claim while BReg is serving. That claim is ReadWriteOnce. On a multi-node cluster, a Job Pod scheduled on a different node cannot attach the volume and waits. This is expected behaviour of the reference. The chart sets no affinity by default and applies `breg.nodeSelector` and `breg.affinity` to the Jobs as well as to serving. Set one of them to keep both on one node, or use storage that allows Pods on different nodes to share the volume.

See [Operate the installation](OPERATIONS.md) for upgrades, recovery and monitoring.
