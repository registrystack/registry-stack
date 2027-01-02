# Choose a service image

**From v0.63.0 on Linux amd64.** Use one verified
`registry-service-runtime` digest for the standard services and the matching
`registry-service-tools` digest for operator jobs. Pin each workload separately.
The selector replaces PID 1 with one executable. A service can restart, scale
or return to a previous pin without changing the others. Follow each product's
replica, storage, migration, access and networking requirements.

Start v0.63.0 and v0.64.0 separately with new databases. Do not point the new runtime at the previous installation.
The services below have no individual images in the new release. Earlier
releases and nightlies retain their original inventories.

## Coverage and exceptions

| Service | Standard runtime arguments | Matching tools command |
| --- | --- | --- |
| `breg` | `breg --runtime-config /run/breg/runtime.yaml --posture production` | `bregctl` |
| `casework` | `casework --runtime-config /run/casework/runtime.yaml --posture production serve` | `caseworkctl` |
| `documents` | `documents --runtime-config /run/documents/runtime.yaml serve` | `documentsctl` |
| `evidence` | `evidence serve --runtime-config /run/evidence/runtime.yaml` | `evidencectl` for authoring, `evidence` for native operator commands |
| Flow (experimental) | `flow-host --posture production --installation /run/flow/installation.yaml --runtime /run/flow/runtime.yaml serve` | `flow` for offline checks, `flow-host` for installed products, `flow-runtime` for standalone projects |
| `notifications` | `notifications --runtime-config /run/notifications/runtime.yaml serve` | `notificationsctl` |
| `booking` | `booking --runtime-config /run/booking/runtime.yaml serve` | `bookingctl` |
| `discovery` | `discovery --runtime-config /run/discovery/runtime.yaml` | `discoveryctl` |
| `registry-document-generation` | `registry-document-generation serve --runtime-config /run/document-generation/runtime.yaml` | `registry-document-generation` |
| `registry-mcp` (experimental) | `registry-mcp --runtime-config /run/registry-mcp/runtime.yaml serve` | Use the runtime executable for `check`. |
| `confirmation` (experimental) | `confirmation --runtime-config /run/confirmation/runtime.yaml serve` | Use the runtime executable for `check`. |
| `evidence-oid4vci` | `evidence-oid4vci serve --runtime-config /run/oid4vci/runtime.yaml` | Use the runtime executable for `check`. |
| `evidence-oid4vp` | `evidence-oid4vp serve --runtime-config /run/oid4vp/runtime.yaml` | Use the runtime executable for `check`. |

Use a separate container, network policy and secret mounts for each service.
The runtime starts in `/var/lib/registry-service-runtime` and supplies no
default arguments or product audit directories. Create a private writable
directory for each audit or state path in the configuration, owned by
UID/GID 65532 with mode `0700`. Mount only that service's directories.
Use absolute paths and set the working directory if the project needs one.

The image packages the native binaries unchanged. Check each release's
`--help` for flags and production posture. Missing and unknown selectors exit
2 and list the choices. A selector limits what starts. Anyone who controls a
container's entrypoint can run any installed command with its mounted secrets.
Keep migration credentials out of serving containers. Evidence still needs its
reviewed signer and proxy. The standard image uses native Evidence logging.

| Other images and commands | Deployment path |
| --- | --- |
| `registry-service-runtime` and `registry-service-tools` | The two Linux amd64 images above. The selectors are image-only. |
| `registry-session`, `functions-host` | Keep Session and the Node.js 24 Functions host separate, with their own startup and migration procedures. |
| `registry-compact` | [Compact](../crates/registry-compact/README.md) runs multiple products **in one process** on Linux amd64. Keep `rstack install compact` and its image separate. |

Keep `rstack install`, native downloads and installers for Linux amd64,
Linux arm64 and macOS arm64. This includes `adapter` and `adapterctl`, which
have no enabled release image, and `registry-manifest`. The language server
remains available for Linux amd64 and macOS arm64. The ten-image experimental
nightly arm64 build stays unpublished ([#506](https://github.com/registrystack/registry-stack/issues/506)).
The pair uses the existing Debian 13 base without libssl. Other base changes
remain separate ([#3643](https://github.com/registrystack/registry-stack/issues/3643)).
Historical Coordinator, Mint and Relay releases keep their original images and
commands.

For Flow, [approve an installation](#deploy-flow) before starting a worker.
Use `flow-host` as the [single-product build](#build-one-product-without-rust)
argument. Keep the matching tools digest for operator work.

## Use the four-product launcher through v0.62

The optional numbered image for v0.61 and v0.62 accepts `breg`, `casework`,
`messaging` or `evidence`. Use one absolute runtime file, for example
`casework --runtime-config /etc/registry-service-runtime/runtime.yaml`.
It runs in production posture. Keep using the product tools for administration.

Keep the process environment and mounts under operator control. The
[image review](security/registry-service-runtime-advisory-baseline.json)
assumes the default locale settings and libraries. Review any locale
overrides, extra locale data or native extensions before deployment.

For Evidence in this image, leave `EVIDENCE_LOG` unset for `info`, or set
it to `error`, `warn` or `info`. Replace any native tracing directives
before switching images. The serving executable refuses other values
with exit status 2. It keeps audit writer warnings visible on stderr even
at `error` and excludes dependency traces. The native `evidence serve`
command retains its tracing filter.

## Use a numbered release

The numbered release roster includes this Linux amd64 image from `v0.61.0`.
Use the individual images on releases without the pair. The tag `bootstrap` is only a
setup marker. It contains no server.

Follow [release verification](VERIFY.md) through the authenticated manifest,
image bindings and security evidence. Stop on any failure. With `tag` and
`manifest` from that procedure, select the published digest for this release.

```bash
set -euo pipefail
runtime_image="$(jq -er --arg tag "$tag" '
  "ghcr.io/registrystack/registry-service-runtime" as $repo |
  [.images[] | select(.name == "registry-service-runtime")] |
  if length == 1 and .[0].final_ref == ($repo + ":" + $tag)
     and (.[0].digest | type == "string" and test("^sha256:[0-9a-f]{64}\\z"))
     and .[0].digest != ("sha256:" + ("0" * 64))
  then $repo + "@" + .[0].digest
  else error("invalid serving image for " + $tag) end
' "$manifest")"
printf '%s\n' "$runtime_image"
```

For the standard images, require the tools binding from the **same**
authenticated manifest. Stop if either check fails. For immutable evaluation
builds use the matching [nightly verification procedure](NIGHTLY.md) instead.

```bash
tools_image="$(jq -er --arg tag "$tag" '
  "ghcr.io/registrystack/registry-service-tools" as $repo |
  [.images[] | select(.name == "registry-service-tools")] |
  if length == 1 and .[0].final_ref == ($repo + ":" + $tag)
     and (.[0].digest | type == "string" and test("^sha256:[0-9a-f]{64}\\z"))
     and .[0].digest != ("sha256:" + ("0" * 64))
  then $repo + "@" + .[0].digest
  else error("invalid tools image for " + $tag) end
' "$manifest")"
export TOOLS_IMAGE="$tools_image"
```

## Run separate containers

Start with each product's approved settings and an empty disposable deployment
for testing. Use Docker Compose v2 and the
[Compose example](examples/service-images.compose.yaml) from the release
checkout. It shows the native entrypoints directly so a single-product image
works with the same arguments. For a container without an entrypoint override,
select the executable by name.

```bash
set -euo pipefail
export BREG_IMAGE="$runtime_image" CASEWORK_IMAGE="$runtime_image"
docker pull --platform linux/amd64 "$runtime_image"
docker pull --platform linux/amd64 "$TOOLS_IMAGE"
docker run --rm --pull never --network none "$runtime_image" casework --version
docker run --rm --pull never --network none "$TOOLS_IMAGE" caseworkctl --version
```

Set `INPUTS` to the absolute directory holding `breg/` and `casework/`.
Each must have its own `runtime/runtime.yaml`, package and serving secrets,
a separate `admin/` tree for provision and apply, and a writable `audit/`
directory for UID/GID 65532. Configure distinct service identities, database
roles, databases, audit keys and destinations. Mount each product's own trust
material. Set `BREG_NETWORK` and `CASEWORK_NETWORK` to separate existing
networks with reviewed routes to the relevant backends and gateway. The file
creates no database, gateway, identity provider, secrets or public listeners.

```bash
: "${INPUTS:?}" "${BREG_NETWORK:?}" "${CASEWORK_NETWORK:?}"
test "$BREG_NETWORK" != "$CASEWORK_NETWORK"
compose=(docker compose --env-file /dev/null -f release/examples/service-images.compose.yaml)
"${compose[@]}" --profile setup config --quiet
"${compose[@]}" run --rm --no-deps breg-admin --version
"${compose[@]}" run --rm --no-deps casework-admin --version
```

Check the versions against the release. On **fresh test databases only**,
follow the [reference setup](../deploy/examples/business-registration/tests/run-reference.sh)
to provision and apply the reviewed packages. For example, with the Casework
package and its operator inputs already staged, run these two commands.

```bash
"${compose[@]}" run --rm --no-deps casework-admin provision --posture production \
  --runtime-config /run/casework/runtime.yaml --admin-url-file /run/casework/secrets/admin-database-url
"${compose[@]}" run --rm --no-deps casework-admin apply --posture production \
  --runtime-config /run/casework/runtime.yaml
```

Start the services once both databases and serving inputs are ready.

```bash
"${compose[@]}" up -d --no-build --pull never breg casework
"${compose[@]}" ps
"${compose[@]}" restart --no-deps casework
```

Probe each private `/ready` endpoint from its permitted network before
admitting traffic and again after changes. Require HTTP 200, correct caller
authorization, separate audit delivery and unchanged BReg start time. The
existing connected browser proof uses a shared private loopback namespace.
It checks the application journey, migrations, independent restart and
restoration of the verified same-release digest on a sealed candidate. Also review isolation
and denied connections on the target networks before rolling out.

## Deploy Flow

Use the two [verified image digests](#use-a-numbered-release) from the same
release. Pull both images first. This example starts a reviewed package on a
[fresh PostgreSQL 17 or later database](../crates/registry-flow/README.md#prepare-a-production-database).
For an existing office, [follow the upgrade procedure](../crates/registry-flow/README.md#upgrading-an-installation)
before migration. Stop all writers and retain the previous image digests.

Set `FLOW_NETWORK` to a user-defined private network with routes to the database,
owners and your TLS proxy. Set `FLOW_ALIAS` to a unique service name on that
network. Configure the proxy to reach that name on the listener port.
Restrict incoming connections to the proxy. To bind to
`0.0.0.0` in the container, set `networkExposure: container-private` and
`tlsTermination: operator-controlled-upstream` under `listener`.
Use `verified-tls` for a remote database. A private CA in `caBundleRef`
needs a writable directory for a temporary certificate file. The commands
give each container a private memory-backed `/tmp` for UID 65532.

Set `FLOW_DIR` to the absolute path of a directory with four subdirectories.
Inside the container, root or UID 65532 must own the configuration and secret
directories and their files. Give UID 65532 read access and directory search
access. Remove group and other write permissions. For secret files use mode
`0400` owned by UID 65532 or `0440` owned by root with group 65532.

| Directory | Contents |
| --- | --- |
| `config/` | `installation.yaml`, `runtime.yaml`, service roles, approved package and bindings. Use absolute container paths under `/run/flow`. |
| `worker/` | Serving secrets, including the runtime database login. Set the file provider root to `/run/flow-secrets`. |
| `admin/` | The same secrets plus the migration login for `migrationUrlRef`. Mount this directory only for `migrate` and `apply`. |
| `audit/` | Private persistent volume writable by UID 65532. Set `auditFile` to `/var/lib/flow-audit/flow.jsonl`. |

In both YAML files, set `secretProviders.file.root` to `/run/flow-secrets`.
When adapting an environment-based example, change the name as well as the
provider. For example, replace `secret:env/FLOW_DATABASE_URL` with
`secret:file/flow-database-url` and mount the file named `flow-database-url`
in both secret directories. Put the separate `flow-migration-url` file only
in `admin/`. Keep secret values out of the YAML files.

Let Flow fetch its own tokens for the owners. Register a client for it at your
sign-in service, with a signing key. Put the client identifier and the private
JSON Web Key into both secret directories, and name them in each operation of
`installation.yaml`:

```yaml
privateKeyJwt:
  tokenEndpoint: https://sign-in.example.org/oauth/token
  clientIdRef: secret:file/flow-client
  clientAssertionKeyRef: secret:file/flow-client-key
  clientAssertionAudience: https://sign-in.example.org
  resource: urn:example:licences
  scopes: [licences:write]
```

`clientAssertionAudience` is the issuer identifier of the sign-in service.
Leave out `resource` and `scopes` if the service needs none. Flow renews each
token 30 seconds before it ends. The container needs a route to the token
endpoint.

If a private certificate authority signs the certificate of your sign-in
service, mount its PEM bundle and
[name it in `SSL_CERT_FILE`](https://docs.registrystack.org/dev/operate/advanced/connect-an-oidc-issuer/#trust-an-internal-certificate-authority).
The bundle must also hold every other root that Flow needs.

For a partner outside your sign-in service, name a file with
`tokenRef: secret:file/partner-token` instead. Flow reads this file at each call
and never renews it. Run a job that puts a new token there before the old one
ends. Let it write a second file in the same directory and rename it to the
first one, so that Flow never reads half a token.

Use Bash. Check both files offline. Then migrate and inspect the plan.

```bash
set -euo pipefail
: "${FLOW_DIR:?}" "${FLOW_NETWORK:?}" "${FLOW_ALIAS:?}" "${TOOLS_IMAGE:?}" "${runtime_image:?}"
flow_job=(docker run --rm --pull never --read-only
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=65532,gid=65532
  --mount "type=bind,src=$FLOW_DIR/config,dst=/run/flow,readonly")
host=(flow-host --posture production --installation /run/flow/installation.yaml)
"${flow_job[@]}" --network none "$TOOLS_IMAGE" "${host[@]}" check
"${flow_job[@]}" --network none "$TOOLS_IMAGE" flow-runtime --posture production --runtime /run/flow/runtime.yaml check
host+=(--runtime /run/flow/runtime.yaml)
flow_job+=(--network "$FLOW_NETWORK")
admin=(--mount "type=bind,src=$FLOW_DIR/admin,dst=/run/flow-secrets,readonly")
worker=(--mount "type=bind,src=$FLOW_DIR/worker,dst=/run/flow-secrets,readonly")
audit=(--mount "type=bind,src=$FLOW_DIR/audit,dst=/var/lib/flow-audit")
"${flow_job[@]}" "${admin[@]}" "$TOOLS_IMAGE" "${host[@]}" migrate
"${flow_job[@]}" "${worker[@]}" "$TOOLS_IMAGE" "${host[@]}" plan
```

Check the package digest and bindings. Stop if `inventory.incompatible` lists
any runs. After review, set `APPROVED_PLAN` to the approved `planDigest` and
`OPERATOR` to the operator's identifier. In the same shell, record the
approval and start the worker. Both commands need the same persistent audit
volume. Only one writer can hold the audit file at a time.

```bash
: "${APPROVED_PLAN:?}" "${OPERATOR:?}"
"${flow_job[@]}" "${admin[@]}" "${audit[@]}" "$TOOLS_IMAGE" "${host[@]}" apply \
  --approved-plan "$APPROVED_PLAN" --operator "$OPERATOR"
"${flow_job[@]}" --network-alias "$FLOW_ALIAS" "${worker[@]}" "${audit[@]}" "$runtime_image" "${host[@]}" serve
```

The worker runs in the foreground. From the permitted network, require
HTTP 200 from `/ready` before admitting filings. Check the approval in the
audit destination. For a standalone project without installed owners, use
`flow-runtime` in the tools image or its native binary.

Flow does not renew the access tokens named by `tokenRef`. Before a token
expires, get another one from its issuer. Write it to a separate file
in `worker/` with the same owner and mode, then rename it over the old file.
Flow reads the file for every request and needs no restart. This works because
the whole directory is mounted. A container that mounts the single file keeps
the old one.

Flow reads the public keys of your sign-in service once, at startup. Before
that service changes its signing keys, put a key set with the present and the
next public key into the file named by `authentication.jwksSource.documentRef`,
in `worker/` and `admin/`. Then restart the worker. Remove the old key the same
way after the last token signed with it has expired. See
[renew tokens and sign-in keys](https://docs.registrystack.org/dev/operate/flow/#renew-tokens-and-sign-in-keys).

## Build one product without Rust

On Linux amd64, use Python 3.11+, Docker and `crane` from the verification
procedure. Run in the matching verified source checkout. Start with the
authenticated `runtime_image` from above. No prior Docker pull of the shared
image is needed.

```bash
set -euo pipefail
single_id="$(python3 release/scripts/build-single-product-image.py casework \
  --image "$runtime_image" --output "$PWD/casework.oci")"
docker run --rm --pull never --network none "$single_id" --version
docker tag "$single_id" "localhost/casework:${single_id#sha256:}"
export CASEWORK_IMAGE="localhost/casework:${single_id#sha256:}"
test "$(docker image inspect --format '{{.Id}}' "$CASEWORK_IMAGE")" = "$single_id"
```

Choose any product in the table and a new output directory. The builder
verifies the manifest digest, config, selected layer digests, uncompressed
hashes, notices, non-root settings and executable layout. It downloads only
the base and selected program layers. It loads and smoke-tests the result,
then prints the local image ID. Call the product directly, omitting the
selector. Use the same tools digest for migrations. The new image has its own
digest and no upstream signature or SBOM. Record the source pin and output
digest, scan the output and sign it under your own policy before distribution.

To replace just Casework in the example, use the same `compose` array after
draining Casework. Check readiness and the peer start times after each step.

```bash
"${compose[@]}" up -d --no-deps --force-recreate --no-build --pull never casework
# Return to the retained standard image of the same release.
export CASEWORK_IMAGE="$runtime_image"
"${compose[@]}" up -d --no-deps --force-recreate --no-build --pull never casework
```

## Use the existing Helm integration

Supply both `--service-runtime-image "$runtime_image"` and
`--service-tools-image "$tools_image"` to the
[API-only values helper](../deploy/helm/registry-stack/README.md#one-serving-image-with-separate-processes)
or the [service bundle generator](../deploy/README.md#generate-and-review-a-helm-service-bundle).
Check the rendered workload and operation Job commands before deployment.
Keep Session and the Node.js Functions host on their own images. The chart
has no Flow template.

## Build locally

The four-product launcher through v0.62 uses the isolated build group.
From v0.63 the standard images require every product group. Check both
selectors against the same staged bytes. The runtime verification derives
and smokes all thirteen single-product images.

The following check exports a local OCI layout and refuses registry output.
Run it from the root of a fresh, clean Linux amd64 checkout with no `dist`
directory, Python 3.11 or later, Docker, Buildx v0.33.0 and access to the
[pinned release prerequisites](OPERATIONS.md#pull-pinned-prerequisite-images).

```bash
set -euo pipefail
revision="$(git rev-parse HEAD)"
version="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')"
standard="$(python3 release/scripts/release_roster.py standard-service-images "$version")"
names=(registry-service-runtime)
groups=(--group service-runtime)
if [[ "$standard" == true ]]; then
  names+=(registry-service-tools)
  groups=()
fi
RELEASE_SOURCE_SHA="$revision" release/scripts/build-release-binaries.sh "${groups[@]}" "$version"
for name in "${names[@]}"; do
  binary_sha="$(awk -v name="$name" '$2 == name { print $1 }' dist/image-bin/SHA256SUMS)"
  layout="$PWD/dist/$name.oci"
  metadata="$PWD/dist/$name.metadata.json"
  RELEASE_IMAGE_OCI_LAYOUT="$layout" release/scripts/build-release-image.sh \
    "$name" "localhost/${name}:local" https://github.com/registrystack/registry-stack \
    "$revision" "$version" "$metadata"
  python3 release/scripts/verify-service-runtime-image.py --name "$name" \
    --layout "$layout" --metadata "$metadata" --revision "$revision" --version "$version" \
    --checksums dist/image-bin/SHA256SUMS --binary-sha256 "$binary_sha" --smoke
done
```

The verifier checks both BuildKit digests, the ordered uncompressed layer
hashes, OCI labels, non-root user, entrypoint, environment, private working
directory, staged executable and notices. It rejects built-in runtime settings,
state files and health checks. Each deployment supplies its own probes.
The smoke loads the checked bytes into Docker
without a tag and runs it by the verified manifest or configuration digest,
depending on the local Docker image store. It checks the version,
refusal of missing or unsupported commands, and refusal of a missing runtime
file for each product. It leaves the untagged image available for local testing.
Use a fresh checkout to repeat the build without overwriting prior outputs.

For the standard runtime, also test live startup on Linux amd64 as a
non-root Docker user. Install PostgreSQL 17 with PostGIS, OpenSSL, Poppler
tools and uv. Run the following in the same shell after the local build.

```bash
name=registry-service-runtime
binary_sha="$(awk -v name="$name" '$2 == name { print $1 }' dist/image-bin/SHA256SUMS)"
uv run --no-project --python 3.12 --with PyYAML==6.0.2 --with 'PyJWT[crypto]==2.15.1' \
  --with 'psycopg[binary]==3.3.11' python -B release/scripts/verify-service-runtime-image.py \
  --name "$name" --layout "$PWD/dist/$name.oci" --metadata "$PWD/dist/$name.metadata.json" \
  --revision "$revision" --version "$version" --checksums dist/image-bin/SHA256SUMS \
  --binary-sha256 "$binary_sha" --smoke --ready --rstack "dist/bin/rstack-v$version-linux-amd64" \
  --postgres-bin-dir /usr/lib/postgresql/17/bin
```

The check uses disposable projects and databases. It starts separate
containers on the host network with loopback listeners, checks readiness
and requires a clean stop. The `registry-mcp`, `confirmation` and Evidence wallet probes
also require a TLS exchange with a local issuer.

## Compare downloads

A single service can save bandwidth by deriving just its own executable.
A three-product deployment can also benefit from one serving digest, but
pulling all the tools on every node can cost more than today's three images.
Keep administrator jobs on the nodes that need them.

These are **comparison measurements**, not v0.63 release sizes. The first
three rows use the actual published Linux amd64 layers. The remaining rows
use local OCI layouts built from the same releases' authenticated native
executables and the existing runtime base, with one gzip level 6 layer per
command, normalized timestamps and a locally compiled selector. BuildKit
packaging and a new release can change the results.

| Image set | Cold v0.62.0 MiB | Update from v0.61.0 MiB |
| --- | ---: | ---: |
| Published BReg, including its tool | 77.64 | 67.45 |
| Published BReg, Casework and Messaging, including their tools | 140.33 | 130.15 |
| Published four-product runtime | 50.74 | 45.08 |
| Local six-product runtime | 81.81 | 71.16 |
| Local tools | 124.01 | 113.36 |
| Local runtime plus tools | 186.00 | 170.38 |
| Local BReg only | 34.40 | 23.75 |
| Local Casework only | 20.93 | 10.28 |
| Local BReg, Casework and Messaging derived separately | 52.93 | 42.28 |

Each cold transfer fetched every distinct compressed layer once. Updates
fetched only digests missing from the prior set. Both used a local HTTP
source with SHA-256 verification. Exclude manifests, configs, referrers,
protocol overhead, unpacking and startup. These figures do not predict
registry latency. To repeat the calculation for two sets of verified
single-platform manifests, place their JSON in `old/` and `new/` and run:

```bash
jq -ns '
  def layers: map(.layers[]) | unique_by(.digest);
  ($old | layers | map(.digest)) as $cached |
  ($new | layers) as $cold |
  {cold_bytes: ([$cold[].size] | add // 0),
   update_bytes: ([$cold[] | select(.digest as $d | $cached | index($d) == null) | .size] | add // 0)}
' --slurpfile old <(cat old/*.json) --slurpfile new <(cat new/*.json)
```

## Check serving and rollback

The v0.61 advisory rehearsal runs the verified local image by its full Docker
image ID in a disposable internal network. It checks signed Evidence over HTTP,
authorization denials, audit and clean shutdown. The value-free receipt at
`service-runtime/signed-evidence.json` binds that result to the source revision,
canonical image digest and local image ID. Review it with the OCI and scan
evidence, and renew it from the final release source.

Before admitting traffic, compare native and common renders. Check the
workload count, product arguments, endpoints, probes, network policies,
secrets, mounts and tools image selections. Verify a BReg-only deployment
without Node. For Evidence, keep the signing proxy and signer isolated.
Pull a published image by the verified digest and use the corresponding
local Docker image ID for local exercises only.

For a positive serving check, use the verified local image ID in the
[signed Evidence exercise](../prototypes/compact/README.md#check-the-serving-image-with-a-signed-answer).
Retain both image sets with the reviewed configuration for recovery.
A database backup excludes images.

These checks establish local consistency only. Keep the metadata and staged
checksum with the trusted build. Never treat a copy supplied alongside an
untrusted image as authentication.

For a private source deployment, approve the build under your own policy.
Copy the verified OCI layout to your registry with a tool that preserves
digests. Check that the registry serves the exact `containerimage.digest`
from the verified metadata, including the index if present. Use that
`registry/repository@sha256:…` reference in the
[separate workload procedure](../deploy/helm/registry-stack/README.md#one-serving-image-with-separate-processes).
The local Docker image ID may identify only the configuration.

To roll back, stop admission, drain work and wait for the old Pods to stop.
Restore the reviewed configuration and the verified runtime and tools
digests of the same release. Keep all endpoints, database state and audit
history. Check readiness, an in-flight request and audit delivery before
reopening. Keep unrelated workloads running. See
[Roll back](../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#roll-back).
