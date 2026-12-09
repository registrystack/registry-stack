# Registry Stack Helm chart

This chart is a public reference. It is not a supported product and has not
been proven for production. Release tags carry it with the rest of the source
tree, but no packaged chart is published as a release artifact. Before you rely on it, test install, restore and node failure
on your own infrastructure.

## Supported releases

The chart's `appVersion` gives the reference Registry Stack release. Use its
[authenticated release manifest](../../../release/VERIFY.md) for product
image digests and matching product tools. Use this checkout for the chart,
preparation scripts and reference host build. Local checks verified the
reference manifest and native Session CLI. The chart-cluster CI job tests
the chart with binaries built from the same checkout. Full deployment with
the complete reference release image and tool set is still unverified.

This chart deploys nine independently controlled workloads:

- Base Registry Engine (BReg) from a Registry Stack release image.
- Registry Casework from the same Registry Stack release.
- Registry Evidence from the same Registry Stack release.
- Registry Coordinator from the same Registry Stack release.
- Registry Messaging from the same Registry Stack release.
- Registry Document Store, in Beta, from an image the adopter builds from the
  same Registry Stack release.
- One prebuilt Registry App Kit image supplied by the adopter.
- Registry Session and its Envoy gateway, the one public front of a service
  project, from the same Registry Stack release.
- One service project's page and function host, as an image the adopter
  builds the way the Compose reference host does.

All workloads are off by default. Set both `enabled: true` and `serve: true`
for a component before the chart renders its Deployment, Service, Ingress, and
NetworkPolicy. Keeping `serve: false` makes an inactive staging release render
no serving workload. BReg, Casework, and Evidence operation Jobs are separate,
explicit render paths.

Use the [deployment guide](../../README.md) for Ubuntu K3s and existing
Kubernetes. Prepare the named inputs. Then test the selected release, its
dependencies and your recovery procedure on the target infrastructure.

For an independently provisioned BReg package claim, you can stage the sealed
package in a relative directory and set `breg.package.subPath` to that
directory. Use a real directory with the package ownership and permissions
BReg requires. The serving Pod and lifecycle Jobs mount it read-only at
`/var/lib/breg/package`. The operator carries a successor's own subdirectory
to the candidate mount during upgrade. The single-server `prepare_local.py`
recipe stages the package at the claim root and refuses `breg.package.subPath`.

## Ownership boundary

The operator owns the namespace, Secrets, ConfigMaps, claims, database,
identity provider, certificates and backups. The chart references those
inputs so their lifecycle follows the installation's retention policy.
Supply credential references by name.

The [extension endpoint profile](../../examples/intake-status/README.md) uses
the same chart as a separate release in its own namespace. Its reviewed
images get their own Services, HTTPS routes and NetworkPolicies.

The default full name is `<release>-registry-stack`. Serving resources append
`-breg`, `-app-kit`, `-casework`, `-coordinator`, `-messaging`, `-documents`, `-evidence`, `-evidence-oid4vp`, `-session`, or `-application`. Operation resources append
the component and explicit operation name.
`fullnameOverride` replaces the full-name prefix. The chart emits resources
into the Helm release namespace and never hard-codes one.

## Images and workload security

Every image is `repository@sha256:<digest>`. Tags are not accepted. Supply:

- `breg.image.repository` and `breg.image.digest` from the Registry Stack
  release manifest.
- `casework.image.repository` and `casework.image.digest` from that manifest.
- `coordinator.image.repository` and `.digest`, and
  `messaging.image.repository` and `.digest`, from that manifest.
- `documents.image.repository` and `.digest` for the image you build from
  `release/docker/Dockerfile.documents` and push. Releases do not publish a
  Document Store image yet. It follows under its own release gate.
- `evidence.image.repository` and `evidence.image.digest` from that manifest.
- `evidence.transitProxy.image.repository` and `.digest` for the reviewed
  workload-local Vault/OpenBao proxy image.
- `appKit.image.repository` and `appKit.image.digest` for the compatible,
  prebuilt application.
- `session.image.repository` and `session.image.digest` from that manifest
  (Registry Session images start with v0.52.0).
- `envoy.image.repository` and `envoy.image.digest` for the Envoy release the
  Session documentation names. The gateway and the Pod's relay both use it.
- `application.image.repository` and `application.image.digest` for the page
  and function host image. From v0.56.1 this can be
  `ghcr.io/registrystack/functions-host` at the digest in the verified release
  manifest (Linux amd64, default UID and GID 65532), and
  `application.securityContext` still decides the workload UID.
- `staging.image.repository` and `staging.image.digest` for a small image with
  `/bin/sh`, `cp`, `chmod`, and `mkdir`. The test fixture uses the verified
  multi-platform BusyBox 1.37.0 index digest.

BReg, Casework, and Evidence run as UID and GID 65532. App Kit defaults to its image
contract of UID and GID 1000. Change `appKit.securityContext.runAsUser` and
`.runAsGroup` together only when the prebuilt image uses different non-root
IDs. Its staging init container uses those same IDs, so the serving process
owns the copied files. Every container drops all capabilities and uses the
runtime default seccomp profile. It also refuses privilege escalation, has a
read-only root filesystem, and disables the service-account token. Serving
Deployments use one replica and `Recreate`, so Helm does not perform a mixed-package rolling
update.

No BReg, Casework, or Evidence Pod sets `fsGroup`. Kubelet can otherwise
recursively change an existing owner-only audit or authority volume root.

Because no Pod sets `fsGroup`, the chart stages each Secret into a memory-backed volume owned by
the runtime user at mode `0400`, which the runtime's secret-file rule accepts. A deployment without
owner-only volumes can mount the Secret directly with `defaultMode: 0440` and `fsGroup` instead,
which the rule also accepts.

## BReg input contract

Set these references when `breg.enabled` is true:

| Value | Existing input | Pod path |
| --- | --- | --- |
| `breg.runtimeConfig.configMapName` and `.key` | `BRegRuntimeConfig` file | `/etc/breg-runtime/runtime.yaml` |
| `breg.runtimeSecrets.secretName` | Runtime-only secret files | `/etc/breg-secrets/*` |
| `breg.migrationSecrets.secretName` | Migration-only secret files, operation Jobs only | `/etc/breg-secrets/*` |
| `breg.package.existingClaim` | Preloaded immutable package PVC | `/var/lib/breg/package` read-only |
| `breg.audit.existingClaim` | Retained audit PVC | `/var/log/breg` read-write |

The runtime ConfigMap must bind exactly these container paths:

- `listener.bind: 0.0.0.0:8080`
- `secretProviders.file.root: /etc/breg-secrets`
- `package.root: /var/lib/breg/package`
- `package.expectedDigest` equal to `breg.package.expectedDigest`
- `audit.path: /var/log/breg/audit.jsonl`

Use the closed `package/` directory produced by `bregctl package` as the PVC
root. Preload it out of band and
keep the volume read-only to the chart. `breg.package.expectedDigest` is also
placed on the Deployment, Pod, and operation Job as
`registrystack.org/package-digest`. BReg enforces the digest through
the runtime file and `bregctl --expected-digest`.

Provision the audit PVC root as a real directory owned by UID/GID 65532 with
mode `0700`. Do not use a symlink or a storage setup that changes its group or
mode. The chart deliberately does not run a privileged ownership-fixing
container.

Kubernetes ConfigMap and Secret projections are symlinks, which BReg refuses.
The non-root staging init container reads projections with mode `0444`. It
copies them into memory-backed, UID-owned `0700` subdirectories as real `0400`
files. The BReg container mounts only those final subdirectories read-only. The
serving Pod never projects or mounts `breg.migrationSecrets`.

The runtime Secret should contain only values the serving process needs, such
as the runtime database URL, audit key, cursor key, and optional private CA.
Keep the migration database URL only in the separate migration Secret. Key
names must match the `secret:file/<name>` references in `runtime.yaml`. A key
collision between the two Secrets makes an operation init container fail
visibly instead of silently replacing a value.

Some native HTTPS dependencies, such as an OIDC issuer, use a certificate from
a private authority. For these, put the PEM roots in the runtime Secret and set
`breg.caBundleKey` to that key. Serving and operation containers then receive
only `SSL_CERT_FILE=/etc/breg-secrets/<key>`. The value is empty by default, so
public Web PKI remains the native client's default. Keep the database-specific
`database.caBundleRef` in `runtime.yaml` for the BReg database TLS binding.

Use BReg's production split-role mode. `database.roles.runtime` names the role
in the runtime URL, and `database.roles.migration` names the different role in
the migration URL. The serving Pod receives no migration URL. Keep
`identity.databaseId`, `identity.instanceId`, and the role names stable across
the serving Deployment and every operation Job. One replica plus `Recreate`
prevents simultaneous chart-managed BReg versions. It does not authorise an
instance-claim adoption. Select `claim-adopt` only after every other copy of
the Registry has stopped and is permanently retired.

## App Kit input contract

`appKit.config.configMapName` and `appKit.secrets.secretName` reference the
prebuilt application's existing inputs. Keep the image's `host.json` in the
ConfigMap at `appKit.config.mountPath`. The staging init container copies all
projected keys to memory-backed, owner-only regular files. The serving
container mounts only those staged subdirectories read-only at:

- `appKit.config.mountPath`, default `/etc/registry-app-kit/config`
- `appKit.secrets.mountPath`, default `/etc/registry-app-kit/secrets`

Put `host.json` in the ConfigMap. The chart sets `APPKIT_HOST_CONFIG` to
`<appKit.config.mountPath>/host.json`. Build the App Kit host and its assets
into the pinned image before installing.
When the Node.js HTTPS client needs private roots, place the PEM bundle in the
App Kit Secret and set `appKit.caBundleKey`. The container then receives only
`NODE_EXTRA_CA_CERTS=<appKit.secrets.mountPath>/<key>`.
Readiness defaults to `/health`. Liveness is omitted by default because the
current host health includes database reachability. A database outage should
drain traffic without restarting an otherwise healthy process. Set
`appKit.probes.livenessPath` only when the selected image exposes a
process-only liveness endpoint.
Probes send the configured public Host header. Set `appKit.probes.host`
when the application origin has a port or when ingress is provided outside
the chart.
Use an App Kit image built and tested against the exact Registry Stack release
you deploy.

Treat referenced ConfigMaps and Secrets as immutable. Changing an existing
object with the same name does not recreate a Pod, and the serving container
does not mount the original projection. Create a versioned replacement and
update the reference through Helm so the Deployment recreates its Pod.

## Casework input contract

Set these references when `casework.enabled` is true:

| Value | Existing input | Pod path |
| --- | --- | --- |
| `casework.runtimeConfig.configMapName` and `.key` | `CaseworkRuntimeConfig` file | `/etc/registry-casework/runtime.yaml` |
| `casework.runtimeSecrets.secretName` | Runtime database and application secret files | `/etc/registry-casework/secrets/*` |
| `casework.migrationSecrets.secretName` | Migration database secret files, apply Job only | `/etc/registry-casework/secrets/*` |
| `casework.package.existingClaim` | Preloaded immutable package PVC | `/var/lib/registry-casework/package` read-only |
| `casework.audit.existingClaim` | Retained audit PVC | `/var/lib/registry-casework/audit` read-write |

The runtime ConfigMap must bind the container contract, including:

- `identity.databaseId` stable for this Casework database.
- `listener.bind: 0.0.0.0:8100`,
  `listener.tlsTermination: operator-controlled-upstream`, and
  `listener.networkExposure: container-private` when ingress owns HTTPS.
- `secretProviders.file.root: /etc/registry-casework/secrets`.
- `package.root: /var/lib/registry-casework/package`.
- `package.expectedDigest` equal to `casework.package.expectedDigest`.
- `audit.path: /var/lib/registry-casework/audit/casework.ndjson`.

Preload the closed, immutable package into its retained PVC out of band. The
chart places `casework.package.expectedDigest` on the Deployment, Pod, and
operation Job as `registrystack.org/package-digest`. The runtime configuration
remains the enforcement binding. Provision the audit PVC root as a real
directory owned by UID/GID 65532 with mode `0700`. Do not use symlinks or rely
on a privileged ownership-fixing container.

As with BReg, Casework rejects unsafe projected inputs. The staging init
container copies the ConfigMap and Secret projections into memory-backed,
UID-owned `0700` subdirectories as real `0400` files. The serving container
mounts only those final subdirectories read-only and never receives
`casework.migrationSecrets`.

Use separate PostgreSQL runtime and migration roles. Serving, `plan`, and
`doctor` receive only the runtime Secret. Only the explicit `apply` Job also
receives the migration Secret. Keep the migration database URL out of the
runtime Secret. If a private CA is needed for a native HTTPS dependency, set
`casework.caBundleKey` to its key in the runtime Secret. Serving and operation
containers then receive `SSL_CERT_FILE=/etc/registry-casework/secrets/<key>`.

## Evidence input and Transit contract

Evidence serving uses one replica because one process owns the audit file and
captures one activated authority snapshot. Set these existing inputs:

| Value | Existing input | Pod path |
| --- | --- | --- |
| `evidence.runtimeConfig.configMapName` and `.key` | Target-specific `EvidenceRuntimeConfig` | `/etc/registry-evidence/runtime.yaml` |
| `evidence.runtimeSecrets.secretName` | Serving audit, subject-binding, and source credential files | `/run/secrets/registry-evidence/*` |
| `evidence.activationSecrets.secretName` | Activation audit key only | `/run/secrets/registry-evidence/*` in the activation Job |
| `evidence.bundle.existingClaim` | Reviewed immutable `bundle/` | `/etc/registry-evidence/bundle` read-only |
| `evidence.runtimeInputs.existingClaim` | Optional immutable CA bundles and source extracts | `/etc/registry-evidence/inputs` read-only |
| `evidence.compiledAuthority.configMapName` and `.key` | Reviewed `compiled-authority.yaml` | `/etc/registry-evidence/compiled-authority.yaml` in the activation Job |
| `evidence.audit.existingClaim` | Retained audit storage | `/var/lib/registry-evidence/audit` read-write |
| `evidence.authority.existingClaim` | Retained authority history | `/var/lib/registry-evidence/authority`, read-only while serving and writable only for activation |

The runtime file must use the chart paths and bind the approved digest:

- `package.root: /etc/registry-evidence/bundle` and
  `package.expectedDigest` equal to `evidence.bundle.expectedDigest`.
- `authority.root: /var/lib/registry-evidence/authority`.
- `listener.bind: 0.0.0.0:8080`,
  `listener.networkExposure: container-private`,
  `listener.tlsTermination: operator-controlled-upstream`, and
  `listener.trustProxyIdentityHeaders: false`.
- `secretProviders.file.root: /run/secrets/registry-evidence`.
- `audit.path: /var/lib/registry-evidence/audit/evidence.jsonl`.
- `signer.unixSocketPath: /run/registry-evidence/transit-proxy.sock` with the
  reviewed Transit mount, key name, pinned nonzero key version, and timeout.
- Private CA and extract paths, when used, under
  `/etc/registry-evidence/inputs`.

Preload the package and optional runtime inputs out of band. Keep them
immutable and read-only. The chart stages the runtime file and Secret
projections into memory-backed owner-only regular files before Evidence sees
them. Provision the audit and authority PVC roots as real directories owned by
UID/GID 65532 with mode `0700`. The package digest annotation is an operator-visible
binding, while Evidence enforces the digest from `runtime.yaml`.

Evidence cannot serve without the Transit proxy. The chart refuses to render
`evidence.serve: true` while `evidence.transitProxy.enabled` is false, and the
error says so. Set `evidence.transitProxy.enabled: true` and fill in
`evidence.transitProxy`, or keep `evidence.serve: false`.

Production and evidence-grade signing uses the configurable pinned
`evidence.transitProxy.image`. Its command reads the staged proxy configuration
at `/etc/registry-evidence/transit-proxy/proxy.hcl`, its scoped credentials are
available only at `/run/secrets/registry-evidence-transit-proxy`, and it creates
the shared socket under `/run/registry-evidence`. Evidence receives the socket,
not the proxy Secret. Set the proxy UID/GID to the reviewed image contract and
configure the socket group so UID/GID 65532 can connect.

Every Pod disables service-account token mounting. Therefore the reference
Vault Agent configuration that reads a Kubernetes service-account token is not
supported by this chart. Use a proxy authentication method whose credential is
provided by `evidence.transitProxy.secrets`. Give it a narrowly scoped provider
policy that permits only metadata read and signing for the pinned key version.
No token, AppRole secret, or provider credential belongs in values, the proxy
ConfigMap, or the Evidence Secret.

The proxy and Evidence share one Pod network namespace. Kubernetes
NetworkPolicy cannot distinguish their egress, so
`evidence.networkPolicy.transitEgress` documents and admits the provider path
at Pod scope, while `dependencyEgress` admits Evidence issuer and source paths.
Secret separation, the Unix socket, provider policy, and Evidence's fixed
source bindings remain the authorisation boundaries.

## Evidence OpenID4VP verifier contract

`evidenceOid4vp` deploys the optional `evidence-oid4vp` verifier front end
(`ghcr.io/registrystack/evidence-oid4vp`) beside Registry Evidence. It is off
by default (`evidenceOid4vp.enabled: false`, `evidenceOid4vp.serve: false`).
Presentation sessions and held responses live in memory only and one process
owns the audit file, so the Deployment runs one replica with `Recreate`.

| Value | Existing input | Pod path |
| --- | --- | --- |
| `evidenceOid4vp.runtimeConfig.configMapName` and `.key` | `EvidenceOid4vpRuntimeConfig` document | `/etc/registry-evidence-oid4vp/runtime.yaml` |
| `evidenceOid4vp.runtimeSecrets.secretName` | Signing key(s), optional X.509 chain, and audit hash key (Secret name only; never values in `values.yaml`) | `/run/secrets/evidence-oid4vp/*` |
| `evidenceOid4vp.caBundleKey` | Optional key in `runtimeSecrets` holding PEM roots for issuer/JWKS HTTPS | `SSL_CERT_FILE=/run/secrets/evidence-oid4vp/<key>` |
| `evidenceOid4vp.audit.existingClaim` | Retained audit storage PVC | `/var/lib/registry-evidence-oid4vp` read-write |

Configure the runtime file with the chart paths:

- `listener.bind: 0.0.0.0:8095`.
- `secretProviders.file.root: /run/secrets/evidence-oid4vp`.
- `audit.destination: file` and `audit.path: /var/lib/registry-evidence-oid4vp/audit.jsonl` (or `audit.destination: stdout` if your cluster collects structured stdout; the crate supports both through `registry-platform-audit`, and the chart follows the Evidence durable-PVC pattern).
- `audit.hashKeyRef` and `clientIdentifiers[*].signingKeyRef` (plus `certificateChainRef` for X.509 identifiers) pointing to `secret:file/<key>` files in `evidenceOid4vp.runtimeSecrets.secretName`.

The init container stages the runtime ConfigMap and Secret keys into
memory-backed `0700` directories with `0400` files owned by UID/GID 65532 so
the service's strict file-secret root checks pass. Provision the audit PVC root
as a real directory owned by UID/GID 65532 with mode `0700`.

### Route exposure and `did:web`

The single HTTP listener (`port 8095`) serves three route groups defined in
`crates/registry-evidence-oid4vp/src/service.rs`:

- **Wallet-facing (public edge; rate limit per source address at the ingress):**
  - `GET /v1/requests/{request_id}`: signed OpenID4VP request object fetch.
  - `POST /v1/responses/{request_id}`: encrypted `direct_post.jwt` wallet response post (or plaintext wallet error).
  - `GET /.well-known/did.json`: served directly by `evidence-oid4vp` whenever a `decentralized-identifier` (`did:web:<host>`) client identifier is configured (`Cache-Control: public, max-age=300`). Operators do not need a separate static file server for `did:web`, provided the public HTTPS host has no port or path and the edge forwards `/.well-known/did.json` to `evidence-oid4vp`.
  - `GET /v1/jwks`: served directly by `evidence-oid4vp` whenever at least one EdDSA client identifier (`decentralized-identifier` or `pre-registered`) is configured (`Cache-Control: public, max-age=300`).
- **Service-facing (in-cluster only; bearer-authenticated, never expose on the public wallet edge):**
  - `POST /v1/sessions`: applicant bearer token (`applicantTokens`); starts a presentation session.
  - `GET /v1/sessions/{reference}`: applicant bearer token of the session creator; reads session status (`pending`, `received`, `failed`).
  - `POST /v1/presentations/read`: Evidence service credential (`evidenceCredentials`); consumes and returns a held presentation and session context to Registry Evidence.
- **Operational (kubelet probes only; never expose on the public edge):**
  - `GET /health` (liveness) and `GET /ready` (readiness: tracks audit destination and X.509 certificate expiry).

When `evidenceOid4vp.ingress.enabled` is true, the chart's Ingress exposes
only `/v1/requests` (`Prefix`), `/v1/responses` (`Prefix`), and optionally
`/.well-known/did.json` (`Exact`, controlled by `exposeDidDocument`) and
`/v1/jwks` (`Exact`, controlled by `exposeJwks`). Apply per-source-IP rate
limiting on the ingress in front of `/v1/requests` and `/v1/responses`, because
the service's internal wallet limiters share one global key across all wallets.

### NetworkPolicy

Kubernetes `NetworkPolicy` restricts traffic at Layer 3/4, while the Ingress
enforces Layer 7 path separation:

- Ingress to TCP port `8095` admits only `evidenceOid4vp.networkPolicy.ingress`
  (the wallet-facing ingress controller), `evidenceOid4vp.networkPolicy.serviceCallers`
  (named in-cluster caller pods such as a portal), and automatically the
  in-release `evidence` Pod when `evidence.enabled` and `evidence.serve` are true.
- When both `evidence` and `evidenceOid4vp` are served in the same release, the
  chart also adds TCP port `8095` egress from `evidence` to `evidence-oid4vp`.
- Egress from `evidence-oid4vp` is restricted to DNS (`kube-dns` UDP/TCP 53)
  and `evidenceOid4vp.networkPolicy.dependencyEgress` (configured token issuer
  and JWKS endpoints only).

## Coordinator and Messaging input contract

Coordinator runs reviewed workflows across the other products, and Messaging
sends their notices. Each serves one replica from the same release image as
Casework does, and each has its own database roles. The inputs follow the
Casework contract:

| Value | Existing input | Pod path |
| --- | --- | --- |
| `<product>.runtimeConfig.configMapName` and `.key` | Runtime file | `/etc/registry-<product>/runtime.yaml` |
| `<product>.runtimeSecrets.secretName` | Runtime database, audit and client secret files | `/etc/registry-<product>/secrets/*` |
| `<product>.migrationSecrets.secretName` | Migration database files, apply Job only | `/etc/registry-<product>/secrets/*` |
| `<product>.package.existingClaim` | Preloaded immutable package PVC | `/var/lib/registry-<product>/package` read-only |
| `<product>.audit.existingClaim` | Retained audit PVC | `/var/lib/registry-<product>/audit` read-write |

`<product>` is `coordinator` or `messaging`. Coordinator listens on 8108 and
Messaging on 8107. Use the runtime files the Compose reference host's
reviewed-notice service uses, changed only where the chart differs:

- the listener binds `0.0.0.0:<port>` with `networkExposure: container-private`;
- `secretProviders.file.root`, the package root or roots, and the audit path
  point at the Pod paths above;
- each connection's `baseUrl` names the served product's Service, for example
  `http://<release>-registry-stack-casework.<namespace>.svc:8100`, and
  Casework's completion hook names Coordinator's;
- Messaging's SMTP provider names the institution's relay with `tls: starttls`
  or `implicit`, because the chart runs no relay in the Pod.

Provision each database before the first apply, as the database owner, with
`coordinatorctl provision` or `messagingctl provision` and the administrator
URL, or apply the script `--print-sql` prints. The chart holds no database
administrator credential. `<product>.operation` then renders one Job:
`plan`, `apply`, `deployment-status` or `doctor` for Coordinator, and `plan`,
`apply` or `status` for Messaging. Set `serve: false` while it runs.

The network policies follow the workflow. When Coordinator is served, BReg,
Casework and Messaging admit it, Casework may reach Coordinator's completion
endpoint, and Coordinator reaches each served product at its Pod port.
Coordinator's `networkPolicy.ingress` lists the callers that start runs.
Each product's `dependencyEgress` admits PostgreSQL and the issuer, and
Messaging's also admits the mail relay.

## Document Store input contract

The Document Store holds document bytes in custody for an owning system and
releases an exact, verified version to the recipient a document grant names.
It is in Beta. Build its image from `release/docker/Dockerfile.documents` with
the release's binaries, push it, and pin it by digest:
`documents` is the entrypoint and `documentsctl` sits beside it in
`/usr/local/bin`, as `messagingctl` does in the Messaging image. It serves one
replica and has its own database roles. The inputs follow the Messaging
contract:

| Value | Existing input | Pod path |
| --- | --- | --- |
| `documents.runtimeConfig.configMapName` and `.key` | `DocumentsRuntimeConfig` file | `/etc/registry-documents/runtime.yaml` |
| `documents.runtimeSecrets.secretName` | Runtime database, audit key, verifier, hook and storage secret files | `/etc/registry-documents/secrets/*` |
| `documents.migrationSecrets.secretName` | Migration database files, apply Job only | `/etc/registry-documents/secrets/*` |
| `documents.package.existingClaim` | Preloaded immutable package PVC | `/var/lib/registry-documents/package` read-only |
| `documents.audit.existingClaim` | Retained audit PVC | `/var/lib/registry-documents/audit` read-write |

Change the starter runtime file only where the chart differs:

- `listener.bind: 0.0.0.0:8116` with `networkExposure: container-private`.
- `secretProviders.file.root: /etc/registry-documents/secrets`.
- `package.root: /var/lib/registry-documents/package`, and
  `package.expectedDigest` equal to `documents.package.expectedDigest`.
- `audit.path: /var/lib/registry-documents/audit/documents.ndjson`. The apply
  Job writes its companion journal, `documents.documentsctl.ndjson`, beside
  it. Provision the audit PVC root as a real directory owned by UID/GID 65532
  with mode `0700`.
- The chart publishes no metrics port. Omit `metricsListener`, or keep it on
  the Pod's loopback.

`storage.type: database`, the default, keeps document bytes in PostgreSQL.
`storage.type: s3` needs no chart value: put its key files in the runtime
Secret and admit the endpoint in `dependencyEgress`. No chart workload calls
the Document Store, so `documents.networkPolicy.ingress` lists every caller,
such as the ingress controller and the owning system. `dependencyEgress`
admits PostgreSQL, the issuer, the content verifier, each hook destination
and any object storage.

Provision the database before the first apply, as the database owner, with
`documentsctl provision` and the administrator URL, or apply the script
`--print-sql` prints. `documents.operation` then renders one Job running
`documentsctl plan`, `apply` or `status` with `--format json`. `apply` takes
`operatorReference` and repeatable `backupReferences`, receives the migration
Secret, applies the schema, records the package in the activation ledger in
PostgreSQL and grants the runtime role. Set
`documents.serve: false` and wait until the Document Store Pod has gone
before you run `apply`: it waits at most five seconds for a verification,
erasure or object-storage lock an old Pod still holds, then fails without
activating. Set `serve: true` again once the report shows the package active.
Delete the Job and its NetworkPolicy by their labels, as for Casework.

The dead-letter commands, `documentsctl verification`, `erasure` and `hook`,
are not chart operations. Run them over HTTP with `--url` and an operator
token. If a private CA signs a native HTTPS dependency such as the content
verifier, set `documents.caBundleKey` to its key in the runtime Secret.
Serving and operation containers then receive
`SSL_CERT_FILE=/etc/registry-documents/secrets/<key>`, which replaces the
system roots for the whole process.

## Session, gateway and application input contract

Registry Session holds a person's tokens and answers the gateway's per-call
check. Its gateway is the Envoy configuration `registry-session gateway envoy`
generates. The chart runs them as one Pod with three containers and one
replica:

- `session` serves the runtime file. Its check listener stays on the Pod's
  loopback, so only the gateway in the same Pod reaches it.
- `gateway` runs the generated standalone Envoy configuration on
  `127.0.0.1:<session.gateway.listenPort>`.
- `relay`, an Envoy the chart configures, passes the Service port 8080 to the
  gateway and each `session.upstreams` loopback port to its target component's
  Service. Port 8081 serves only `/readyz` and `/healthz` from the check
  listener, for the kubelet.

The standalone gateway accepts only loopback listeners and upstreams, which
is why the relay exists. Two init containers refuse to start the Pod unless
`registry-session check --posture production --deny-warnings` accepts the
runtime file and `gateway envoy --verify-assembled` accepts the gateway file.

| Value | Existing input | Pod path |
| --- | --- | --- |
| `session.runtimeConfig.configMapName` and `.key` | Session runtime file | `/etc/registry-session/runtime.yaml` |
| `session.gateway.config.configMapName` and `.key` | Generated `envoy.json` | `/etc/registry-gateway/envoy.json` |
| `session.runtimeSecrets.secretName` | Client secrets, audit hash key and optional CA bundle | `/run/session-secrets/*` |
| `session.gateway.tls.secretName` | Optional gateway certificate and key | `/run/tls/*` |
| `session.audit.existingClaim` | Retained audit claim | `/var/lib/session` read-write |
| `application.publicOrigin` | Public origin matching Session | `REGISTRY_FUNCTIONS_PUBLIC_ORIGIN` |
| `application.bundle.existingClaim` | Frozen preview bundle from `rstack dev export-preview` | `/run/bundle` read-only |

Each `session.upstreams` entry names a gateway cluster, its loopback port and
a target of `breg`, `casework`, `coordinator`, `pages` or `functions`. The
target component must be served by the same release. A Session module with
`product: coordinator` uses its own Coordinator audience and the loopback
host and port matching the entry. Keep the Coordinator Service private and
enable its NetworkPolicy so only the configured callers can reach its Pod
port. The chart supports this route with a reviewed service bundle or
ordinary chart deployment.

`pages` and `functions` both reach the
application Pod, which runs the host on its own loopback ports 8200 and 8300
behind a relay. When the exported manifest declares functions, the host's
product calls reach the Session Service's functions door on port 8130.
Serving the application requires the Session and application NetworkPolicies.
Only the application Pod can reach the functions door.
`application.bundle.expectedDigest` is the bundle digest the export reported.
The host refuses any other bundle.

An empty manifest function list serves the page port alone, with an ingress
rule from Session and an empty egress policy. Point the page cluster at
`target: pages`. Use a function upstream only for a manifest that declares
functions.

### Function network access

Serving an application whose manifest declares functions starts a separate
Squid Pod using the reference
Compose proxy image and HTTP rules by default. To use a mirror, set
`application.egressProxy.image.repository` and `digest` to the mirrored Squid
image. Its `pullPolicy` defaults to `IfNotPresent`.
Keep `application.networkPolicy.enabled`
at its default of `true`. That policy allows the application Pod to reach
the configured cluster DNS Service endpoints on TCP and UDP port 53, the
proxy on TCP 3128, the Session functions door on TCP 8130, and its declared
connection relays on TCP 15432. The DNS policy selects the resolver Pods by
namespace and Pod labels. The proxy ingress policy admits
this release's application Pod, subject to the node-local behavior
described under [Ingress and network policy](#ingress-and-network-policy).
The proxy reaches cluster DNS and IPv4 destinations on
TCP 80 and 443, subject to the address exclusions below. Use connection
mappings for approved private services. At startup, the Functions host exempts
every mapped connection relay `host:port` from the egress proxy automatically
alongside the products door, so `fetch` and `node:http` requests over a `tcp`
connection reach the approved relay directly.

Set `application.networkPolicy.clusterCidrs` to every IPv4 Pod and Service
CIDR in the cluster and include any additional IPv4 ranges the deployment uses
for internal routing. For default K3s this starts with `10.42.0.0/16` and
`10.43.0.0/16`. Keep the DNS selectors aligned with the cluster DNS Pods.
The proxy policy excludes these ranges along with private, loopback,
link-local and metadata ranges. The proxy itself also refuses those
destinations. The egress proxy is the default route for HTTP clients that use
Node's global dispatcher. It is not a boundary inside the Pod: function code
can open a direct socket, or pass its own dispatcher, to any listener on the
Pod's loopback. Traffic leaving the Pod is limited by the application
NetworkPolicy described above, so keep `application.networkPolicy.enabled` at
`true` on a CNI that enforces it. Same-pod peer services are outside the
reference hosts. Use a named connection for an approved private service, or a
Unix socket for a same-pod peer.

On Compose, an outside name lookup from the function host fails. On the chart,
the configured cluster resolver may answer or forward an outside name lookup.
The application Pod's policy refuses direct connections to outside addresses
and DNS queries sent directly to an outside resolver. DNS lookups through the
cluster resolver remain a low-rate communication channel. To close it, use a
network plugin with name-aware rules or a resolver policy for the namespace.

Use a network plugin that enforces both ingress and egress NetworkPolicy.
Without it, Pods can bypass the chart's network restrictions. Verify that
the plugin preserves the exclusions for your cluster's Service routing.
The live chart gate checks proxy ingress and egress using reachable synthetic
targets, including private and metadata addresses. From the application Pod,
it checks that the proxy Service name resolves and that both a direct
connection to the outside target and a DNS query to the outside resolver are
refused. An unrestricted control Pod first reaches both listeners.

By default, the application's loopback relay forwards product calls to the
Session Service DNS name. If the deployment uses a different name for that
Service, set `application.productsDoorHost` to its DNS name or IPv4 address.
The host's products-door proxy exemption remains `127.0.0.1:8130`, alongside
each mapped connection relay `host:port`.

### Bundle and caller policy

The host serves every function the bundle's manifest names through the
`defineFunction` binding each compiled function exports, as the [Compose
reference host](../../examples/business-registration/README.md) does. To serve machine functions, stage the
Session runtime and generated gateway with the machine check and each
function's caller policy. Give Coordinator one service-function connection
per function. Point it at Session's public HTTPS `/api/machine/` base,
and request the functions resource and that function's `function:<id>`
scope with Coordinator's own OAuth signing credential. The application's
listener and network policy are shared by calls that Session has admitted.

Preload both claims before the release serves them. `prepare_local.py`
prepares only BReg's claims. Provision the `session.audit` claim root as a
real directory owned by UID/GID 65532 with mode `0700`, as for BReg's audit
claim. Copy the exported bundle into the `application.bundle` claim, owned by
UID 1000 and not writable by others, and give that claim a versioned name,
because a changed bundle needs a new claim. On a single K3s server,
[Serve a service project through Session](../../README.md#serve-a-service-project-through-session)
creates both claims and copies the bundle.

Session holds sign-ins only in memory. Any restart or replacement of the
Session Pod, including a `stop`, an upgrade or a changed Session input, signs
everyone out. Their data is kept, and they sign in again.

### Generate the runtime file and gateway from the Compose source

Generate the chart's runtime file and gateway from your service's Session
runtime file using the matching `registry-session` executable. The example
below uses the Compose reference service and also prepares its BReg runtime
and identity deployment files. For an application whose checked manifest has
an empty functions array, follow the
[page-only procedure](../../README.md#serve-a-signed-in-page-without-service-functions).

```bash
umask 077
python3 deploy/one_host_config.py --session-bin /path/to/registry-session \
  --source deploy/examples/business-registration/session.yaml \
  --breg-runtime deploy/examples/business-registration/breg-runtime.yaml \
  --identity-deployment deploy/examples/business-registration/identity-deployment.yaml \
  --chart-functions-door --public-origin https://apply.example.org \
  --issuer-origin https://identity.example.org \
  --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 \
  --upstream pages=127.0.0.1:8200 \
  --output /path/to/one-host
```

The script applies the origins you pass. With `--chart-functions-door`, it
binds the gateway's functions door to port 8130 and sends function requests to
the application relay at `127.0.0.1:8300`. The chart's network policy limits
port 8130 to the application Pod. The script checks the runtime file,
generates the gateway and verifies it. Pass `--check` instead of `--output` to
prove a directory is still current. Put both files in the one ConfigMap
`session.runtimeConfig` and `session.gateway.config` name, and match
`--listen` and each `--upstream` to `session.gateway.listenPort` and
`session.upstreams`.

With `--breg-runtime`, the output also holds `breg-runtime.yaml`: the Compose
BReg runtime file with the public and issuer origins you pass and the
[BReg input contract](#breg-input-contract)'s fixed container paths. It is the
source of the BReg runtime ConfigMap. Set the installation's identity and
database role values in it as the
[deployment guide](../../README.md#prepare-and-start-breg) shows. With
`--identity-deployment`, it holds `identity-deployment.yaml`, the identity
deployment with the public origin in its client redirects, which the
[ThunderID reference](../../identity/README.md) generates the issuer from.
Each source file must name `session.yaml`'s origins in the members that hold
them, so a file from another deployment is refused rather than half rewritten:
BReg's `listener.publicOrigin`, the `issuer` of each entry under
`authentication.oidc.issuers`, and each session app's `origin`, `redirectUris`
and `postLogoutRedirectUris`. Write `listener.publicOrigin`, each `issuer` and
each `origin` as one value on its own line, each redirect list as a one-line
list or a block list of URIs (a block list when a URI holds a comma), and each
issuer entry as a block mapping with its `issuer`. The generator refuses the
file, naming the line, when one of these members is written another way: as a
list where one value belongs, one value where a list belongs, an empty or nested
list, or with an anchor, alias, tag, flow mapping, quoted key, wrapped value or
inline comment. Other malformed YAML may be refused without a line number, or
left to the release's own checks named below. Every other line of an issuer
entry must also be plain block YAML, and a second document anywhere in the file
is refused the same way. The generator also refuses the file when an issuer
entry has no `issuer`, when the file has no `listener.publicOrigin`,
or when a session app has no `origin` or one of its redirect lists. The
generator reads these members line by line, the way the examples write them, to
catch a file copied from another deployment. It is not a YAML validator, so
check the generated files with the matching release's own tools before you
apply them: `bregctl check` with `--runtime-config` for the BReg runtime file,
as the [deployment guide](../../README.md#prepare-and-start-breg) does, and
`rstack identity check` for the identity deployment, as the [ThunderID
reference](../../identity/README.md#generate-exact-identity-resources) shows.

Generation happens when you author the inputs, not inside the cluster, so the
generated gateway is the reviewed file. The init containers verify it again
against the runtime file in the Pod. In TLS mode, pass `--tls-certificate
/run/tls/<name>.crt --tls-key /run/tls/<name>.key` and set
`session.gateway.tls.secretName`. The current Session CLI then requires a
numeric loopback HTTPS public origin, so TLS mode suits a port-forward or a
TCP pass-through. Behind an ingress controller that terminates TLS, generate
without TLS and with the public HTTPS origin.

Set `session.reviewDoor.enabled: true` for a Casework deployment that reads
live BReg context through Session. The chart then adds port 8131 to the
Session Service and admits that port only from this release's Casework Pods.
Both `session.networkPolicy.enabled` and `casework.networkPolicy.enabled`
must be true. The public Ingress keeps using the Service's HTTP port.

Supply the Session runtime file with `sourceReads` on the Casework module,
`reviewCheckListener: 127.0.0.1:8125`, `gateway.service.reviewCheckPort: 8125`
and `gateway.internalDoors.review: 0.0.0.0:8131` under
`container-private` network exposure. Generate and verify the gateway from
that runtime file. Pass `--chart-review-door` to `deploy/one_host_config.py` to
translate a Compose review socket to this port.

In the Casework runtime provider, set `humanSourceReads.mode: session`,
`humanSourceReads.readUrl` to
`http://<Session Service>.<namespace>.svc.cluster.local:8131/source/`
and `humanSourceReads.accessProfile` to the matching BReg source profile.
Keep the provider's BReg `baseUrl` and the corresponding operator-configured
Casework egress for service-identity reads.

The Session Pod can reach its named upstreams, and its dependency egress
must admit the issuer. The application reaches products through the
functions door.

## Ingress and network policy

Each enabled Ingress requires a host and an existing TLS Secret. Set the
cluster's `className`, annotations, host, and path independently for BReg, App
Kit, Casework, and Evidence. BReg's configured `listener.publicOrigin` must match its
externally visible HTTPS origin. Configure rate limiting in the ingress
controller. Every Service is ClusterIP only, and the schema refuses other
types. Expose a component through its Ingress.

NetworkPolicy is enabled by default. An empty ingress peer list admits no
other Pod, so list the ingress controller explicitly. On K3s, traffic that
originates on the Pod's own node is still accepted before policy is applied.
Host processes and `hostNetwork` Pods on that node can therefore reach the
plaintext service ports even with an empty list. Treat access to the node as
access to those ports. Each item under
`networkPolicy.ingress` is a standard `NetworkPolicyPeer`, for example a
namespace selector alone or a namespace and Pod selector together.

`dependencyEgress` lists exact standard peers and ports for PostgreSQL, OIDC,
and other required services. DNS egress is separately restricted to the
configured DNS namespace and Pod selectors. Use suitable CIDRs or in-cluster
selectors for dependencies, and account for provider address changes.
The chosen CNI must enforce NetworkPolicy.

Casework additionally exposes `casework.networkPolicy.bregContextEgress` for
the BReg API and token endpoint needed by current-source context providers.
Configure the scoped BReg client and access profile. Casework readiness checks
its database and audit sink. Test each configured provider separately.

Deploy partner endpoints as a separate release of this chart with their own
namespace and HTTPS hostname. The extension values define an exact public path,
a digest-pinned image, and any required egress. An endpoint that uses BReg
calls the HTTPS API with a scoped OAuth client. BReg enforces the token, client,
scope, access profile, and row boundaries.
[Extension endpoint guide](../../examples/intake-status/README.md)

Extension egress rejects an `ipBlock` that opens every address, such as
`0.0.0.0/0`, `::/0` or any prefix shorter than `/8`. It also rejects any block
inside the IPv4-mapped IPv6 range `::ffff:0:0/96`, such as `::ffff:0.0.0.0/96`,
however the IPv6 address is written. Write an IPv4 range in dotted IPv4 form,
such as `198.51.100.0/24`. This is a guard against
mistakes and not a security boundary, because several broader-than-intended
blocks can still be combined. Review extension egress as you would any
NetworkPolicy. The core workloads' own egress is not subject to this guard.

The database manifests in `deploy/postgres` admit connections only from Pods
labelled `registrystack.org/database-client: "true"`. The chart sets that
label on BReg, Casework, Coordinator, Messaging, Document Store and App Kit
serving Pods. It also sets it on the BReg, Casework, Coordinator, Messaging
and Document Store operation Pods.
Evidence and extension Pods do not carry it.

A bounded test environment may lack real TLS names in cluster DNS, and an
issuer served by the same cluster's ingress is reached at the ingress
controller's ClusterIP. In those cases, `breg.hostAliases` applies standard
Pod host aliases to BReg serving and operation Pods. `casework.hostAliases`
does the same for Casework. `appKit.hostAliases` and
`session.hostAliases` apply them to App Kit and Session. The
[deployment guide](../../README.md) shows the host alias, CA key and egress
rule an in-cluster issuer needs together.
Each entry has `ip` and a non-empty `hostnames` list. Both default empty. Use
normal DNS for production endpoint changes.

## Configure function connections

Set `functions.manifest` to the complete contents of `manifest.json` from
the same frozen bundle that `application.bundle` mounts. For a direct Helm
command, use `--set-file functions.manifest=/path/to/bundle/manifest.json`.
For the Registry Stack operator, include the manifest as a string in your
values file. The application checks that it starts with the same manifest.

Add one `functions.connections` entry for every name in the manifest's
`connections` map. Helm rejects missing and undeclared names.

```yaml
functions:
  connections:
    ledger:
      host: ledger-db.example.test
      port: 5432
      database: ledger
      secretName: ledger-db
    mainframe:
      host: 10.20.0.7
      port: 3270
```

For a PostgreSQL mapping, create the Secret named by `secretName` in the
release namespace. Its `credentials.json` key holds a JSON object with
`user` and `password`. The chart stages each credential in memory. It mounts
the `0400` file owned by the host user under `/run/secrets/functions` in the
application container. Restart the application after rotating a credential.

The chart creates a separate relay Pod and headless Service per mapping.
The application can reach the relays on their listen port. A numeric
destination gives its relay an egress rule for that address and port.
When a mapping changes, the chart gives the relay a new endpoint and mounts
the matching connection file for the application. The new endpoint selects only
Pods for that mapping revision.

The chart rejects forbidden IPv6 literals at render time. For a DNS
destination, the relay resolves one configured name and the chart renders
egress rules for the configured port with exclusions for reserved ranges.
Enforcement depends on the cluster's network plugin. A live cluster test
of the exclusions with an IPv6 DNS answer is planned. Use DNS you trust for
your destinations.

Use the relay endpoint from `ctx.connections` and configure the driver's
expected certificate name for the upstream server. Keep normal CA and
hostname verification enabled. The upstream server terminates TLS.

## Render one BReg operation

No Job is rendered by a normal release. Render one named operation with the
same deployment values and apply it only after operator review. The
`session.serve` and `application.serve` overrides are required when those
values serve Session and the page and function host, because the chart refuses
a serving front whose upstream product does not serve. The Casework and
Evidence commands below need them for the same reason:

```bash
helm template operation ./deploy/helm/registry-stack \
  --namespace directory \
  --values deployment-values.yaml \
  --set breg.serve=false \
  --set appKit.serve=false \
  --set casework.serve=false \
  --set session.serve=false \
  --set application.serve=false \
  --set breg.operation.enabled=true \
  --set-string breg.operation.name=activate-001 \
  --set-string breg.operation.kind=apply-initial \
  --show-only templates/breg-operation-job.yaml
```

The selected template emits the Job and its deny-ingress, bounded-egress
NetworkPolicy. It has no Helm hook annotation. Every command uses the matching
image's `/usr/local/bin/bregctl --format json` and the staged runtime file.
Both resources carry and select the unique
`registrystack.org/operation-id: <breg.operation.name>` label, so a retained
policy for another operation name does not admit this Job's egress.

| `breg.operation.kind` | Command behaviour |
| --- | --- |
| `verify` | Verifies the package without opening the database. |
| `doctor` | Checks startup dependencies without binding a listener. |
| `status` | Reads the activation ledger. |
| `plan` | Checks the candidate package with `--expected-digest`. |
| `apply-initial` | Explicitly passes `apply --initial` and `--expected-digest`. |
| `apply-successor` | Applies the separately mounted candidate with its exact digest. |
| `claim-status` | Reads the connected database instance claim. |
| `claim-adopt` | Explicitly selects adoption and passes `--acknowledge-original-retired`. |
| `reconcile` | Runs the read-only migration reconcile assessment. |

Set `breg.operation.operatorReference` to record an operator reference with
`apply-initial` and `apply-successor`. It is empty by default and the flag is
then omitted. `reconcile` always passes the fixed read-only reference
`helm-read-only-inspection` that its command requires. The other kinds do not
accept the flag.

An operation Job is refused while the same component has `serve: true`. Set
`serve: false` for BReg, Casework or Evidence before rendering its operation.

For a successor plan or apply, keep `breg.runtimeConfig` and `breg.package`
bound to the active configuration and package. Bind the target claim and
digest separately with `breg.operation.candidate.existingClaim` and
`breg.operation.candidate.expectedDigest`. The operator does this using
the deployed Helm values and the reviewed successor. Use the product's
operator procedure for changes that require a BReg `--backup` binding. The
chart has no path that passes `--backup`, so a destructive BReg migration on
Kubernetes cannot be run through it.

## Keep an operation report

An operation Job is removed after `ttlSecondsAfterFinished` (24 hours by
default), and its Pod logs go with it. Save the report before then, for
example with `kubectl logs job/<job-name> --namespace <namespace> >
<operation-name>-report.json`. BReg, Casework and `evidence check` write JSON.
Evidence authority commands write text. Store the file with the change record.
Raise `ttlSecondsAfterFinished` only when you cannot collect it in time.

Every operation Job runs one Pod, and Kubernetes never retries it. The chart
fixes `backoffLimit: 0`, and it is not a setting. The Job's logs are therefore
the report of that one attempt. After a failure, review the report and start a
new operation with a new name.

## Render one Casework operation

Normal releases render no Casework Job. First stop the release with the
operator's `stop` command (see "Back up a consistent installation" in
[`deploy/OPERATIONS.md`](../../OPERATIONS.md)). It applies `serve: false` through
Helm and waits until no Pod of the release is running. Confirm that with
`sudo k3s kubectl -n directory get pods -l app.kubernetes.io/instance=directory`.
Then render one named operation, review both the Job and its unique-operation
NetworkPolicy, and create them using the product-owned operator procedure:

```bash
helm template casework-operation ./deploy/helm/registry-stack \
  --namespace directory \
  --values deployment-values.yaml \
  --set breg.serve=false \
  --set appKit.serve=false \
  --set casework.serve=false \
  --set session.serve=false \
  --set application.serve=false \
  --set casework.operation.enabled=true \
  --set-string casework.operation.name=apply-001 \
  --set-string casework.operation.kind=apply \
  --set-string casework.operation.operatorReference=CHANGE-1234 \
  --set-json 'casework.operation.backupReferences=["backup-before-activation"]' \
  --show-only templates/casework-operation-job.yaml
```

Every command uses `/usr/local/bin/caseworkctl --format json` from the pinned
Casework image and `/etc/registry-casework/runtime.yaml`:

| `casework.operation.kind` | Command behaviour |
| --- | --- |
| `plan` | Reads runtime state and reports the package activation plan. |
| `doctor` | Checks the documented startup dependencies without serving. |
| `apply` | Applies the plan using the separate migration role and optional operator and backup references. |

Operation names are part of the Job and NetworkPolicy selector through
`registrystack.org/operation-id`. Use a unique name for each attempt.
Operator and backup references are retained in audit records. Do not place
credentials or personal data in them. Run `stop` before `apply`, as above, and
do not set `casework.serve: true` until the operation succeeds and its report
has been reviewed.

After you have saved and reviewed the report, delete the Job and its
NetworkPolicy. The operator does this for BReg operations, because it ties each
policy to its Job. Helm does not for these manual steps, so the policy stays
until you remove it:

```bash
sudo k3s kubectl -n directory delete job,networkpolicy \
  -l registrystack.org/operation-id=apply-001,app.kubernetes.io/component=casework-operation
```

Rendering proves manifest shape only. It does not prove database migration,
backup validity, restore, BReg context access, ingress routing, or a composed
Casework journey. `doctor` also does not exercise every issuer, provider, or
source integration.

## Render one Evidence operation

Normal releases render no Evidence Job. Install the reviewed bundle and
runtime inputs. Then stop the release with the operator's `stop` command and
confirm that no Pod of the release is running, as for Casework above. Activate
the separately reviewed authority, inspect its result or history, then permit
serving:

```bash
helm template evidence-operation ./deploy/helm/registry-stack \
  --namespace directory \
  --values deployment-values.yaml \
  --set breg.serve=false \
  --set appKit.serve=false \
  --set casework.serve=false \
  --set session.serve=false \
  --set application.serve=false \
  --set evidence.serve=false \
  --set evidence.operation.enabled=true \
  --set-string evidence.operation.name=activate-001 \
  --set-string evidence.operation.kind=authority-activate \
  --set-string evidence.operation.operatorReference=CHANGE-5678 \
  --show-only templates/evidence-operation-job.yaml
```

| `evidence.operation.kind` | Exact product command and scope |
| --- | --- |
| `check` | `evidence check --runtime-config /etc/registry-evidence/runtime.yaml --format json` validates the bundle and runtime inputs offline. |
| `authority-activate` | `evidence authority activate --runtime-config ... --document /etc/registry-evidence/compiled-authority.yaml` writes retained authority state and activation audit. |
| `authority-history` | `evidence authority history --runtime-config ...` reads committed history after an uncertain or completed activation. |

Only `check` has the released `--format json` option. The v0.46.0 authority
commands have no output-format flag. The chart preserves their native text
reports and exit status instead of claiming JSON output.

Activation receives only `evidence.activationSecrets`, the compiled authority,
and writable audit and authority PVCs. It does not receive source credentials
or Transit proxy credentials. History receives the authority PVC read-only.
The check Job receives neither Secret nor writable storage. Each Job and its
deny-all NetworkPolicy carry the unique
`registrystack.org/operation-id: <evidence.operation.name>` selector and have no
Helm hook annotation.

After you have saved and reviewed the report, delete the Job and its
NetworkPolicy, as for Casework above. Use the component
`evidence-operation` and the operation name you rendered:

```bash
sudo k3s kubectl -n directory delete job,networkpolicy \
  -l registrystack.org/operation-id=activate-001,app.kubernetes.io/component=evidence-operation
```

The Casework operations have no status kind, and the chart exposes no BReg
metrics port.

The v0.46.0 `evidence` binary has no `authority check` subcommand, and the
released Evidence image contains no `evidencectl`, so the chart does not invent
either operation. The check Job deliberately omits
`--require-runtime-dependencies` and `--require-audit-under`. A production
dependency check needs the long-running workload-local Transit proxy. That
proxy would prevent a standard Job sidecar from completing on every Kubernetes
version supported by this chart.
The serving process performs the actual package, authority, secret, signer,
audit, and source-credential startup checks. `/ready` rechecks the signer,
audit writer, subject-binding key, and source credentials. Route traffic only
after readiness succeeds. A rendered Job is not a live signer, source,
authority, audit durability, or assertion proof.

## Checks

The chart schema rejects tags, malformed digests, unknown top-level values,
and missing required references for enabled workloads. Run the contract suite
with the pinned Helm binary:

```bash
HELM_BIN=/path/to/helm bash deploy/helm/registry-stack/tests/chart-contract.sh
```

The Compose recipe owns `egress.conf` and `egress.sh`. When editing either
source, copy it into the chart's `files/` directory. The contract suite checks
that each copy is a regular file and matches the Compose source byte for byte.

The suite lints the chart, renders serving and inactive releases, and renders
each sensitive operation shape. It checks security and persistence invariants
and proves malformed digests are refused. It does not start Kubernetes, BReg,
Casework, Evidence, PostgreSQL, a Transit provider, an ingress controller, or
App Kit.

`tests/cluster/run-one-host.sh` does start a cluster. On a Linux amd64 host
with Docker, it creates a throwaway K3s cluster with k3d and runs the Compose
recipe's ThunderID and PostgreSQL beside it. `deploy/stack_operator.py`
installs BReg, Session, the gateway and the application from this chart, then
the run checks status, stops the release and reopens it, and serves the
business-registration preview through them. The Compose recipe's signed-out probe runs against the
gateway, then a browser signs in, registers a business and reads it back.
The same run proves the mapped connection relays and functions door. It checks
that the application reaches a synthetic upstream through Squid, that an
unselected Pod cannot reach Squid, and that direct connections from the proxy
Pod to reachable private and metadata addresses fail. CI runs it as the
`chart-cluster` job.
