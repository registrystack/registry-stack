# Registry Stack Helm chart

This chart is a reference. It shows one way to run Registry Stack on a single
K3s server.

It is outside the Registry Stack 1.0 compatibility promise. Release tags carry
this chart in the source tree, and no packaged chart is published as a release
artifact. Its values, templates, and scripts can change in any release with no
deprecation period.

**What is tested.** Pull requests matching the chart, operator, or reference
host paths and full CI sweeps run the `deployment` and `chart-cluster` jobs in
`.github/workflows/ci.yml`. `deployment` lints the chart and renders every
workload and operation Job without starting Kubernetes. `chart-cluster` runs
`tests/cluster/run-one-host.sh` on a disposable single-node K3s cluster in k3d
with binaries built from the same commit, installing the business-registration
example through `stack_operator.py`, stopping and reopening it, running a
browser and Casework review-door journey through Session, checking function
outbound rules, and checking stale-bundle refusal on a chart-only Helm upgrade.
See [Tested scope](#tested-scope) for the exact triggers, environment, and
limits.

**What is not tested.** A release's published images or tools on the chart. An
upgrade from one release to the next. The walkthrough on a real amd64 server.
Backup and restore on a live cluster or server. Pod kill, node failure, or a
full volume. More than one server or replica. Any Kubernetes distribution other
than K3s in k3d. Coordinator, Messaging, Evidence, Evidence OpenID4VP, Document
Store, App Kit, and extension endpoints are checked as rendered manifests only
and are not run on a cluster.

**If your institution requires Kubernetes,** treat this chart as a starting
point that you own. Rehearse install, upgrade, backup, restore, and node
failure on your own infrastructure before you rely on it. A supported
Kubernetes profile is tracked in
[GH#497](https://github.com/registrystack/registry-stack/issues/497). See
[What a supported Kubernetes profile requires](#what-a-supported-kubernetes-profile-requires).

**For a first deployment,** start from the
[Compose reference host](../../examples/business-registration/README.md), which
Stack release candidates that ship `registry-session` run against in the
`reference-host` workflow job.

## Which release the chart targets

The chart's `appVersion` gives the reference Registry Stack release. Use its
[authenticated release manifest](../../../release/VERIFY.md) for product
image digests and matching product tools. Use this checkout for the chart,
preparation scripts, and reference host build. The path-gated `chart-cluster`
CI job exercises the chart with binaries built from the same commit rather than
published release images or tools. See [Tested scope](#tested-scope).

This chart deploys nine independently controlled workloads:

- Base Registry Engine (BReg) from a Registry Stack release image.
- Registry Casework from the same Registry Stack release.
- Registry Evidence from the same Registry Stack release.
- Registry Coordinator from the same Registry Stack release.
- Registry Messaging from the same Registry Stack release.
- Registry Document Store, in Beta, from the same Registry Stack release.
- One prebuilt Registry App Kit image supplied by the adopter.
- Registry Session and its Envoy gateway, the one public front of a service
  project, from the same Registry Stack release.
- One service project's page and function host, as an image the adopter
  builds the way the Compose reference host does.

All workloads are off by default. Set both `enabled: true` and `serve: true`
for a component before the chart renders its Deployment, Service, Ingress, and
NetworkPolicy. Keeping `serve: false` makes an inactive staging release render
no serving workload. Render operation Jobs separately, including the optional
Job for provided function databases.

Use the [deployment guide](../../README.md) for Ubuntu K3s and existing
Kubernetes. Prepare the named inputs. Then test the selected release, its
dependencies and your recovery procedure on the target infrastructure.

For an independently provisioned BReg package claim, you can stage the sealed
package in a relative directory and set `breg.package.subPath` to that
directory. Use a real directory with the package ownership and permissions
BReg requires. The serving Pod and lifecycle Jobs mount it read-only at
`/var/lib/breg/package`. The operator carries a successor's own subdirectory
to the candidate mount during upgrade. The plan and apply Jobs of an upgrade read
the deployed `breg.runtimeConfig` with the target image. If the target release
refuses that file, name a ConfigMap with the file as written for the target
release in `breg.operation.activeRuntimeConfig`. The single-server `prepare_local.py`
recipe stages the package at the claim root and refuses `breg.package.subPath`.

## Tested scope

Two CI jobs in `.github/workflows/ci.yml` check this chart. Both are path-gated
by `.github/scripts/ci_changes.py` and do not run on every repository change.

### Manifest render and contract checks (`deployment` job)

- **When it runs:** full CI sweeps and pull requests matching `deploy/**`,
  `crates/registry-bregctl/src/apply_lifecycle.rs`, or
  `release/scripts/candidate-host*.compose.yaml`.
- **Environment:** GitHub Actions `ubuntu-24.04` with the pinned Helm binary
  (`deploy/bin/install-helm.sh`), `yq` v4, and the shared CI-profile
  `registry-session` binary.
- **What it checks:** `shellcheck` and `shfmt` on the proof scripts, Python
  unit tests under `deploy/**/tests/`, and `tests/chart-contract.sh`
  (`tests/test_chart_contract.py`). The contract suite lints the chart and
  renders serving, inactive, and operation Job manifests for BReg, Casework,
  Evidence, Evidence OpenID4VP, Coordinator, Messaging, Document Store, App
  Kit, Session, the page and function host (including page-only mode), the
  function egress proxy, connection relays, and extension endpoints.
- **Limitations:** starts no Kubernetes cluster, database, issuer, Transit
  provider, ingress controller, or product runtime.

### Disposable cluster smoke (`chart-cluster` job)

- **When it runs:** full CI sweeps and pull requests matching `deploy/helm/**`,
  `deploy/helm_service_bundle.py`, `deploy/one_host_config.py`,
  `deploy/stack_operator.py`, `deploy/state_bundle.py`,
  `deploy/bin/install-helm.sh`, `deploy/examples/business-registration/**`,
  `clients/typescript/*.ts`, `clients/typescript/tsconfig*.json`,
  `products/platform/scripts/prepare-service-preview-locks.mjs`,
  `.github/workflows/ci.yml`, service-preview inputs, or Rust crates in the
  dev-runner harness, `registry-session`, `registry-breg`, or
  `registry-bregctl`. Changes limited to `deploy/README.md`,
  `deploy/OPERATIONS.md`, `deploy/prepare_local.py`, or
  `deploy/bin/bootstrap-k3s.sh` do not trigger it.
- **Environment:** GitHub Actions `ubuntu-24.04` (Linux amd64) running
  `tests/cluster/run-one-host.sh` on a disposable single-node K3s cluster in
  `k3d` with Traefik disabled (`--disable=traefik@server:0`) and `--no-lb`.
  It packages CI-profile binaries built from the same commit (`rstack`,
  `registry-session`, `breg`, `bregctl`, `casework`, and `caseworkctl`) into
  local images in a throwaway `k3d` registry, together with a freshly built
  `functions-host` image. ThunderID and PostgreSQL run outside the cluster in
  Docker Compose containers joined to the `k3d` node networks. Gateway traffic
  enters through `kubectl port-forward`, not Traefik Ingress.
- **Components and scenarios:**
  - Generates a reviewed Helm service bundle (`deploy/helm_service_bundle.py`)
    and verifies `session.yaml` and `envoy.json` against
    `deploy/one_host_config.py`.
  - Confirms `stack_operator.py install` refuses a mismatched database ID
    before creating any ConfigMap, Helm release, or activation Job.
  - Provisions BReg and provisions and activates Casework against the Compose
    PostgreSQL container outside the chart, then installs BReg, Casework,
    Session (with Envoy gateway, functions door, and review door), the
    business-registration page and function host, Squid egress proxy, and two
    mapped connection relays through `stack_operator.py install`, runs
    `status`, `stop`, and reopens with `install`.
  - Runs the Compose signed-out smoke script and a Chromium browser journey
    (`tests/cluster/browser.mjs`) that signs in through Session, verifies
    static asset digests, registers and reads back a synthetic business,
    proves mapped PostgreSQL and TCP connection relays, submits a BReg
    Proposal, claims a Casework review task, and reads live BReg review
    context through Session's review door (using test-only Envoy sidecars
    patched onto BReg and Casework for the review fixture loopback paths),
    confirming `403 session.refused` on unauthenticated review-door reads,
    `source-swap` in the Session audit log, and no browser `Authorization`
    header.
  - Verifies NetworkPolicy isolation around the functions door, review door,
    PostgreSQL, BReg, and an unadmitted Pod, and runs
    `tests/cluster/prove-egress.sh` against synthetic isolated public, private,
    and metadata targets plus an outside DNS server to verify Squid ingress and
    egress enforcement and refusal of direct outside HTTP and DNS access from
    the application Pod.
  - Runs a chart-only Helm upgrade (adding a ConfigMap template with unchanged
    values) and checks that `stack_operator.py install` and `stop` refuse the
    stale bundle while keeping the Helm revision intact. This exercises
    stale-bundle refusal only and is distinct from a release-to-release
    upgrade.

### Release workflows and what is not tested

No release-candidate or release workflow job runs this Helm chart. In
`.github/workflows/release-candidate.yml`, the `reference-host` job runs the
sealed candidate's images and tools on the
[Compose reference host](../../examples/business-registration/README.md) for
Stack candidates that ship `registry-session`, not on Kubernetes.

The following are not tested in CI:

- Published release images or published tools deployed through this chart.
- A release-to-release upgrade or state migration through this chart and
  `stack_operator.py`.
- The walkthrough on a fresh amd64 Ubuntu server (`deploy/bin/bootstrap-k3s.sh`,
  `deploy/prepare_local.py`, Traefik HTTPS Ingress, real DNS, and TLS),
  tracked in [GH#3027](https://github.com/registrystack/registry-stack/issues/3027).
- Backup and restore (`deploy/state_bundle.py` with Restic and `adopt-restored`)
  on a live cluster or real server.
- Failure drills: pod kill, node failure or reboot, an upgrade killed mid-step,
  or a full volume.
- Multi-node clusters or more than one replica per workload.
- Any Kubernetes distribution other than K3s in `k3d`.
- Cluster execution of Coordinator, Messaging, Evidence, Evidence OpenID4VP,
  Document Store, App Kit, or extension endpoints (checked as rendered
  manifests only).

## What a supported Kubernetes profile requires

A supported Kubernetes profile is tracked in
[GH#497](https://github.com/registrystack/registry-stack/issues/497). Moving
this chart from a reference into the
[1.0 compatibility promise](../../../docs/site/src/content/docs/reference/api-stability.mdx#outside-the-promise)
requires all fourteen pieces of evidence:

1. The walkthrough run as written on a fresh amd64 server, with no substitutes
   and a dated record
   ([GH#3027](https://github.com/registrystack/registry-stack/issues/3027)).
2. A release-candidate job that runs the chart with the sealed candidate's
   images and tools, for every workload the chart offers.
3. An upgrade from the previous release to the candidate through
   `stack_operator.py`, including a product with migrated state.
4. A backup and restore drill on the chart, including Coordinator's restore
   hold.
5. Failure drills: pod kill, node reboot, an upgrade killed at each step, and
   a full volume.
6. Egress proven on an enforcing network plugin in that same run, with the
   stated DNS difference from Compose
   ([GH#3005](https://github.com/registrystack/registry-stack/issues/3005),
   closed in v0.54.0).
7. Replica readiness: the sealed PostgreSQL Session store
   ([GH#3004](https://github.com/registrystack/registry-stack/issues/3004)) and
   a stated replica limit per workload, refused outside it.
8. A versioned values contract with a drift gate, under the configuration rules
   of the
   [API stability policy](../../../docs/site/src/content/docs/reference/api-stability.mdx#what-counts-as-a-breaking-change).
9. A packaged, signed chart in the release manifest and `SHA256SUMS`. Today
   none is published.
10. A support matrix: K3s and Kubernetes versions, architecture, network
    plugin, ingress, and storage.
11. Operator pages on the docs site with evidence anchors, and the walkthrough
    in the tutorial runner.
12. The Kubernetes trust boundary on each product's security page.
13. A named owner, and the chart's pins inside the security support window.
14. Proof that chart and Compose host remain two packagings of one profile from
    one source, as `one_host_config.py` does for Session and the gateway today.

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
- `documents.image.repository` and `.digest` from that manifest (Document
  Store images start with v0.57.0).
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

### One serving image with separate processes

You can use one serving image digest for BReg, Casework, Coordinator,
Messaging and Evidence. Each runs in its own Deployment. This changes how
many serving images you maintain. The number of Pods, database roles,
listeners and audit destinations stays the same. A fix to one product can
require rebuilding and rolling out the shared image to every product.
Keep the native images for administration, migrations, activation and rollback.
[Verify the release](../../../release/VERIFY.md#verify-release-identity-and-image-bindings)
and look for `registry-service-runtime` in its authenticated manifest.
Use [the repository from `final_ref` and the recorded digest](../../../release/SERVICE-RUNTIME.md#use-a-numbered-release).
Keep native images on earlier releases and nightlies. Stop if an expected
image is missing. For a [source build](../../../release/SERVICE-RUNTIME.md#build-locally),
verify the build and its exact digest under your own deployment policy.

With a UI or Functions, use the
[reviewed service bundle](../../README.md#generate-and-review-a-helm-service-bundle)
and its `--service-runtime-image` option. Its supported workload combinations
still apply. The [Coordinator Compose example](../../examples/business-registration/README.md#run-with-a-local-service-runtime-image)
exercises the same separation with a machine caller.

For an API-only service, use Python 3, Helm 4 and a copy of `rstack`
built from the same source as the runtime. No Node installation is needed. Set
`runtime_image` to the verified `registry/repository@sha256:…` reference.
To try BReg alone, run this from the source root with a fresh output
directory. The [example values](examples/breg-service-values.yaml) leave
`serve: false`, so the staged render contains no Kubernetes objects. The last command
previews one Deployment, one Service and one NetworkPolicy offline.

```bash
set -euo pipefail
project=products/breg/examples/minimal
chart=deploy/helm/registry-stack
out="$(mktemp -d)"
printf 'Review files in %s\n' "$out"
cp "$chart/examples/breg-service-values.yaml" "$out/deployment-values.yaml"
python3 -B deploy/helm_runtime_values.py \
  --service "$project/service.yaml" \
  --service-runtime-image "$runtime_image" > "$out/serving-images.json"
helm template directory "$chart" --namespace directory \
  --values "$out/deployment-values.yaml" --values "$out/serving-images.json" \
  > "$out/staged.yaml"
helm template directory "$chart" --namespace directory \
  --values "$out/deployment-values.yaml" --values "$out/serving-images.json" \
  --set breg.serve=true > "$out/workloads.yaml"
```

Do not install the example as supplied. Replace both `registry.invalid`
references and their digests with the verified staging and native BReg
images. Replace the package digest and every `example-` name with the
[prepared BReg inputs](#breg-input-contract). Allow only approved callers
and dependencies, including PostgreSQL, in the network policy. Keep
credentials in separate Secrets. Complete the BReg operations before
setting `breg.serve: true` in your own values and reviewing the render again.

If the helper reports a plan failure, run
`rstack --format json service plan "$project/service.yaml"` locally with
the same workspace root and compiler. Inspect the diagnostic privately,
correct the input and rerun the helper. Discard any partial output.

Supply `--workspace-root` only when a declared project lives in a sibling
directory inside that root. The selection enables one project per declared
product. It leaves the `serve` and operation settings unchanged. For example,
to add Messaging, declare `products.messaging.path` and its roles in
`service.yaml`. Prepare the [Messaging inputs](#coordinator-and-messaging-input-contract)
with `messaging.serve: false`. Regenerate the selection. It enables both
products for you. Preview with both serving flags set to true.

The chart rejects missing or extra enabled runtime products. Removing a
product from `service.yaml` does not stop a running workload. Drain it
first. Review its retained work and storage, clear any operation settings
and set `messaging.serve: false`. If your base values also enable
Messaging, set `messaging.enabled: false` there. Remove the declaration,
regenerate the selection and render again. Review the result before using
the same two values files for an installation. The API-only helper
refuses applications that need the Session or Functions checks.

Check that each product receives only its own runtime file and credentials.
Keep the Transit proxy in the Evidence Pod. A common executable contains
all five servers, so access to another product's credentials would defeat
this isolation. Keep separate network policies, storage and database roles.
The executable accepts one product and an absolute runtime path. It refuses
development mode and grouped execution. Its exit status is 2 for invalid
usage or posture and 1 for startup failures, including unavailable Evidence
dependencies. Use the selected product's diagnostic and readiness probe
to investigate a failed start.

For Functions, keep the Node 24 host separate behind the Session gateway.
The host checks the bundle, manifest and deployment declaration digests.
The bundle generator also compares handlers, product grants, connection
kinds, SQL files and store collections to the compiled service. It checks
the exported access report against `rstack service access-report` and
matches the host's timeout, body size, concurrency and streaming settings
to the effective limits for each handler. After a change, export the
application again and review the new bundle and access report. Give
`functions.secretName` a dedicated Kubernetes Secret only when handlers
declare application secrets. Use the exact declared keys. The prefixes
`connection-` and `service-store` are reserved. The chart stages only those
keys in memory and mounts them read-only for Node. The host process can
read the union of the application's keys. Use separate deployments for
handlers with different trust boundaries.

Before switching images, retain the reviewed native values and stop
admission. Drain work and confirm the old Pods have terminated. Check the
replacement privately on the same endpoints and stores before reopening.
To return to native images, regenerate the bundle or API-only values from
the same `service.yaml` without `--service-runtime-image`. For the API-only
example, replace the generated values file in the render. Dropping it
entirely can disable products that only this file enables.

```bash
python3 -B deploy/helm_runtime_values.py \
  --service "$project/service.yaml" > "$out/native-images.json"
helm template directory "$chart" --namespace directory \
  --values "$out/deployment-values.yaml" --values "$out/native-images.json" \
  --set breg.serve=true > "$out/native-workloads.yaml"
```

Review that the same products serve on the same endpoints with their
native images and commands. Follow the same drain and reopen procedure.
Preserve the current database, activation receipts and audit history.

## BReg input contract

Set these references when `breg.enabled` is true:

| Value | Existing input | Pod path |
| --- | --- | --- |
| `breg.runtimeConfig.configMapName` and `.key` | `BRegRuntimeConfig` file | `/etc/breg-runtime/runtime.yaml` |
| `breg.runtimeSecrets.secretName` | Runtime-only secret files | `/etc/breg-secrets/*` |
| `breg.migrationSecrets.secretName` | Migration-only secret files, operation Jobs only | `/etc/breg-secrets/*` |
| `breg.package.existingClaim` | Preloaded immutable package PVC | `/var/lib/breg/package` read-only |
| `breg.audit.existingClaim` | Retained audit PVC | `/var/log/breg` read-write |

The runtime ConfigMap must state exactly this listener and these container
paths:

- `listener.bind: 0.0.0.0:8080`, with
  `listener.tlsTermination: operator-controlled-upstream` and
  `listener.networkExposure: container-private`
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
Vault Agent configuration that reads a Kubernetes service-account token does
not work with this chart. Use a proxy authentication method whose credential is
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

For a dedicated Transit endpoint in the cluster, restrict both ends of the
connection. Product egress rules alone leave unrelated workloads free to
contact a provider that accepts traffic from anywhere.

1. Have the provider operator review the [ingress example](examples/transit-ingress.yaml).
   It selects Transit Pods in `signing` and admits TCP 8200 only from
   Evidence Pods in the `pilot` release in `registry-pilot`. Replace the
   names, labels and port with the actual values. Keep both selectors in
   the same peer so the namespace **and** Pod labels must match.
2. Review the provider's other callers and policies. Kubernetes combines
   allowed traffic across policies. A broader rule can still grant access,
   and applying the first ingress policy can cut off other legitimate clients.
   Apply the provider policy separately in the signing namespace.
3. Merge the corresponding [egress values](examples/transit-egress-values.yaml)
   into the reviewed release. Keep required issuer and register rules under
   `dependencyEgress`. Check the rendered policies before deploying.
4. Verify connectivity from the Evidence Pod, then verify that an unrelated
   workload and each other product cannot reach the same endpoint. Confirm
   readiness and a signed test answer. Repeat after changing either policy.

Restrict who may create or relabel Pods and change policies in these
namespaces. Labels select the network path. The provider must authenticate
the proxy and restrict it to the approved signing key and operations.
For an external provider, enforce the equivalent inbound controls there.

### Credential status reconciliation

Set `evidence.credentialStatus.reconcile.schedule` to render a CronJob that
reconciles one requirement's credential status entries with BReg. Its
`status-extract` init container runs `bregctl data status-extract` in the BReg
image with a private-key JWT, and its `reconcile` container runs
`evidence credential-status reconcile` on the result. The extract is as
sensitive as the register, so it stays in a memory-backed volume and the
reconcile command removes it when a run ends. Scheduled runs never overlap and are not
retried, and a run that hangs ends after an hour. Exit 4 is a guard stop that
changes nothing. If the job's JSON report names missing pseudonym key versions
in `guard.missingPseudonymKeyVersions`, restore those keys first. Otherwise a
person reads the count from the report and, if they accept it, starts one Job from the CronJob with the report's
`--accept-guard <count>` flag added to the `reconcile` container. The status database URLs and
`credentialStatus.hookSources[].hmacSha256KeyRef` keys are ordinary secret
references in `evidence.runtimeSecrets`. Admit the status database in
`evidence.networkPolicy.dependencyEgress`, which the serving Pod and the job
both receive.

| Value | Meaning |
| --- | --- |
| `evidence.credentialStatus.reconcile.schedule` | Cron schedule. Empty renders no CronJob |
| `evidence.credentialStatus.reconcile.requirement` | Handle of the requirement whose `sourceChanges` mapping the extract serves, also passed as the extract's `--mapping` |
| `evidence.credentialStatus.reconcile.bregUrl` | HTTPS base URL of BReg (bregctl accepts HTTP only for loopback) |
| `evidence.credentialStatus.reconcile.recordType`, `.profile`, `.fields`, `.statusField`, `.publisher` | The matching `bregctl data status-extract` arguments. The job mounts `breg.package` read-only for `--package` |
| `evidence.credentialStatus.reconcile.tokenEndpoint`, `.clientId`, `.issuer`, `.resource`, `.scopes` | Private-key JWT client credentials for BReg |
| `evidence.credentialStatus.reconcile.privateJwkSecretName` | Secret holding the client's private JWK under the key `private.jwk`. Only the extract step receives it, and the reconcile container never does |
| `evidence.credentialStatus.reconcile.caBundleKey` | Optional key in that Secret holding PEM roots for BReg and the token endpoint when they use a private CA. Only the extract step receives it, as `SSL_CERT_FILE` |
| `evidence.credentialStatus.reconcile.extractSizeLimit` | Size limit of the in-memory extract volume, `64Mi` by default. An extract takes about 130 bytes per record, and the volume counts against the containers' memory limits, so keep it under them |
| `evidence.credentialStatus.reconcile.bregEgress` | Egress rules for BReg and the token endpoint, admitted for the job only |

The job writes its audit record to `evidence.audit.existingClaim`, so that
claim must be mountable by the job while Evidence serves.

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

- `listener.bind: 0.0.0.0:8095`, with
  `listener.tlsTermination: operator-controlled-upstream` and
  `listener.networkExposure: container-private`.
- `secretProviders.file.root: /run/secrets/evidence-oid4vp`.
- `audit.destination: file` and `audit.path: /var/lib/registry-evidence-oid4vp/audit.jsonl` (or `audit.destination: stdout` if your cluster collects structured stdout. The crate accepts both through `registry-platform-audit`, and the chart follows the Evidence durable-PVC pattern).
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

Kubernetes lets Coordinator finish its calls for
`coordinator.terminationGracePeriodSeconds`, 31 by default. The chart cannot read
`runtime.yaml`. If you raise `attemptTimeoutMilliseconds` of a connection above
10,000, set this value to the new time in seconds plus 21, in the same change or
before. A running Pod keeps the value that it started with, so a change that
comes later cuts a long call, and its command waits for a person. Afterwards
`shutdownGraceSeconds` in `coordinatorctl doctor` must be at least 10 less than
this value.

Provision each database before the first apply, as the database owner, with
`coordinatorctl provision` or `messagingctl provision` and the administrator
URL, or apply the script `--print-sql` prints. The chart holds no database
administrator credential. `<product>.operation` then renders one Job:
`plan`, `apply`, `apply-initial`, `deployment-status` or `doctor` for
Coordinator, and `plan`, `apply` or `status` for Messaging. Set
`serve: false` while it runs. The `apply-initial` Job ignores
`ttlSecondsAfterFinished` and mounts the migration Secret, like `apply`.
Set `coordinator.operation.operatorReference` to the change or ticket
identifier for a Coordinator `apply` or `apply-initial`. The activation
ledger records it as a keyed hash.

**Change an address, client, scope or limit of a connection.** Coordinator
serves only the connections that were last applied. Create the changed runtime
file as a ConfigMap with a new name and set
`coordinator.runtimeConfig.configMapName` to it. Set `coordinator.serve: false`,
run the `plan` Job and read `settingsChanged`, then run the `apply` Job. Then turn
the operation off and set `serve: true`. Without `apply` the Pod does not start,
and its log says `settings-not-applied`. `apply` refuses while open cases use the
old connection.

The network policies follow the workflow. When Coordinator is served, BReg,
Casework and Messaging admit it, Casework may reach Coordinator's completion
endpoint, and Coordinator reaches each served product at its Pod port.
Coordinator's `networkPolicy.ingress` lists the callers that start runs.
Each product's `dependencyEgress` admits PostgreSQL and the issuer, and
Messaging's also admits the mail relay.

## Document Store input contract

The Document Store holds document bytes in custody for an owning system and
releases an exact, verified version to the recipient a document grant names.
It is in Beta. Pin its release image by digest from the release manifest:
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
| `session.runtimeSecrets.secretName` | Client secrets, audit hash key, call-context signing key, store database URLs, optional database CA, sealing key and optional CA bundle | `/run/session-secrets/*` |
| `session.gateway.tls.secretName` | Optional gateway certificate and key | `/run/tls/*` |
| `session.audit.existingClaim` | Retained audit claim | `/var/lib/session` read-write |
| `application.publicOrigin` | Public origin matching Session | `REGISTRY_FUNCTIONS_PUBLIC_ORIGIN` |
| `application.bundle.existingClaim` | Frozen preview bundle from `rstack dev export-preview` | `/run/bundle` read-only |

Session keeps sessions and sign-ins in progress in its own PostgreSQL
database. The runtime file's `session.store` block names the two database
URLs (`migrationUrlRef` and `runtimeUrlRef`), the optional database CA
(`caBundleRef`) and the sealing key (`sealingKeys.current.keyRef`, 32 random
raw bytes) as `secret:file/` references. Put those files in
`session.runtimeSecrets.secretName`. The chart adds no value for them and
does not check them. Give the database a migration role that owns it and a
runtime role that may only connect. Session applies its own migrations at
start and grants the runtime role its tables. The Session Pod carries the
`registrystack.org/database-client` label. Add the database to
`session.networkPolicy.dependencyEgress`, as for the other products. Back up
the database with your other product databases. Keep the sealing keys
separate from database backups. Restore the keys that sealed the rows in
that backup or affected people must sign in again.

A function with a webhook caller names a secret in its `service.yaml`. Only
Session receives it: put it in `session.runtimeSecrets.secretName` under the
key `webhook-NAME`, where `NAME` is the caller's `secret`. The application Pod
never mounts it. Webhook deliveries arrive on the public origin under
`/api/webhooks/functions/`, through the same ingress as pages.

Each `session.upstreams` entry names a gateway cluster, its loopback port and
a target of `breg`, `casework`, `coordinator`, `pages` or `functions`. The
target component must be served by the same release. A Session module with
`product: coordinator` uses its own Coordinator audience and the loopback
host and port matching the entry. Keep the Coordinator Service private and
enable its NetworkPolicy so only the configured callers can reach its Pod
port. The chart renders this route with a reviewed service bundle or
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
Set `application.egressProxy.resources` to size the proxy. The connection
relays keep `application.relay.resources`. To choose the proxy's nodes, set
`application.egressProxy.nodeSelector`, `tolerations` and `affinity`. The proxy
does not take the placement of `application`, so set both when only one node
pool may run them.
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

Session runs as one replica and keeps sign-ins in its database. A restart
or replacement of the Session Pod, including a `stop`, an upgrade or a
changed Session input, keeps people signed in. Calls in flight in the
seconds between the old Pod and the new one fail.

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
[BReg input contract](#breg-input-contract)'s listener and fixed container
paths. The source must state `listener.tlsTermination` and
`listener.networkExposure`, which the generator rewrites. It is the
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
label on BReg, Casework, Coordinator, Messaging, Document Store, App Kit and
Session serving Pods. It also sets it on the BReg, Casework, Coordinator, Messaging
and Document Store operation Pods, the function database provisioning Pod
and every PostgreSQL relay Pod (mapped, provided or the service store's).
Generic `tcp` relays do not declare a PostgreSQL destination and receive no
database access through this label.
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

### Streamed answers behind an ingress

Without `limits.stream`, `timeoutSeconds` covers the upload and the whole
answer. With `limits.stream`, it covers the upload and the wait for the first
non-empty chunk or an empty answer. The host then limits the gap between
chunks to `idleSeconds` and the total time from admission to `maximumSeconds`.
Set `limits.stream.productCalls: true` only if the function needs to call its
declared products past `timeoutSeconds`, up to `maximumSeconds`.

Configure the ingress and every proxy in front of the gateway for the
function paths they serve (`/api/functions/` and, for machine callers,
`/api/machine/functions/`).

1. Turn off response buffering so callers receive chunks as the host sends them.
2. Set the read timeout above the largest `idleSeconds` in the service.
   If any `timeoutSeconds` is longer, set it above that too.
3. Set any total response timeout to at least the largest `maximumSeconds`.
   For functions without `limits.stream`, allow the full `timeoutSeconds`.

The chart sets no controller-specific annotations by default.
`session.ingress.annotations` applies to the whole Session Ingress.
For ingress-nginx with the default limits (10 seconds to start, 30 idle,
60 total), merge this example into your Helm values for an enabled Session
Ingress. The read and send timeouts are in seconds. Check any total timeout
separately.

```yaml
session:
  ingress:
    annotations:
      nginx.ingress.kubernetes.io/proxy-buffering: "off"
      nginx.ingress.kubernetes.io/proxy-read-timeout: "65"
      nginx.ingress.kubernetes.io/proxy-send-timeout: "65"
```

If Coordinator reaches functions through this proxy, set both timeouts above
the longest `attemptTimeoutMilliseconds` of its `service-function` connections,
or give Coordinator the internal address.

## Configure function connections

Set `functions.manifest` to the complete contents of `manifest.json` from
the same frozen bundle that `application.bundle` mounts. For a direct Helm
command, use `--set-file functions.manifest=/path/to/bundle/manifest.json`.
For the Registry Stack operator, include the manifest as a string in your
values file. The application checks that it starts with the same manifest.

Add one `functions.connections` entry for every name in the manifest's
`connections` map. Helm rejects missing and undeclared names.

### Provide a PostgreSQL database per connection

For a declared `postgres` connection, use `provided: true` alone to derive a
database and login role from the manifest's `serviceId` and connection name.
All provided databases in a release share one server. You can also
[map existing destinations](#map-existing-destinations) in the same release.

```yaml
functions:
  connections:
    ledger: { provided: true }
  provided:
    host: "<database DNS name>"
    port: 5432 # default
    secretName: functions-provided
    caBundleKey: ca.pem # omit for public roots
```

A service that declares `store` in `service.yaml` also gets the service
store: one more provided database and login role on the same server. No
`functions.connections` entry turns it on. The chart reads the declaration
from `functions.manifest` and adds its relay and mounts. Set
`functions.provided.host` and `secretName` even when no connection is
provided. Helm refuses a store without them and names the missing key. The
Secret holds the store's credential under the `service-store` key, in the
same format as `connection-<name>`. Before serving, the function host
creates the store's table and stops with a named error if it cannot reach
the database.

Use PostgreSQL 17 or later with verified TLS. The certificate must cover
`functions.provided.host`. The administrator needs `CREATEROLE` and `CREATEDB`
and owns the databases. The [reference server](../../postgres/postgres.yaml)
refuses network logins as `postgres` and connections to `postgres`,
`template0` and `template1`. Choose a different administrator and an
existing database it can open on that server.

**Before upgrading**, check existing logins. The reference server reserves
`rw_` roles for `db_` databases. A mapped or product login starting with
`rw_` will lose access to databases outside that prefix. Move it to a
different role first. On your own server put equivalent rules in
`pg_hba.conf` before general network access rules, retaining the rejection
of non-TLS connections. These two rules cover both address families.
Database `CONNECT` grants restrict each function role to its own database.

```text
hostssl /^db_ /^rw_ all scram-sha-256
hostssl all   /^rw_ all reject
```

### Prepare credentials and provision before upgrading

Use the exported manifest, `rstack` and a matching hosting tool such as
`bregctl` from v0.60.0 or later. A managed installation selects an installed
hosting tool automatically. With an unmanaged launcher, run
`export RSTACK_BREGCTL_BIN=/absolute/path/to/bregctl` with the matching
binary's path. Even `--print-sql` needs the tool and does not search `PATH`.

Keep administrator URLs and passwords out of commands, Helm values and
logs. In a private working directory, repeat
`--provided` once per provided connection. The commands below show a
manifest that also declares a store. Without a store, leave out `--store`.
The provisioning Job adds it itself. For an upgrade, first restore
the current credential files from your secret store. A connected run sets
each role's password from its file, even for an existing role.

```bash
rstack service provision --manifest manifest.json --provided ledger --store \
  --print-sql --credential-directory credentials > provision-functions.sql
kubectl -n directory create secret generic functions-provided \
  --from-file=credentials/ --from-file=ca.pem=database-ca.pem
```

Check that the first command succeeded before creating the Secret. Print
mode creates missing `connection-<name>` and `service-store` files (mode
`0600`) without reading or replacing existing ones. Each contains exactly
`user` (the derived role) and `password` as JSON. Keep only those files in
`credentials/`. The Secret
uses the filenames as keys. For public roots omit the CA file argument and
`caBundleKey`. A private CA key must not start with `connection-`. With a
declared store it must also not be `service-store`. On upgrade,
update the existing Secret through your secret manager, preserving unchanged
keys. Keep local credentials in the secret store or remove the local copies
after provisioning.

Choose one way to provision before installing or upgrading the release.

- **Fresh databases with psql.** Review the password-free script. Configure
  your local PostgreSQL client for the administrator connection with
  `sslmode=verify-full` and trusted roots, then run
  `psql -X -f provision-functions.sql` in a terminal. At each `\password`
  prompt enter the matching file's `password`. The script stops at the
  first error. On upgrades print a separate script selecting only new
  connections. For existing objects or a partial run, use a connected run.
- **From a workstation with database access**, use the protected URL file
  below. Omit `--ca-file` for system roots. This checks the markers before
  making changes, sets passwords and verifies each login.
- **From Kubernetes**, run the [provisioning Job](#provision-provided-databases)
  with the same manifest and Secret. It performs the same connected checks.

```bash
rstack service provision --manifest manifest.json --provided ledger --store \
  --admin-url-file admin-database-url --ca-file database-ca.pem \
  --credential-directory credentials
```

Only after success run `helm upgrade --install` with the deployment values
and no operation keys. Missing Secret keys block Pod startup. Inspect Pod
events and restore the missing inputs. A refused login during migrations
stops startup with `migrations.failed` before the host accepts calls.
Without migrations for that connection the host can start and the driver
reports the failure on first use. Check the Secret against the database
and rerun provisioning. For certificate failures
(`platform.provision.admin-connect-failed` or
`migrations.untrusted-certificate`), check the server name and CA.

### Rotate, remove and back up provided connections

For rotation, generate a fresh file for the selected name in a separate
empty directory with the print command. Replace just its
`connection-<name>` Secret key, or `service-store` with `--store`. Then
run a fresh provisioning Job or set the matching password with `\password`
as administrator. Restart the
application Deployment immediately. New connections can fail between the
database password change and the restart because the host reads credentials
at startup.

Removing a mapping removes the relay, policy and mount on upgrade. Helm
gives no database warning. A rename provisions a separate database and
moves no data. Switching to a direct mapping also leaves the original
database in place. With the updated manifest and mappings, run the Job or the
connected command once with all remaining provided names. If no provided
name or store remains, keep the server and trust settings and omit
`--provided`, `--store` and `--credential-directory` from the command. This
only lists retained databases for that service. Remove unused Secret keys
yourself after cutover. Removing `ledger` from `review-service` produces
this warning.

```text
warning: connection ledger is no longer provided. Its database "db_review_service_ledger_cc39a497693bce77" and role "rw_review_service_ledger_cc39a497693bce77" are kept. Nothing was dropped. Back up or drop the database yourself when you no longer need it. (platform.provision.database-retained)
```

Removing `store` from `service.yaml` works the same way. The upgrade with
the new manifest removes the store's relay and mount. The next run warns
that the store is no longer declared and keeps its database and role.
Remove the `service-store` key yourself after cutover.

For backups, list current database names offline, repeating `--provided`
for every provided name. The list includes the store's database when the
manifest declares one. Include the connected report's `retained` databases
separately. Preserve role and database comments on restore. If a missing
marker causes a collision, verify ownership and provenance before applying
the diagnostic's `COMMENT` statement and retrying.

```bash
rstack service provision --manifest manifest.json --provided ledger --print-sql --format json
```

### Map existing destinations

For an existing PostgreSQL database or a `tcp` destination, specify the
destination directly.

```yaml
functions:
  connections:
    ledger:
      host: ledger-db.example.test
      port: 5432
      database: ledger
      secretName: ledger-db
      caBundleKey: ledger-ca.pem # optional, omit to use the host image's public roots
    mainframe:
      host: 10.20.0.7
      port: 3270
```

For a directly mapped PostgreSQL database, create the Secret named by
`secretName` in the release namespace. Its `credentials.json` key holds a JSON object with `user`
and `password`. For a private CA, add the PEM bundle (`CERTIFICATE` blocks only,
no private key, up to 256 KiB) as a separate key in the same Secret and set
`caBundleKey` to that key name. Omit `caBundleKey` to trust the host image's
public CA roots. Helm refuses `caBundleKey` on a `tcp` connection
(`functions.connections.<name>.caBundleKey: for postgres connections only.`),
`caBundleKey: credentials.json`, a missing `secretName`, and any unknown key
(including Compose keys and TLS-bypass settings). Certificate verification
cannot be disabled.

### How the host uses both kinds of mapping

The `stage-connection-credentials` init container copies each projected Secret
file into an in-memory `emptyDir` at mode `0400`, owned by the application user
and mounted read-only at `/run/secrets/functions` (`connection-<name>` and,
when `caBundleKey` is set, `connection-<name>-ca.pem`). The immutable
connections ConfigMap mounts `/run/connections/functions/<name>.json` read-only
with `serverName` copied from `functions.connections.<name>.host` or
`functions.provided.host` for provided connections and, when
`caBundleKey` is set,
`caBundleFile: /run/secrets/functions/connection-<name>-ca.pem`. Neither
`SSL_CERT_FILE` nor `NODE_EXTRA_CA_CERTS` is set on the application container,
and relay Pods mount no credentials or CA bundles. Restart the application
Deployment after rotating a credential or CA bundle inside an existing Secret.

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

The host separates runtime function calls from its startup migration runner:

- **Function calls (`ctx.connections`):** For a `postgres` connection, the
  `defineFunction` binding exposes one frozen `PostgresConnection` object in
  both `rstack dev` and deployment, with no `kind`, `caBundleFile` path, or
  migration metadata. Supply your own driver and pass the connection object as
  its only argument. Use `new pg.Pool(ctx.connections.ledger)` with `pg` or
  `postgres(ctx.connections.ledger)` with `postgres.js`. Its `host` and `port`
  dial the per-mapping TCP relay Service, while `ssl` verifies the certificate
  against the mapped database's `serverName` using the staged CA bundle from
  `caBundleKey` or the driver's default trust roots. The relay forwards TCP
  only and the upstream server terminates TLS.

  When dialing a relay by DNS name, `node-postgres` (`pg`) sends the relay name
  in the TLS handshake, while certificate verification still checks the mapped
  database identity. Use `postgres.js` if routing depends on the database name.
  Do not log connection objects or passwords. The host and binding scrub known
  passwords from logs and diagnostics, while function code can still send
  values it holds.

  For a `tcp` connection, `ctx.connections` exposes a frozen `{ host, port }`
  object only, and author code manages TLS. The host exempts each mapped relay
  `host:port` from the egress proxy automatically, so `fetch` and `node:http`
  calls over a `tcp` connection reach the approved relay directly. Functions in
  a service share one Pod, process, and network, and each function's declared
  list controls which connections appear on its `ctx.connections`.
- **Host startup migrations:** Before opening its listeners (so before the
  application Pod passes its readiness probe on port 9200), the shared function
  host runs declared PostgreSQL migrations using the ConfigMap's `serverName`
  and optional staged `caBundleFile` (or the host image's public roots when
  omitted). It verifies the full ledger against the bundle before running any
  migration SQL, then applies unapplied files in ascending order with one
  transaction per file. If a later SQL file fails, its transaction rolls back
  and later files do not run, while earlier files committed during the same
  startup persist in the database and ledger. On
  `migrations.untrusted-certificate`, the shared host names both the Compose and
  chart CA bundle keys without repeating configured hosts, paths, or certificate
  values. For a connection named `ledger`, startup writes one of:
  - When `caBundleKey` is omitted (`caBundleFile` absent):
    `Connection ledger: the database certificate is not valid for the mapped host or not issued by a trusted authority. Set the connection's CA bundle to the database's CA (connections.ledger.caBundleRef with Compose, functions.connections.ledger.caBundleKey in the chart), or fix the certificate. (migrations.untrusted-certificate)`
  - When `caBundleKey` is set (`caBundleFile` present):
    `Connection ledger: the database certificate is not valid for the mapped host or not issued by the configured CA bundle. Check that the bundle (connections.ledger.caBundleRef with Compose, functions.connections.ledger.caBundleKey in the chart) holds the database's CA and that the certificate names the mapped host. (migrations.untrusted-certificate)`
  For provided connections use `functions.provided.caBundleKey` even when
  the diagnostic names the direct mapping key. Update the appropriate
  CA key or fix the certificate and restart the application Deployment. See
  [Startup migrations for mapped PostgreSQL connections](../../examples/business-registration/README.md#startup-migrations-for-mapped-postgresql-connections)
  for the full startup protocol, ledger checks, and recovery steps.

## Provision provided databases

After [preparing credentials](#prepare-credentials-and-provision-before-upgrading),
create a separate Secret named `functions-database-admin` in the release
namespace with just the `admin-database-url` key, using your secret manager.
Reserve it for this Job. Use a non-`postgres` administrator and database
on the reference server. Verify that the URL targets exactly
`functions.provided.host` and `port`. Helm cannot inspect it and a DNS
egress rule cannot enforce a single server name.

The Job uses the first enabled image in order of BReg, Casework,
Coordinator, Messaging and Document Store. Pin that image to v0.60.0 or
later for the hosted provisioning command. If none is enabled, use the
workstation procedure. The Job connects directly with verified TLS and
denies ingress. Its init container stages the manifest ConfigMap, admin
URL, optional CA and only the provided credentials in memory, mode `0400`.
The tool reads them read-only under `/run/provision`. The application and
relays never need the administrator Secret. When the manifest declares a
store, the Job also stages `service-store` and passes `--store`, so the
store's database and role are created with the others. A store-only
service renders the Job the same way.

Put the bundle manifest in `deployment-values.yaml` as `functions.manifest`.
Set both operation keys only for this render. Use a unique operation name
each time. Leaving the keys in release values installs an ordinary Job
whose immutable fields can block later upgrades. There is no Helm hook.

```bash
helm template operation ./deploy/helm/registry-stack \
  --namespace directory --values deployment-values.yaml \
  --set-string functions.provided.operation.name=provision-001 \
  --set-string functions.provided.operation.adminSecretName=functions-database-admin \
  --show-only templates/functions-operation-job.yaml > provision-001.yaml
```

Review the ConfigMap, Job and NetworkPolicy. Check the Job's rendered
`metadata.name` and adjust `job` if you override the default name.

```bash
job=operation-registry-stack-functions-provision-001
kubectl -n directory apply -f provision-001.yaml
kubectl -n directory wait --for=condition=complete --timeout=600s "job/$job"
```

Save the log even if the wait times out. A failed Job can leave the wait
running until timeout. Check Pod events if staging failed. The Job gets
one attempt with a 600-second deadline and a fixed 24-hour cleanup timer.

```bash
kubectl -n directory logs "job/$job" > provision-001.log
```

The log can mix the JSON report with warnings from standard error.
Check `status`, `databases`, `retained` and `diagnostics`. Proceed to the
release only on exit 0 (`complete`). For a refusal (1), usage error (2)
or operational failure (3), leave the release unchanged. Check which
steps ran, correct the cause and rerender with a fresh name. A partial
run can have changed the database. See the
[recovery table](../../../crates/registry-platform-provision/README.md#reading-the-report-and-recovering).

After saving the report and confirming the Job has finished, clean up
all three resources.

```bash
kubectl -n directory delete job,networkpolicy,configmap \
  -l registrystack.org/operation-id=provision-001,app.kubernetes.io/component=functions-operation
```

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
Where configurable, raise `ttlSecondsAfterFinished` only when you cannot
collect it in time. The function provisioning Job fixes it at 24 hours.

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
version the chart works with.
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
with Docker, it creates a throwaway single-node K3s cluster with `k3d`
(Traefik disabled) and runs the Compose recipe's ThunderID and PostgreSQL
beside it. With CI-profile binaries built from the same commit,
`deploy/stack_operator.py` installs BReg, Casework, Session, the gateway, and
the application from this chart, checks status, stops the release, and reopens
it. Through `kubectl port-forward`, the Compose recipe's signed-out probe and
a browser journey run against the gateway, exercising business registration,
mapped connection relays, and live Casework review context through Session's
review door. `tests/cluster/prove-egress.sh` checks Squid ingress and egress
against synthetic public, private, and metadata targets and an outside DNS
resolver, and the run checks stale-bundle refusal on a chart-only Helm
upgrade. CI runs it in the path-gated `chart-cluster` job. See
[Tested scope](#tested-scope) for triggers and limitations.
