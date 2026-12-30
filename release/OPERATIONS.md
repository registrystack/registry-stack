# Operate a Registry Stack release

Registry Stack is pre-1.0 Beta software for self-hosted institutional pilots.
An ordinary Beta release protects the exact source, shipped bytes, image
digests, applicable vulnerability decision, and first-run path. It does not
repeat every 1.0-readiness exercise.

The active path uses one release PR, one private candidate built from protected
`main`, one annotated tag, and one publication dispatch from protected `main`.
Publication promotes the candidate bytes and image manifests without rebuilding
them. A normal release should need less than 15 minutes of operator time and
less than one hour elapsed, dominated by the candidate build.

Daily prerelease builds use a separate immutable channel and never enter this
candidate-promotion path. Follow [`release/NIGHTLY.md`](NIGHTLY.md) to publish,
verify, install, or recover a nightly build. A numbered release rebuilds from
its source because the nightly version marker makes the bytes distinct.

## Independent Discovery tooling, deferred until after 1.0

Registry Stack 1.0 is planned as one release of Base Registry Engine,
Evidence, Casework, Flow, Discovery and Manifest under one Stack version and
`vMAJOR.MINOR.PATCH` tag. Flow replaces Coordinator in the 1.0 plan. Its exact
scope is undecided. Its current formats, HTTP API and clients are experimental.
Check the [API stability promise](../docs/site/src/content/docs/reference/api-stability.mdx)
and use the release roster for each Beta. Keep Discovery on the Stack train
through 1.0. The independent-unit machinery below is for a later pilot.

When that pilot is activated, the same candidate and publication transaction
with `--unit discovery` can publish Discovery separately. Discovery and
discoveryctl share an explicit Cargo package version; internal crates and the
unified SDK retain their existing lifecycle. `release/units.yaml` owns the
unit and artifact map.

Prepare both Discovery package versions, their workspace dependency/lock entries,
and `release/notes/discovery/vX.Y.Z.md`, which must start with
`# Registry Discovery vX.Y.Z` and name the release ID. Do not bump the Stack or
SDK merely to publish Discovery. Run:

```sh
release/scripts/registry-release prepare --unit discovery --version X.Y.Z --release-id discovery-X.Y.Z
```

After the release preparation PR merges, use `request-candidate` and
`verify-candidate` with the same `--unit discovery`, version, and release ID.
Their source, CI wait, candidate run, and plan-output options are unchanged.
`publish --plan ... --wait` consumes that verified plan. The annotated Git tag
is `discovery/vX.Y.Z`; filenames and the Discovery image use `vX.Y.Z`.

The shared workflow builds only the two Linux amd64 binaries and Discovery
image, smokes the pair installer, scans the exact image, and seals and attests
the complete unit candidate. Publication promotes those bytes without rebuilding
and leaves GitHub's latest Stack release unchanged. Recovery still requires the
same source, manifest, checksums, and image digest. Never move a tag or replace
published bytes.

To include an already published Discovery release in a Stack distribution,
commit `release/distributions/v<stack-version>.json` with this shape:

```json
{
  "schema_version": "registry-stack.distribution-selection.v1",
  "stack_version": "0.45.0",
  "components": [{"unit": "discovery", "version": "0.44.2", "policy": "exact"}]
}
```

Use actual published versions. Set the Stack manifest's `discovery` and
`discoveryctl` artifact versions to that selected version. The candidate
authenticates the original release, excludes its binaries and image from builds,
and seals an exact distribution lock retaining the original source, tag, asset
checksums, and image digest. It installs those original bytes and exercises them
over HTTP with the current packaged unified SDK. Docs retain the original
Discovery source tag. A diverged product version requires this selection.
`exact` is the only accepted `policy`: resolution uses the committed version,
never a floating latest tag. To ship a later Discovery patch, commit its version.

Measure merge-to-publication time, including queues, retries, and operator wait,
alongside build time. Scoped builds are a mechanism, not evidence that the
latency goal has been met. A real candidate and publication run provide that
measurement; unit tests and a rehearsal do not.

## Prerequisites

Start release preparation when:

- Protected-main CI is green.
- The intended release source and release-control changes are already on
  `main`.
- The release version, GitHub Release destination, and final image tags are
  unused.
- Each final GHCR package is public and grants this repository's Actions
  workflow write access.
- The `npm`, `pypi`, and `pypi-evidence` GitHub environments exist with the
  intended release approvers.
- The `IDENTIFIER_PUBLISHER_TOKEN` repository secret is a fine-grained token
  with Actions read/write access only to `registrystack/registrystack-id`.
  Cloudflare credentials remain in that publisher repository.
- Every dependency pinned to a long-term-support line has been checked for
  remaining upstream support: more than six months must remain, or the
  next-LTS migration is already promoted to a release blocker for this cut.
  This includes compatibility-only test images. Check both the image's
  operating-system lifecycle and its language-runtime support line.

The scheduled release canary is useful maintenance telemetry, but it is not a
Beta release prerequisite.

### Operator CLI prerequisites

`release/scripts/registry-release verify-candidate`, `publish`, and
`verify-public` check on entry, before any Git write, plan write, or remote
call, that `gh` and `cosign` are on `PATH` and advertise the verifier options
they invoke. `--help` and offline subcommands such as `validate`, `audit`, and
`prepare` do not require either tool. Confirm installed tools locally with
`gh --version`, `gh attestation verify --help`, `cosign version`, and
`cosign verify-blob --help`: the entry probe checks only subcommand help flags
offline and does not parse version numbers or verify authentication.

- **GitHub CLI (`gh`):** option floor
  [v2.68.0](https://github.com/cli/cli/releases/tag/v2.68.0), which added the
  `--signer-digest`, `--source-ref`, and `--source-digest` flags used alongside
  `--repo`, `--bundle`, `--signer-workflow`, and `--deny-self-hosted-runners`
  on `gh attestation verify`. Use a current supported `gh` release.
- **Cosign (`cosign`):** project-tested floor `v3.0.4`, pinned in
  `.github/workflows/release.yml` for signing `SHA256SUMS` and verified with
  `cosign verify-blob --bundle --certificate-identity
  --certificate-oidc-issuer`. Use a current supported Cosign v3 release.

### Linux Node compatibility smoke

The candidate and read-only rehearsal use the same immutable UBI 8 Node 24
image in `NODE_RUNTIME_SMOKE_IMAGE`. The current multi-architecture pin runs
Node 24.21.0 with glibc 2.28 on both amd64 and arm64. It exercises the installed
npm package, optional platform dependency, native loading, CommonJS, and ESM
without network access. UBI 8 receives public updates under the RHEL lifecycle;
the tighter support limit is the Node 24 stream, which retires in April 2028.
Recheck both lifecycles before each release.

Both jobs retain a separate Node 24.11 executable before installing the newer
build runtime required by napi-rs. Every installed-package smoke also runs
through that minimum executable on the supported build host. The minimum-Node
check and the older-glibc container check cover separate runtime combinations;
the UBI image does not claim to run Node 24.11.

This runtime smoke is separate from the addon's ABI floor.
`build-linux-node-client` targets glibc 2.17 and refuses newer ELF symbol
requirements. The installed Node executable may require a newer system glibc.
Moving the smoke from Debian 11 glibc 2.31 to UBI 8 glibc 2.28 retains testing
on an older runtime without changing that addon target. It does not establish
dynamic execution on glibc 2.17 or promise support for a particular Linux
distribution. The standalone product binaries retain their separate glibc 2.34
floor in `release/glibc-floor.env`.

Support sources: [UBI updates](https://access.redhat.com/support/policy/updates/ubi),
[RHEL lifecycle](https://access.redhat.com/support/policy/updates/errata),
[RHEL application streams](https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle),
and [Node release schedule](https://github.com/nodejs/Release/blob/main/schedule.json).

### Onboard a new release image

The v0.63.0 candidate uses `booking`, `notifications` and
`registry-document-generation`. The previous names stay on historical
assets and in the cleanup policy for existing packages. Review each new
identity and its advisory evidence independently. Do not transfer a previous
baseline or enable cleanup for an absent candidate package.

Complete new-image onboarding outside the release clock, in this order:

1. Complete the product and image implementation before preparing a release.
2. Add `release/docker/Dockerfile.<name>`, the exact canonical binary staging
   input, the version-selected image roster entry, and the public cleanup
   denylist entry. A source-built image uses its existing source Dockerfile
   and verifies the exact source inputs in the build context instead of staging
   a native binary. Prepare the candidate cleanup entry, but do not let the
   scheduled cleanup select a package that does not exist.
3. Provision both GHCR package identities with the classic-PAT bootstrap below.
   The final package must be public, the candidate package must be private, and
   both must grant `registrystack/registry-stack` the documented Actions access.
   Publish only the clearly non-release bootstrap artifact and never put the
   token on the command line:

```sh
package="${PACKAGE:?set PACKAGE to evidence, discovery, breg, casework, booking, notifications, registry-document-generation, evidence-oid4vci, evidence-oid4vp, registry-session, functions-host, documents, registry-service-runtime, registry-service-tools, or registry-compact}"
case "${package}" in
  evidence|discovery|breg|casework|booking|notifications|registry-document-generation|evidence-oid4vci|evidence-oid4vp|registry-session|functions-host|documents|registry-service-runtime|registry-service-tools|registry-compact) ;;
  *) echo "unsupported release image package: ${package}" >&2; exit 1 ;;
esac

bootstrap_dir="$(mktemp -d)"
printf 'Registry Stack %s package bootstrap\n' "${package}" \
  > "${bootstrap_dir}/bootstrap.txt"
printf '%s' "${GHCR_BOOTSTRAP_TOKEN:?set a classic PAT with write:packages}" \
  | oras login ghcr.io \
      --username "${GHCR_BOOTSTRAP_USER:?set the PAT owner}" \
      --password-stdin
(
  cd -- "${bootstrap_dir}"
  for destination in "${package}" "${package}-candidate"; do
    oras push \
      --artifact-type application/vnd.registrystack.package-bootstrap.v1 \
      --annotation \
        org.opencontainers.image.source=https://github.com/registrystack/registry-stack \
      "ghcr.io/registrystack/${destination}:bootstrap" \
      "bootstrap.txt:text/plain"
  done
)
```

   In the organization package settings, change only the final `${package}`
   identity to public. Keep `${package}-candidate` private. Grant both package
   identities `registrystack/registry-stack` Actions access with Write.
4. As soon as the bootstrap has created the private candidate package, add
   `<name>-candidate` to `CANDIDATE_PACKAGES` in
   `release/scripts/cleanup-release-candidates.py`, with its matching test.
   Do not wait for the first real candidate. Keep `<name>` in
   `PUBLIC_PACKAGES` so cleanup can never reach the released image.
5. If the image has no reviewed advisory baseline, prepare a clean, committed
   branch and run one explicitly named evidence-only baseline bootstrap with
   `advisory_evidence=true` outside the release clock. That mode requires no
   release ID or manifest and permits only the missing baseline during the
   initial image-onboarding check, so the read-only canonical Linux job can
   upload exact review evidence. It skips the ordinary rehearsal job, has no
   publication permission, cannot seal or attest a candidate, and does not
   supply publication bytes. Do not copy another product's baseline or add a
   provisional bypass.
6. Wait for the canonical Linux evidence job to succeed and upload its artifact.
   The evidence-only workflow should succeed. Download its artifact using the
   advisory-evidence procedure below; no private image is published. Use the
   artifact's exact image evidence and the procedure in "Renew an image advisory
   fingerprint" to author and review
   `release/security/<name>-advisory-baseline.json`. Merge the reviewed baseline
   change.
7. Run protected-main CI and the strict read-only release rehearsal. Only after
   both pass should you open the version-preparation PR, start the release clock,
   and request the one normal candidate.

Starting with `v0.21.0`, the release requires public `relay`, `evidence`, and
`mint` packages, joined by `discovery` from `v0.24.0`, `breg` from
`v0.26.0`, and `casework` from `v0.30.0`. Mint is retired from `v0.31.0`;
`scheduling` joins from `v0.33.0`. The paired `breg-mcp` and `breg-review`
supporting services, Registry Messaging, Registry Render, and the separate
`evidence-oid4vci` image join from `v0.38.0`. The two services leave the image
roster at `v0.63.0`, where their binaries become `registry-mcp` and
`confirmation` under `PRODUCT_NAMES_FIRST_RELEASE`.
Registry Relay's final numbered release is `v0.38.0`; releases from `v0.39.0`
exclude its image, binaries, installers, and client namespace.
`BREG_SERVICES_FIRST_RELEASE`, `MESSAGING_FIRST_RELEASE`,
`RENDER_FIRST_RELEASE`, and `EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE` in
`release/scripts/release_roster.py` own those boundaries. The Document Store
binaries, installer pair and `rstack` component join from `v0.57.0` under
`DOCUMENTS_FIRST_RELEASE`, and its image joins from `v0.57.0` under
`DOCUMENTS_IMAGE_FIRST_RELEASE`.
`SESSION_FIRST_RELEASE` adds the `registry-session` binary for Linux amd64,
Linux arm64 and macOS arm64 from `v0.51.0`. It is a standalone asset of the
`session` release unit, not an `rstack` component, and has no installer.
The Registry Session and Registry Coordinator images join the numbered roster
from `v0.52.0`. Coordinator leaves the roster at `v0.63.0` under
`COORDINATOR_RETIREMENT_RELEASE`. Retain the package identities for historical
verification and private candidate cleanup. The reference page and Functions host is selected from
`v0.56.1` by `FUNCTIONS_HOST_IMAGE_FIRST_RELEASE`. Its source-built image
requires its own package onboarding and reviewed advisory baseline. Review
Node, its shared libraries, and the locked production dependencies when
onboarding this image. The scratch runtime ships no shell or package manager.
For the v0.56.1 candidate, the cleanup allowlist includes the existing private
`functions-host-candidate` package. The public `functions-host` package is
protected from cleanup. The Evidence OpenID4VP verifier (`evidence-oid4vp`)
binary and image join the numbered roster from `v0.56.1`, gated by
`EVIDENCE_OID4VP_FIRST_RELEASE`. Its image uses `base-nossl-debian13:nonroot`,
requires its own package onboarding and reviewed advisory baseline, protects the
public `evidence-oid4vp` package from cleanup, and allows cleanup of the
bootstrapped private `evidence-oid4vp-candidate` package.
The existing OID4VCI binary stays in earlier inventories. v0.38.0 also adds the Linux amd64
`discoveryctl` asset beside the existing Discovery runtime asset, completing
the released authoring and runtime pair. Earlier releases require operators to
build `discoveryctl` from source. Scheduling adds its Linux amd64 runtime
asset in v0.38.0 through `SCHEDULING_BINARY_FIRST_RELEASE`.
All five new images need the onboarding steps above before the first candidate:
provision the public and private package identities, add the private candidate
names to cleanup only after bootstrap, and commit separately reviewed advisory
baselines.
Until then, the image-onboarding check refuses a `v0.38.0` or later candidate.
Render's template package and runtime configuration are external deployment
inputs; the image installs no template package or host fonts.
Release inventories through `v0.37.0` remain unchanged. After selecting the
candidate version, derive its exact image roster and verify each final destination:

```sh
version="${VERSION:?set VERSION to the candidate version without a v prefix}"
for package in $(python3 release/scripts/release_candidate.py image-names \
    --version "${version}"); do
  gh api "/orgs/registrystack/packages/container/${package}" \
    --jq '[.name,.package_type,.visibility]'
done
```

Each result must name the requested package and report `container` and
`public`. Keep each bootstrap version until the first real version is public,
then remove only that bootstrap version. This is a package-identity setup step,
not part of later releases.

Candidate packages have the inverse visibility requirement. A package first
published by Actions may inherit this public repository's visibility and be
created public, which is why the classic-PAT bootstrap must create the identity
first. Check the version-selected candidate destinations before dispatch:

```sh
version="${VERSION:?set VERSION to the candidate version without a v prefix}"
for package in $(python3 release/scripts/release_candidate.py image-names \
    --version "${version}"); do
  candidate="${package}-candidate"
  if response="$(gh api "/orgs/registrystack/packages/container/${candidate}" 2>&1)"; then
    printf '%s' "${response}" | jq -c '[.name,.package_type,.visibility]'
  elif [[ "${response}" == *"(HTTP 404)"* ]]; then
    echo "[\"${candidate}\",\"absent or inaccessible\"]"
    echo "confirm absence in the organization package settings before bootstrap" >&2
    exit 1
  elif [[ "${response}" == *"(HTTP 401)"* || "${response}" == *"(HTTP 403)"* ]]; then
    echo "cannot read ${candidate}: token lacks read:packages or org access (${response})" >&2
    exit 1
  else
    echo "cannot check ${candidate}: ${response}" >&2
    exit 1
  fi
done
```

Each successful result must name the requested package and report `container`
and `private`. GitHub may conceal an inaccessible private package behind a 404,
so a 404 reports `absent or inaccessible` and stops. Confirm the package is
absent in the organization package settings under an authorized account before
using the classic-PAT bootstrap. A `401` or `403` also means the token cannot
prove the package's state; re-authenticate with a token that has `read:packages`
and org access before continuing. If a package reports `public`, change it to
private in the organization package settings. The package REST API does not
provide a visibility change. Remove the candidate bootstrap version only after
the first real candidate tag exists. Scheduled cleanup preserves versions tagged
`bootstrap`; the operator removes that marker version after onboarding.

Selecting `v0.30.0` or later includes Casework in both checks. The commands do
not establish that `casework` or `casework-candidate` has already been
provisioned. Complete the onboarding steps above, add `casework-candidate` to
the cleanup allowlist only after its private package exists, and merge its
reviewed advisory baseline before requesting that candidate.

Selecting `v0.33.0` or later also includes Scheduling in both checks. The
release source deny-lists the public `scheduling` package and includes the
bootstrapped private `scheduling-candidate` package in scheduled cleanup.
Verify both identities have the visibility and Actions access documented above,
and require a reviewed Scheduling advisory baseline before requesting a
`v0.33.0` or later candidate.

The two Base Registry Engine supporting services, the citizen MCP gateway
`breg-mcp` and the citizen review page `breg-review`, join from `v0.38.0`.
`BREG_SERVICES_FIRST_RELEASE` in `release/scripts/release_roster.py` is the
single place that decides the first release that ships them, and every release
script and workflow reads it. From that release both checks include both
services. From `v0.63.0`, `PRODUCT_NAMES` in the same file names the binaries
`registry-mcp` and `confirmation`, and neither has an image of its own. The
rest of this section on images applies to `v0.38.0` through `v0.62.0`. The release
source deny-lists the public `breg-mcp` and `breg-review` packages and
includes the bootstrapped private `breg-mcp-candidate` and
`breg-review-candidate` packages in scheduled cleanup. Verify all four
identities have the visibility and Actions access documented above, and
require a reviewed advisory baseline for each image before requesting a
candidate at or after that release.

Both service images run as the Distroless `nonroot` user (UID and GID 65532)
and start `serve` with the runtime configuration at
`/etc/breg-mcp/runtime.yaml` or `/etc/breg-review/runtime.yaml`, which the
operator mounts along with the secrets the configuration references. Each
service writes its audit stream under its working directory, `/var/lib/breg-mcp`
or `/var/lib/breg-review`. The audit sink refuses a directory that the runtime
user does not own or that others may write to, so mount a persistent volume
there that keeps the image's ownership and `0700` mode. The listener binds a
loopback address by default; inside a container, bind a container-private
address such as `0.0.0.0:8110` for the gateway or `0.0.0.0:8115` for the
review page, with `listener.networkExposure: container-private`, and publish
the port only to the operator-controlled TLS terminator.

Messaging joins from `v0.38.0`. `MESSAGING_FIRST_RELEASE` in
`release/scripts/release_roster.py` is the single place that decides the first
release that ships it, and every release script and workflow reads it. The
shared platform activation crate supplies the ledger and role boundary behind
`messagingctl plan`, `apply`, and `status`.
From `v0.38.0`, both
checks include Messaging. The release source deny-lists the
public `messaging` package and includes the bootstrapped private
`messaging-candidate` package in scheduled cleanup. Verify both identities
have the visibility and Actions access documented above, and require the
reviewed `release/security/messaging-advisory-baseline.json` before requesting
a candidate at or after that release.

The daily cleanup tolerates one delete failure: GitHub's 400 stating that
publicly visible package versions with more than 5000 downloads cannot be
deleted, a limit no caller can clear. The run records that version in its
receipt, the `release-candidate-cleanup.json` workflow artifact, with
`"action": "undeletable"` and GitHub's message under `reason`, then deletes
the remaining versions and packages as usual. Every other delete failure
still aborts the run and leaves no receipt, so an aborted run is a failure
this runbook has not seen. When a receipt names an undeletable version, the
version stays in the package and every applied run reports it again. GitHub
documents one route for this limit, a GitHub Support request, so removing
the version is a decision to file one, not a tooling change.

### Session image onboarding

The Session image joined the numbered roster in v0.52.0. Use the manifest to
find the exact digest for each release.

1. Complete the package bootstrap above for `registry-session`. Make the final
   package public, keep the candidate package private, and grant this repository
   Actions access to both.
2. After bootstrap, add the private identity to `CANDIDATE_PACKAGES`, its tests,
   and the matching pin in `check-gates-inventory.py`. Protect the final name
   in `PUBLIC_PACKAGES`. Missing-baseline rehearsal still checks these identities.
3. Dispatch the hosted evidence-only rehearsal from a clean, committed branch
   with the intended roster. Use `unit=stack`, the target version, a unique
   request ID and `advisory_evidence=true`. Omit `release_id`. This run has no
   publication permission.
4. Review the exact source, OCI config and digest, Syft and Grype reports,
   exported rootfs and exposure evidence for the image and its
   `registry-session` executable. Author the v4 baseline from that evidence and
   review any exception separately. Keep advisory acceptance and package
   visibility decisions with the release owner.
5. Run strict onboarding and the read-only rehearsal. The normal candidate
   builds the image once and binds its digest and security evidence. Promote
   that exact digest and run `verify-public`.

The Document Store image, `documents` with `documentsctl` beside the runtime,
joins the numbered roster from `v0.57.0` under `DOCUMENTS_IMAGE_FIRST_RELEASE`
and follows the same five steps. `documents-candidate` is in
`CANDIDATE_PACKAGES`, the image and its operator tool are in `IMAGE_NAMES` and
`OPERATOR_TOOLS` in `release/scripts/collect-rehearsal-advisory-evidence.py`,
and the image is in the allowlist in `release/VERIFY.md`. Its reviewed
advisory baseline, `release/security/documents-advisory-baseline.json`, is
authored from the v0.57.0 evidence-only rehearsal, and strict onboarding
refuses a candidate without it. The image never joins ahead of the binaries,
and nightlies never carry it.

### Common serving image

The numbered roster selects `registry-service-runtime` from `v0.61.0` under
`SERVICE_RUNTIME_IMAGE_FIRST_RELEASE`. Follow the [image onboarding procedure](#onboard-a-new-release-image)
for this package and its private candidate before preparing that release.
Keep native images and tools in the release. Nightlies retain their own roster.

Through v0.63 the Linux amd64 build compiles this executable in isolation. The canonical
build stages it in `dist/image-bin` for the OCI layout only. Verify the
layout against that executable's checksum before discarding the staging
directory. Keep the manifest digest with the candidate evidence.
Use the [serving checks](SERVICE-RUNTIME.md#check-serving-and-rollback)
on that image and retain the matching native images for rollback.

For the planned v0.64.0 transition, `STANDARD_SERVICE_IMAGES_FIRST_RELEASE`
selects a native executable per product and adds `registry-service-tools`.
Keep the numbered and [nightly](NIGHTLY.md) boundaries in sync. Complete
[onboarding](#onboard-a-new-release-image) before preparing that version.
The tools package is denylisted for public cleanup. The private candidate
must stay off the cleanup allowlist until bootstrapped. Update that list,
its tests and the gate inventory together after provisioning. Obtain new
v4 reviews for **both** digests. The historical runtime review covers a
different executable. Do not copy it or waive a missing review.

The same boundary adds `flow`, `flow-host` and `flow-runtime` to the manifest
and native downloads on Linux amd64, Linux arm64 and macOS arm64. Use the
root workspace for `registry-flowctl` and the locked workspace at
`crates/registry-flow/Cargo.toml` for `registry-flow-host` and `registry-flow`.
Check the offline quote example, the installed host's serving arguments
and both migration commands. Keep `flow-host` in the serving image and all
three commands in tools. Do not add a separate Flow image. Both shared
images must start without a system libssl.

The Linux amd64 core shard transports the selector only to the image merge.
The merged `image-bin/SHA256SUMS` binds each command to the same staged input
as its native download. Keep both OCI layouts, per-image SBOMs, provenance,
scan evidence and the exact candidate smoke results. Before retiring a
product image, verify its clients, probes, stop behavior, network policies,
tools jobs and same-release rollback. Repeat the
[download comparison](SERVICE-RUNTIME.md#compare-downloads) with the actual
candidate and the previous release.

### Shared process image

The numbered roster selects the `registry-compact` binary from `v0.61.0` under
`COMPACT_FIRST_RELEASE` and its image under `COMPACT_IMAGE_FIRST_RELEASE`.
Follow the [image onboarding procedure](#onboard-a-new-release-image) for this
package and its private candidate before preparing that release. The image never
joins ahead of the binary, and nightlies carry neither. Set
`COMPACT_IMAGE_FIRST_RELEASE` to `None` to hold the image and keep the binary.
Change the image filter in [release verification](VERIFY.md) and the pinned
roster tests in the same commit, or verification refuses that release because it
expects the image.

Both are for Linux amd64 only, because no other platform has run it. The binary
is the `compact` component of `rstack`. Keep it a component: an installed
`rstack` refuses the manifest of a release that has a binary without one, unless
its own version already exempts that name.

### Mirror the pinned BuildKit image

CI builders and release image recipes pin the BuildKit executor image by
digest. The pin resolves to `ghcr.io/registrystack/buildkit`, a public mirror
of the upstream `moby/buildkit` image, so builds never depend on Docker Hub
authentication availability. The mirror is digest-preserving: the mirrored tag
must resolve to exactly the upstream digest, and the builder recipes verify
that property themselves.

When a pin bump changes the BuildKit version or digest in the workflows or
the release scripts, mirror the new digest before landing
the bump, then confirm the package stays public:

```sh
gh api --method POST repos/registrystack/registry-stack/dispatches \
  -f event_type=mirror-buildkit \
  -F 'client_payload[tag]=v0.31.2' \
  -F 'client_payload[digest]=sha256:<the-new-pinned-digest>'
```

The mirror run refuses to copy when the upstream tag no longer resolves to the
requested digest, and fails when the mirrored digest differs or the package
visibility is not public. Provision the `buildkit` package identity once with
the classic-PAT bootstrap above, then change it to public in the organization
package settings and grant `registrystack/registry-stack` Actions access.

The rehearsal canonical job permits exactly one GHCR reference: the
digest-pinned `ghcr.io/registrystack/buildkit` mirror. It preserves the
upstream manifest digest byte for byte, so it adds no org-controlled build
input; every other GHCR reference stays banned so the rehearsal cannot read
published release artifacts.

### Pull pinned prerequisite images

Root CI's PostgreSQL services, nightly platform coverage, the release upgrade
rehearsal, and the BReg, Casework and Notifications dev tools pull canonical
`docker.io/library/postgres`. Debian recipe roots use canonical
`docker.io/library/debian`, and Mailpit uses its
upstream `ghcr.io/axllent/mailpit` mirror. Each reference retains the exact
upstream manifest digest; the registry endpoint changes, not the selected image
bytes.
`rstack dev` pulls the exact image references pinned in
`crates/registry-rstack-dev/src/docker.rs`. The `dev start` help of `bregctl`
and the `dev` help of `notificationsctl` name the exact image references they
pull. A `bregctl` session or an `rstack dev` run whose schema requires PostGIS
still pulls `postgis/postgis` from Docker Hub.

[Debian's Docker Official Image](https://hub.docker.com/_/debian),
[PostgreSQL's Docker Official Image](https://hub.docker.com/_/postgres), and
[Mailpit's Docker installation guide](https://mailpit.axllent.org/docs/install/docker/)
document these upstream image sources. When updating a pin, verify the returned
manifest's SHA256 at the selected endpoint before changing its immutable digest.
The strict recipe and gate checks continue to require the recorded repository
and digest. No registry account is required for these public image pulls.

### Provision client registries

Registry Stack v0.22.0 through v0.26.0 promoted separate Evidence, Relay, and,
from v0.23.0, Discovery client projects. Those immutable versions remain
supported release history. Starting with v0.26.1, releases promote unified native Node and Python
clients. The Python package is `registry-stack-client` on PyPI. From v0.49.0,
the Node package is `@registrystack/client-node`, and the separate Fetch-based
browser and edge package is `@registrystack/client`. Their product namespaces carry the
version-selected APIs: `discovery`, `evidence`, and `breg` from v0.26.1,
`casework` from v0.30.0, `messaging` from v0.38.0, and `scheduling` from
v0.40.0. From v0.63.0, use `notifications` and `booking` for the last two
namespaces. Document Generation native bindings remain outside default
package assembly. The client roster selects `coordinator` from v0.44.0 until v0.63.0.
This is
independent of the Coordinator runtime image and is not proof of
publication. Check that version's actual release manifest and package assets. Releases through
v0.38.0 also carry a `relay` namespace; v0.39.0 removes it. The
product-specific native bindings are build inputs, not additional public
projects.

The npm and PyPI publication jobs use GitHub-hosted runners and OpenID Connect
trusted publishing. Do not add npm or PyPI write tokens to the repository.

On PyPI, register a pending trusted publisher for `registry-stack-client`
before requesting the first v0.26.1-or-later candidate:

- Owner: `registrystack`
- Repository: `registry-stack`
- Workflow: `release.yml`
- Environment: `pypi`

Configure the `pypi` GitHub environment with required reviewers. PyPI creates
the project when its first trusted publication succeeds. Keep the historical
project publishers and `pypi-evidence` environment intact for exact recovery
of releases through v0.26.0, but later releases do not select them.

npm does not provide a pending trusted publisher for an uncreated package.
Each package identity therefore needs a one-time bootstrap before its first
release. Before the first v0.49.0-or-later candidate, provision the four
new native package identities. The browser package uses the existing
`@registrystack/client` identity.

1. Create inert `0.0.0` packages for `@registrystack/client-node` and its
   `@registrystack/client-node-darwin-arm64`,
   `@registrystack/client-node-linux-arm64-gnu`, and
   `@registrystack/client-node-linux-x64-gnu` implementation packages. Give every
   bootstrap package only a README, `package.json`, and Apache-2.0 license. Do
   not include executable code or product-specific package identities.
2. Publish each package with `npm publish --access public --tag bootstrap` and
   a maintainer's two-factor authentication. Verify the resulting tags. npm
   can initialize `latest` when the first package version is created, even
   when the publication names a nondefault tag. Until the first real release
   moves `latest`, a normal install may therefore resolve only the inert
   placeholder.
3. Configure each package to trust `registrystack/registry-stack`, workflow
   `release.yml`, environment `npm`, with `npm publish` permission.
4. Configure the `npm` GitHub environment with required reviewers, disallow
   token publishing for each package, and revoke any bootstrap credential.
5. After the first real version is public, remove the `bootstrap` distribution
   tag. Keep the immutable `0.0.0` records as package-identity history.

The release workflow classifies an existing package version by the SHA-512
integrity of the candidate tarball. Real versions always use trusted
publishing. The workflow retries an exact partial state and stops on any
immutable digest mismatch.

## Prepare one release PR

Start from current protected `main`:

```sh
git fetch origin main
git switch -c release/v<version> origin/main
```

Collect a release-note draft from the previous published tag and the intended
committed source before editing release metadata:

```sh
release/scripts/registry-release draft-notes \
  --version <version> --release-id <release-id> \
  --from-tag v<previous-version> --source-ref HEAD \
  --output /tmp/registry-stack-v<version>-notes.md
```

The command uses read-only GitHub queries to collect associated merged PRs,
direct commits, exact comparison links, and changed component paths. It also
lists non-fenced `- BREAKING:` lines from `products/*/CHANGELOG.md` at the
selected committed source, placing them beneath its `## Compatibility and
upgrade` TODO. Selection is per product: if a changelog has a heading for
`<version>`, only that section is used (even if empty or without breaking
lines). Only when that version heading is absent does `draft-notes` fall back
to `## Unreleased` (or `## [Unreleased]`), labeling each fallback line as
`from Unreleased`. Because `draft-notes` is usually collected before version
metadata and product changelogs are cut, confirm which `from Unreleased` items
belong to this release before writing the final notes. It
refuses an existing output file and does not fetch refs, edit release metadata,
or publish anything. Omit `--output` to print the draft. Review the linked
changes and replace the TODO under `## Compatibility and upgrade` when
authoring `release/notes/v<version>.md`. `registry-release validate` resolves
breaking manifest `notes` references under that heading. Titles and paths
alone do not establish behavior.
Link to the matching documentation archive at
`https://docs.registrystack.org/v/<version>/`. Check the specific routes and
section anchors in the candidate archive when adding links.
Add one line for the release to the changelog index,
`docs/site/src/content/docs/changelog.mdx`, in the same change. The docs tests
require exactly one index line for every stack release note.

Update and commit the version metadata, workspace package versions in current
lockfiles, changelogs, release notes, manifest, and generated inputs. A
version-only bump needs no CLI reference change: the committed command catalog
`crates/registry-cli-docs/catalog.json` omits the workspace version, and the
generated pages read it from `Cargo.toml`. Command content changes reach review
as a diff of that catalog with the change that made them.

Then run `registry-release prepare-docs` as described below. It derives the
candidate docset and mirrored-page metadata and prepares the archive lock from
those committed inputs. You do not need to add a version to the docset or
mirror metadata by hand. Review release notes and migration guidance before
running it: the command preserves human review dates and the CLI publication
record. `registry-release prepare` remains the final planner; it validates the
prepared tree without editing it and cannot pass until the archive lock exists.
Before requesting review, check the prepared branch against this list. None
of these is enforced by a tool yet, so the reviewer reads them:

- [ ] Archived source links name the release being prepared:
      `grep -n 'blob/main\|tree/main' release/notes/<version>.md` prints nothing.
- [ ] `docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx` names
      the floor `FORWARD_PATH_FLOOR` in `release/scripts/rehearse-upgrade.py`
      and the builds `release-upgrade-rehearsal.yml` uses.
- [ ] From predecessor `v0.63.0` on:
      [the output of BReg was compared](#compare-what-breg-generates) with the
      previous release. `release/notes/<version>.md` says whether operators have
      to build the package again before they start this release, and whether a
      person decides about it.
- [ ] A person who did not write it read the diff of the SQL and grants that the
      engine installs, since the previous release, and signed it here:
      `git diff <previous tag> -- crates/registry-breg/src
      crates/registry-platform-hooks/src crates/registry-platform-dispatch/src`.
- [ ] First release after `v0.63.0`: the upgrade rehearsal of BReg from the
      previous release is a condition for merging into `main`. If it is not,
      this release holds back `bregctl apply --unattended` across releases:
      `release_reasons` in `crates/registry-breg/src/unattended.rs` gives a
      reason for every package that another release built, and the notes say so.
- [ ] `git diff <previous tag> -- products/*/CHANGELOG.md`: each changed
      changelog has a heading for this release.
- [ ] Each changed `release/security/*-advisory-baseline.json` names the exact
      evidence run and its `reference_source_revision`, and the handoff
      repeats both.
- [ ] The activation commands in `release/notes/<version>.md` define
      `SUCCESSOR_PACKAGE` as `BUILD_DIR/package`, take `SUCCESSOR_DIGEST` from
      the digest `bregctl package` prints, and match `upgrade-and-retire.mdx`.
- [ ] Every operator-visible change in the `draft-notes` PR list is in
      `release/notes/<version>.md`, with development previews marked as such.
- [ ] The latest scheduled `RegistryStack CI` run passed `TypeScript live
      against running products`. Its "Run live Node, Deno and Chromium tests"
      step prints `ℹ skipped` for each live matrix: record that count. A pull
      request never runs this job.
- [ ] Each `BREAKING` changelog line that makes a runtime file refuse to load
      has migration notes in `release/notes/<version>.md`, and the upgrade
      rehearsal or a recorded manual run uses that product's runtime file.
- [ ] A maintainer ran the private-network issuer proof on Linux against the
      prepared branch, as `products/casework/README.md` describes, and the
      handoff records the result. No workflow runs it.

Do not mix release-workflow or release-tool implementation changes into this PR. Merge
after the rehearsal and protected checks pass. The merge commit is the intended
candidate source. The exact protected-main revision accepted by
`request-candidate` becomes the candidate source and future tag target. There is no finalization or closeout PR.

The unified Node client manifest and lockfile deliberately bind no platform
package versions. Those versions name the release being prepared, which is
unpublished for as long as the PR is open, so a tree that carries them records
placeholder lock entries and leaves `npm ci` unsatisfiable on protected `main`
from the moment the release publishes. The client matrix binds and packs each
root package, smoke-tests that exact tarball with its native platform package,
and makes the Linux AMD64 row its single artifact owner. Candidate assembly
reuses that exact root tarball without rebuilding it. `client_registry.py
validate-dist` remains the exact proof that the published root package carries
the required platform dependency set. For the unified package, that proof also
requires each implementation package to contain the version-selected native bindings. The
planner rejects a prepared tree that binds those versions.

### Pin external images in the manifest

An `external` entry with `kind: image-pin` is an image pin, not a documentation
product. `registry-release validate` checks every pin; the docset commands and
`prepare-docs` skip pins, so a pin never appears in `docsets.yaml`. An entry
without `kind` stays a source reference and becomes a docset product as
before. `images` is allowed only on a pin: an entry that declares `images`
without `kind: image-pin`, any other `kind`, and `images` on a docset product
are all refused.

Each pin records `kind: image-pin`, `repo`, a 40-character commit `ref`, a
`version`, and `images`, a map of name to a reference pinned by digest
(`<image>@sha256:<64 hex>`). The digest is the enforced pin; a tag in front of it
(`<image>:<tag>@sha256:...`) is accepted and kept for readability, and a
tag-only reference is refused.

```yaml
external:
  thunderid:
    kind: image-pin
    repo: thunder-id/thunderid
    ref: 12f517c4384004e360e26eb7eb1ab0501b678bb2
    version: 1.0.1
    images:
      thunderid: ghcr.io/thunder-id/thunderid:1.0.1@sha256:d3c0613ff447a551fd440768a15bdfb6668948e80809cbb50f82d6752f22ab3e
  esignet-relay-authenticator:
    kind: image-pin
    repo: registrystack/esignet-relay-authenticator
    ref: 9030f38aac2c85b2e7a2980ec23e2f8e72da97ff
    version: 0.6.1
    images:
      authenticator: ghcr.io/registrystack/esignet-relay-authenticator:0.6.1@sha256:826ff864a981379dbbdd9bff0f663cd4c1952a1f1fa7c84a076bccce58931dd4
      oidc-ui: ghcr.io/registrystack/esignet-oidc-ui:0.6.1@sha256:2629150e0733ad443d1e563d48790922c88968e93bbf5989a1b9c1974bc109c7
```

The `thunderid` pin must equal `crates/registry-thunderid-tooling/thunderid-version.json`
(`image`, `source.commit` as `ref`, `version`, and the owner and name in
`source.archiveUrl` as `repo`); a bump of that file and the
manifest travel in the same PR. Every manifest for a release after beta-57
(version greater than 0.45.0) must carry `external.thunderid`. Manifests up to
and including beta-57 predate pins, stay unchanged, and still validate. Take
the authenticator image names and digests from the release notes of the
`esignet-relay-authenticator` tag, for example with
`gh release view v0.6.1 -R registrystack/esignet-relay-authenticator`.

Downstream tooling reads the pins from the manifest at the pinned release tag:

```sh
yq '.external.thunderid.images' release/manifests/registry-stack-<release-id>.yaml
```

### Record breaking migrations in the manifest

For v0.63.0, include the [Coordinator retirement notice](notes/v0.63.0.md)
under `## Compatibility and upgrade`. Record the removal of the installable
component in the release manifest under `warnings` with this entry.

```yaml
- code: coordinator-retired
  classification: breaking-product-retirement
  surface: deployment
  products: [adapter, platform]
  detail: >-
    Registry Stack retires Coordinator, its clients, the signed-coordinator-event
    Adapter destination and the Coordinator caller for Session Functions.
    There is no migration to Flow.
  action: Keep existing Coordinator cases on their original installation.
  notes: Registry Coordinator retirement
  check:
    - 'python3 release/scripts/release_roster.py coordinator-binaries-in-release 0.63.0'
```

The check prints `false`. There is no migration from Coordinator to Flow.
Existing cases stay on the original installation. New Flow projects start
separately.

From `v0.60.0` onward, breaking migrations are recorded in both
`release/notes/v<version>.md` (under `## Compatibility and upgrade`) and the
top-level `warnings` list of `release/manifests/registry-stack-<release-id>.yaml`.
Feature pull request authors add a `- BREAKING:` line under `## Unreleased` in
the owning `products/<product>/CHANGELOG.md` with the migration steps,
confirmation command, and (when configuration changes) a before-and-after
example. In the release preparation PR, the release author cuts each product
changelog's `## <version>` section, writes the matching `###` migration sections
under `## Compatibility and upgrade` in `release/notes/v<version>.md`, and adds
the corresponding `warnings` entries to the manifest.

`warnings` is optional: omit it or leave it as `[]` when a release has no
breaking change and no gate warning (an explicit `warnings: null` is refused
from `v0.60.0`). Every entry has a closed shape with a unique lowercase
kebab-case `code`, a `classification`, and a single-paragraph `detail`:

- Non-breaking gate classifications (`hosted-gate-held`,
  `adopter-gate-pending`, `failed-train-recorded`) allow only `code`,
  `classification`, and `detail`.
- Breaking classifications (`breaking-change`, `breaking-product-replacement`,
  `breaking-product-retirement`) also require `surface` (`configuration`,
  `http`, `sdk`, `cli`, `state`, or `deployment`), a non-empty `products` list
  of directory names under `products/`, imperative `action` steps, `notes`
  (the exact text of a `###` heading under `## Compatibility and upgrade` in
  `release/notes/v<version>.md`), and a non-empty `check` list of confirmation
  commands.
- `example` (`file`, non-empty `before`, and string `after`, which may be empty
  when a key is removed) is required when `surface` is `configuration` and
  optional for other surfaces.

Illustrative shape for a configuration migration (substitute real product
details and a verified check command):

```yaml
warnings:
  - code: example-config-migration
    classification: breaking-change
    surface: configuration
    products: [breg]
    detail: >-
      Summarize the breaking change and which deployments it affects.
    action: >-
      Replace the retired key in each affected configuration file.
    notes: Configuration migration
    example:
      file: runtime.yaml
      before: "oldKey: value"
      after: "newKey: value"
    check:
      - <verified-product-check-command>
```

`registry-release validate` (and `validate-current`, `validate-current-ci`, and
`prepare`) enforces the entry shape and two cross-checks. `validate`,
`validate-current`, and `validate-current-ci` read files from the manifest's
recorded `stack.source_ref` when set, otherwise from the local `v<version>` tag
target (or inherited committed source in `validate-current-ci`), otherwise from
the working tree. `prepare` reads from a recorded `stack.source_ref` when set
and otherwise from the working tree without a local tag fallback. The two
cross-checks are:

1. Each `breaking-*` entry's `notes` value matches an existing `###` heading
   under `## Compatibility and upgrade` in `release/notes/v<version>.md` (the
   heading does not need to end in `(breaking)`, and `check` commands are not
   diffed against the note body).
2. For each `products/*/CHANGELOG.md`, `registry-release` uses the section
   headed for this exact version (such as `## 0.60.0`, `## [0.60.0]`, or
   `## v0.60.0 - YYYY-MM-DD`, excluding fenced examples and range headings)
   exclusively when present, even if it has no breaking lines. Only when that
   version section is absent does it fall back to `## Unreleased` (or
   `## [Unreleased]`), which covers products whose version headings `prepare`
   does not mandate. If any selected section contains a non-fenced
   `- BREAKING:` line, the manifest must contain at least one `breaking-*`
   entry.

The validator checks only that selected `- BREAKING:` lines are accompanied by
at least one `breaking-*` entry and that each entry's `notes` heading exists.
Once a product changelog carries a heading for this version, its
`## Unreleased` section is ignored. The validator does not prove that every
changelog line or release-note migration is matched one-to-one. Release
authors remain responsible for complete coverage.

Gate record:

- **Invariant:** a release whose product changelogs carry `- BREAKING:` lines
  for that version publishes a manifest that names those migrations.
- **Owner:** release tooling (`release/scripts/registry-release`).
- **Review condition:** after `1.0`, when the 1.x stability promise takes
  effect and breaking removals on covered surfaces narrow to deprecated HTTP or
  configuration items across minors, decide whether the check still earns its
  place.

Historical manifests with `stack.version` below `0.60.0` (through `v0.59.0` /
`beta-73`) are never checked by these rules and stay unchanged as published
history. Every refusal names the manifest path, the entry `code` (or slot) or
`<changelog>:<line>`, and the exact field, heading, or `breaking-*` entry to
add or correct. Apply the named fix at the selected source and rerun
`release/scripts/registry-release validate <manifest>`.

Downstream tooling reads breaking entries from the manifest at the pinned
release tag:

```sh
yq '(.warnings // [])[] | select(.classification | test("^breaking-"))' \
  release/manifests/registry-stack-<release-id>.yaml
```

### Announce a release that the previous rstack refuses

`rstack` updates only to a release that the signing job of this repository
signed. It knows that job and the Sigstore services from its own release. If
one of them changes without a release in between, the installed `rstack` refuses
the new release, and people must install it with the installer of that release.

Avoid this: ship the new trust root or signer in one release and use it from
the next one. If you cannot, state the reason in the release manifest:

```yaml
publisher_check_break:
  reason: The signing job moves to another workflow, because the old one closes.
```

`registry-release validate` refuses the field without a reason. Put the same
reason into the release notes.

Add these words to the notes before you start the publication run: to
`release/notes/v<version>.md` before the tag, or to the notes of the draft after
it. The job `stage-draft` compares them before anything is signed, and `publish`
compares them again. Line breaks make no difference, and a hidden comment does
not count.

The publication asks the previous `rstack`, and this field is the only thing
that lets a refused release go on. It excuses only a refusal of the publisher
check, or an installer of the previous release that stops. See
[The check of the previous rstack fails](#the-check-of-the-previous-rstack-fails).

The nightly release canary compares the Sigstore trust root in
`crates/registry-rstack/sigstore/` with the published one. If it fails, take the
new copy as the README there describes and ship it in the next release.

### Prepare the documentation archive lock

Run the maintained preparation command from your clean, committed release
branch with Docker available and PyYAML installed in the Python environment
used by `registry-release`. The workspace version and selected release manifest
must match your arguments. Archive checks compare against the committed source
revision selected at the start of preparation.

```sh
release/scripts/registry-release prepare-docs \
  --version "<version>" \
  --release-id "<release-id>" \
  --date "YYYY-MM-DD" \
  --apply
```

Use the intended candidate documentation date for `--date`. It supplies the
candidate's `published_at` field, not a human review date. The command derives
product pins from the current docset and selected manifest, adds missing
candidate metadata, and snapshots each applicable mirrored page's current
standards and review metadata. A product whose release artifact, named in
`docs/site/src/data/docset-release-artifacts.yaml`, the manifest does not ship
keeps the `main source (unreleased)` label at the candidate's ref, so an
archived docset never presents unreleased documentation as released; promotion
keeps these labels. Document Store documentation stays development-only while
its artifact is unshipped and is omitted from the candidate docset.
Preparation preserves the development and released
selectors and every historical record; the released selector moves only after
publication, in [Promote the published documentation](#promote-the-published-documentation).
Conflicting existing candidate metadata
or changes to a frozen archive stop preparation.

The command builds a committed-source clone in Ubuntu 24.04 on Linux AMD64,
with Node 24.11.0 and `npm ci` but no Rust toolchain: the CLI reference
renders the committed command catalog, so no step compiles Rust. It excludes
local dependencies, uncommitted files, and ignored generated assets. It runs
`npm test`, draft-link checks, and evidence-anchor checks before building the
archive, adds a missing lock entry or verifies an existing one, then runs
`npm run check` and verifies historical lock immutability. Pagefind's macOS
and Linux packages can contain different WebAssembly bytes, so a local macOS
archive cannot substitute for this canonical build.

Without `--apply`, preparation returns a patch for inspection and leaves your
checkout unchanged. With `--apply`, it applies only the verified changes to
`docs/site/src/data/docsets.yaml`, `docs/site/src/data/repo-docs.yaml`, and
`docs/site/src/data/archive-lock.yaml`, after all checks pass and the source
revision and those inputs still match the starting state. Review the applied
patch and validate the complete release plan:

```sh
git diff -- docs/site/src/data/docsets.yaml \
  docs/site/src/data/repo-docs.yaml docs/site/src/data/archive-lock.yaml

release/scripts/registry-release prepare \
  --version "<version>" \
  --release-id "<release-id>"

git add docs/site/src/data/docsets.yaml docs/site/src/data/repo-docs.yaml \
  docs/site/src/data/archive-lock.yaml
git commit -s -m "docs(release): archive v<version> documentation"
```

After validating the committed source, preparation prints its output directory.
Pass `--output-dir <new-directory>` to choose a persistent location; the
directory must not already exist. Keep
`report.json`, `prepare.log`, and, on success, `artifacts/documentation.patch`
and `artifacts/v<version>.tar.gz` for inspection. The archive is preparation
evidence, not a publication artifact. A rerun from the same committed inputs
verifies an existing archive lock instead of replacing it. When creating a new
lock from a candidate tag, preparation rejects a local tag pointing to a
different source commit before starting Docker. Existing locked archives keep
their published tag and must reproduce their recorded digest.

If a build or check fails, inspect the retained report and log, fix the owning
source, and commit the correction before retrying in a new output directory.
For conflicting metadata or an archive digest mismatch, inspect the selected
source and existing frozen record; do not rewrite historical metadata or locks
to make the check pass. If your source revision or any tracked input changed
during the build, `--apply` refuses the patch. Retain it for inspection and
rerun from the intended committed source. A failed preparation does not apply
its generated patch.

A prepared documentation lock for the current workspace release may be
regenerated after its source changes only while the release remains untagged.
The archive-lock comparison derives that candidate from the workspace version,
matching release manifest, and candidate docset, then verifies that the exact
tag is absent from the authoritative Registry Stack repository. Tag lookup
errors fail the check. The resulting patch must retain the current candidate
entry and leave every historical archive-lock entry unchanged; once the tag
exists, its lock is immutable.

The independent rehearsal must still reproduce the lock from a clean checkout.
The candidate later builds and verifies its own archive from the accepted
protected-main source; publication promotes those candidate bytes without
rebuilding. Historical locks and published archives remain unchanged.

### Rehearse the prepared branch

Before opening the release PR, push the prepared branch and run the read-only
Ubuntu rehearsal from that branch:

```sh
rehearsal_branch="$(git branch --show-current)"
rehearsal_request_id="$(openssl rand -hex 16)"
gh workflow run release-rehearsal.yml \
  --repo registrystack/registry-stack \
  --ref "${rehearsal_branch}" \
  -f version=<version> \
  -f release_id=<release-id> \
  -f request_id="${rehearsal_request_id}"

rehearsal_run=""
for _ in $(seq 1 30); do
  rehearsal_run="$(
    gh run list \
      --repo registrystack/registry-stack \
      --workflow release-rehearsal.yml \
      --branch "${rehearsal_branch}" \
      --event workflow_dispatch \
      --limit 100 \
      --json databaseId,displayTitle \
      --jq ".[] | select(.displayTitle | endswith(\"(${rehearsal_request_id})\")) | .databaseId"
  )"
  test -z "${rehearsal_run}" || break
  sleep 2
done
test -n "${rehearsal_run}"
gh run watch "${rehearsal_run}" \
  --repo registrystack/registry-stack \
  --exit-status
```

If either canonical binary shard or its consumer fails, keep that run as
evidence, resolve the failure, and dispatch the complete rehearsal
again with a new `rehearsal_request_id`. Do not rerun only the failed jobs: a
fresh correlated dispatch keeps both shard artifacts and their consumer on one
source and workflow attempt.

Starting with v0.33.0, macOS arm64 native executables use archives whose names
are the previous executable asset stems plus `.tar.gz`. Registry Manifest
retains its historical flat executable format. Each flat archive contains the
same-stem executable and `THIRD_PARTY_NOTICES`. Commands that link AWS-LC-FIPS
also include their complete shared-library closure. Starting with v0.44.0,
`rstack` and `discovery` use plain two-file archives because they do not link
the FIPS dylib. `discoveryctl` still requires its FIPS libraries.
`registry-language-server` ships for macOS arm64 and Linux amd64. Its macOS
archive used two files through v0.62. Starting with v0.63, include the FIPS
library required by the compiler. Its `--version` output identifies the
Stack version. The candidate manifest binds both assets to the exact source,
and the public `SHA256SUMS` authenticates their bytes. The native shard
builder must relocate each FIPS load to its adjacent packaged library, sign the
changed Mach-O files, and verify the resulting loader closure before producing
the deterministic archive. Keep each executable in its own archive because
separately built commands can have different module bytes under the same dylib
basename. The installers validate the archive roster and modes, extract each
bundle they manage into a private directory, and expose the command without
separating it from its libraries. Linux assets and releases through v0.32.0 retain their
existing formats. Node.js and Python package names and install commands also
remain unchanged; their macOS packages embed the required dylibs and notices.

The optional `release-native-benchmark.yml` workflow measures cold macOS
release builds after changing their build topology. It is review-only: it has
no publication permission, does not exercise the future-tag or prepared-plan
checks above, and never substitutes for the full release rehearsal. Dispatch
it from the protected branch with an exact commit whose workspace version
matches the requested version:

```sh
native_source="$(git rev-parse origin/main)"
gh workflow run release-native-benchmark.yml \
  --repo registrystack/registry-stack \
  --ref main \
  -f source_sha="${native_source}" \
  -f version=<published-version>
```

The native group artifacts and merged artifact are bound to the version,
source, run, and attempt and expire after two days. Verify the merged
version-appropriate roster and bytes against the retained signed release assets
before using the measurement to change the release budget. The native builder
verifies the archive member roster and modes before upload; the merge validates
each shard checksum and emits v0.33.0-or-later archives with mode `0644`.
Artifact downloads do not preserve outer file modes, so reproduce a local
archive and mode check by downloading all native shards and running
`merge-release-native-platform-shards.py` again with the same source, version,
purpose, and group inputs.

When an image advisory baseline needs review, dispatch the evidence-only mode
from a clean, committed branch. It does not require or accept a prepared
release ID, and it skips the ordinary future-tag rehearsal and unrelated client
jobs:

```sh
version=<version>
evidence_branch="$(git branch --show-current)"
evidence_request_id="$(openssl rand -hex 16)"
gh workflow run release-rehearsal.yml \
  --repo registrystack/registry-stack \
  --ref "${evidence_branch}" \
  -f unit=stack \
  -f version="${version}" \
  -f request_id="${evidence_request_id}" \
  -f advisory_evidence=true
```

The workflow still validates complete image onboarding, then the canonical
Linux jobs build every image in that version's owned roster from the exact
dispatched source, the same local payload, and pinned image recipes. They
transfer the layouts only through a pinned ephemeral local registry and upload
the full OCI configs, daemon-backed Syft and Grype reports, exact exported root
filesystem archives, and one ELF exposure report per image, plus one for each
operator tool an image carries from v0.36.0. The artifact is review input for a
deliberate baseline or live-pin update. It neither accepts an advisory nor
supplies publication bytes, and the release candidate still rebuilds and checks
its exact protected-main images under the normal release policy. After the
reviewed baseline change is committed, run the ordinary strict rehearsal with
its prepared release ID before opening a release PR.

The ordinary rehearsal refuses stale baselines before it builds anything.
`release/scripts/check_advisory_baseline_sources.py` reads each baseline's
recorded `reference_source_revision` and, with git alone, lists the files that
changed since then under one fixed list of build inputs, the same for every
image: the workspace `Cargo.toml` and `Cargo.lock`, the shared build scripts and
toolchain files (including `release/glibc-floor.env` and the Zig glibc
toolchain), `crates/`, `release/docker`, and the Functions host folder
`deploy/examples/business-registration`. Every `tests/` folder is left out. Any
change refuses the run and names each stale image and the changed paths, so a
refusal means renew, not that one image changed. Files a crate embeds from
outside these paths, such as an example under `products/`, are not inputs. Run the evidence-only rehearsal and renew first, then the
ordinary rehearsal. A version bump changes `Cargo.toml` and `Cargo.lock`, so
every release needs that renewal.

Wait for the evidence-only workflow and canonical Linux job to finish
successfully and upload the artifact. A missing-baseline bootstrap may succeed
only in this mode; the separately dispatched ordinary rehearsal remains strict.
Download that exact evidence artifact, copy the source revision from GitHub's
record of the run rather than from the artifact, and dry-run the renewal for the
whole image roster:

```sh
rehearsal_run=<run-id-with-successful-canonical-linux-evidence-job>
version=<version>
request_id=<rehearsal-request-id>
artifact_dir="rehearsal-advisory-${rehearsal_run}"
test ! -e "${artifact_dir}"
gh run download "${rehearsal_run}" \
  --repo registrystack/registry-stack \
  --name "release-advisory-evidence-${version}-${request_id}" \
  --dir "${artifact_dir}"
source_revision="$(
  gh run view "${rehearsal_run}" \
    --repo registrystack/registry-stack \
    --json headSha --jq .headSha
)"
release/scripts/registry-release renew-advisory-baselines \
  --version "${version}" \
  --evidence-dir "${artifact_dir}" \
  --source-revision "${source_revision}"
```

The dry run writes nothing. It refuses the whole roster unless the collection
record is review-only and names exactly this version, source revision, and
release image roster, and unless each image's Grype, Syft, OCI configuration,
and exported rootfs agree with its recorded digest. It also refuses a changed
runtime base or OCI process configuration, an assertion kind other than a
whole-image fingerprint, an exception without a matching unfixed finding, a new
blocking finding, a future-dated `reviewed_at`, an expired exception, and any
renewed baseline that fails the strict advisory check against the extracted
rootfs. A missing baseline is refused too, so a new image's first baseline is
still authored by hand. Treat a refusal as a review finding: fix the image, or
make the deliberate baseline change with the procedure in "Renew an image
advisory fingerprint".

Otherwise the dry run prints every baseline binding it would move, whether the
live pins in `release/scripts/test_check_advisory_baselines.py` would move, and
the exceptions whose rationale it leaves unchanged. The subcommand moves only
evidence bindings: application and component layers, file and definition
digests, and the reference image digest, source revision, and
`local_reproduction` provenance, and sets `LIVE_REVIEW_EVALUATION_DATE` to the
evaluation date (`--today`, defaulting to the current UTC date). It keeps each
exception's recorded `reviewed_at` and never writes a rationale, extends
`expires_at`, or accepts a new finding.

Each `exposure/<name>.json` records review-only facts about the image's
Entrypoint executable: its loader inputs, dynamic-loading imports, and every
located `dlsym` or `dlvsym` use, with the constant symbol name when the report
can prove one. It is not a gate and proves nothing about source reachability.
Every entry marked `review_required` needs a reviewer's judgement, such as a
wrapper that forwards a runtime name.

From v0.36.0 the BReg, Casework, and Scheduling images also carry their
operator tool at `/usr/local/bin/<name>ctl`; Messaging joins from v0.38.0. The
`exposure/<name>.<name>ctl.json` report records the same facts for it. The tool
is not the Entrypoint, so an exception's whole-image fingerprint `files` do not name
it, and renewal moves the application layer that holds it without reading
any exposure report. Review both reports before renewing: an exception whose rationale
describes only the runtime executable must be rewritten to cover the tool, and
adding `/usr/local/bin/<name>ctl` to that exception's `files` is a deliberate
baseline edit, never something renewal does.

Independently review each image's OCI process configuration, ordered DiffIDs,
component layer, every assertion file, and each exception's exposure claim
against that report and the source. If that review supports a local
reproduction, write the renewal, update each exception rationale to describe the
same evidence, and confirm that the rationale edits left no binding to move:

```sh
release/scripts/registry-release renew-advisory-baselines \
  --version "${version}" \
  --evidence-dir "${artifact_dir}" \
  --source-revision "${source_revision}" \
  --write
# Update each exception rationale, then expect "0 file(s) would change".
release/scripts/registry-release renew-advisory-baselines \
  --version "${version}" \
  --evidence-dir "${artifact_dir}" \
  --source-revision "${source_revision}"
python3 -m unittest release/scripts/test_check_advisory_baselines.py
```

This local check does not accept the vulnerability decision by itself. Commit
the independently reviewed baseline and live-pin changes through the normal
review, then let the release candidate rebuild and enforce them against its own
protected-source image bytes.

The ordinary rehearsal requires the future tag to remain absent. It validates the
prepared plan, current manifest and source model, reproduces the exact archive
lock on Ubuntu, exercises unpublished-tag archive bootstrap, and checks the
production-shaped `/dev/` documentation links. It publishes nothing and stays
outside the release clock. Require the exact dispatched run to succeed before
opening the PR.

Starting with version `0.19.1`, the release manifest records the committed
identifier catalog path, SHA-256 digest, and active entry count. The planner
checks that binding against the source tree. Live resolver availability remains
an asynchronous publication smoke rather than a candidate-build gate.

Release documentation also resumes with `0.19.1`. Version `0.19.0` remains a
published historical exception and must not be modified after publication.

### Compare what BReg generates

BReg starts on a package of another release only when it generates the same files
from the sources in it. `bregctl apply --unattended` accepts a rebuild across
releases only when the files and the schema are the same. From predecessor
`v0.63.0` on, compare the committed output of both releases:

```bash
previous=v0.63.0
git diff --stat "$previous" -- products/breg/generated/minimal \
  products/breg/generated/facility \
  products/breg/examples/household-head/openapi.json \
  products/breg/examples/required-attachment/openapi.json
git diff --stat "$previous" -- products/breg/examples/minimal \
  products/breg/examples/facility products/breg/examples/household-head \
  products/breg/examples/required-attachment ':(exclude)*/openapi.json'
```

The second command shows whether an example itself changed. Set a difference
that comes from there aside. Then follow the first answer that fits:

- **No difference.** This is no proof, because four examples do not use every
  feature. The rehearsal below has to pass from the published previous release.
- **A difference that the release does not need.** Take it out, or let BReg write
  the earlier form for a package of the previous release. Collect such changes
  for one release instead of spreading them over several.
- **A difference that the release needs.** The new BReg then does not start on
  the old package, and a person decides about the rebuilt one. In one reviewed
  change, raise `BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR` in
  `release/scripts/rehearse-upgrade.py` with the reason beside it and update
  the same version in `release-upgrade-rehearsal.yml`. Say in the
  release notes that operators build the package again first.

BReg cannot list a changed generated file as expected. `RELEASE_STEPS` in
`crates/registry-breg/src/release_steps.rs` names new tables of BReg only, for
one pair of releases, one PostgreSQL major version and one role mode. Add a row
only after the rehearsal has passed from the published previous release.

### Rehearse the upgrade from the previous release

For the first packaged Registry Flow preview there is no previous release
binary. Include its [source upgrade steps](../products/flow/CHANGELOG.md)
in the compatibility notes. When testing an earlier preview, use a copy
of its project and installation. Rebuild the `classify` project, verify the
new digest and check both row decisions in `examples/two.json`. Check the
updated installation before approving a new plan. Keep this rehearsal
separate from upgrades of released services.

BReg starts from the native Record, Dataset, Action, and Proposal model. State
and packages from the retired entity/Request model have no in-place upgrade
path; pilot operators start a new native registry. Native package successors,
history, activation recovery, and backup/restore remain covered by the BReg
operator workflow gates. Starting with predecessor `v0.54.0`, the release
rehearsal also builds BReg and bregctl, activates a package with the exact
released binaries, and writes a Record. It tests and builds a successor
against the original seal, plans and applies it with the predecessor still
pinned in the runtime configuration, and checks that the restarted service
serves the same Record with the successor active. A cross-release rehearsal uses
the unchanged registry model. A rehearsal with the same compiler release on
both sides adds one optional field with an `allowedWhen` condition to exercise activation.

The released binaries leave a draft and a submitted Proposal open on the
example's Action, which the rehearsal holds for manual Apply. The draft must
keep its input and stay unblocked. The rehearsal edits and submits it after
the upgrade.

On an unchanged model, the submission must stay unblocked. BReg v0.61.0 and
later cannot apply a submission from before v0.61.0. For that upgrade, Apply
must answer `410 proposal.evaluation-contract-retired`, and the rehearsal then
cancels the submission. For any other pair of releases, the rehearsal applies
it with its original submission version and effect digest and reads back the
created Record. With the same compiler release, the condition on the field
changes the shape of the contact the Action creates. The draft must take the
new Action revision. Only the submission must show `package-changed`, with
its version and effect digest intact. The rehearsal cancels it through the
recovery grant. It also checks that activation preserved the rows and the
upgraded binaries continued the audit stream.

The rehearsal then compares the answers of BReg. It takes the projects and
requests in `products/breg/contracts/rebuild-requests.yaml` and sends the same
requests three times: to the released binaries with their own package, to the
new binaries with that package, and to the new binaries with the rebuilt
package. Each time it starts from the same database. It also asks every read
route as every access profile. It compares the status, headers, body and
refusal code of each answer. For a write it also compares the stored rows, the
history entry, the rows that are gone, and the events that BReg captured and
delivered. Rows that are gone before the first request stand under
`start of the program`. The run fails on any difference that `EXPECTED` in
`release/scripts/breg_answers.py` does not name, and on a request that has
another outcome than the file states. It also fails when an answer or an event
contains what the request names under `withholds`.

The answers are compared from predecessor `v0.63.0` on, and only when the two
versions differ. BReg `v0.63.0` does not serve a package that an earlier
release sealed, and no release rebuilds its own unchanged package. A run that
does not compare them prints the reason. In the report it stands in `legs`,
under `breg-answers`.

A stand-in can run the comparison before the previous release is published.
Both sides are the same commit. Build the old side with
`REGISTRY_RELEASE_TAG=v<version>`, then raise the workspace version by one minor
version and build the new side. Pass both folders with `--from-bin-dir` and
`--to-bin-dir`. This shows that the comparison runs and that a change of version
alone changes no answer. It does not show a change between two releases, and an
older program did not write the data. Call it a stand-in wherever you report it.
It does not replace the run from the published release.

The message names the project, the request, the access profile and the member.
It repeats a status or a refusal code, but no other value. First decide
whether the new answer is right. Add an entry to `EXPECTED` only for a value
that is no change of behavior, such as a time, at the exact members where it
stands. In the report, `breg.answers` gives the number of requests for each
project and access profile, the expected differences by name, and what
`bregctl provision` changed in the database roles. It also gives the date in
the time zone of the project, and whether that date differs from the date in
UTC. A request can use it as `{today}`, next to `{yesterday}` and `{tomorrow}`.
When the date changes between the three points, the rehearsal asks the project
again.

Evidence's normalized model starts at `v0.42.0`. Earlier releases wrote split
question/source projects and targets containing `governance.yaml` and
`runtime.yaml`; current tooling requires `evidence.yaml`, `target.yaml`, and
separate complete target authority. There is no in-place conversion. Retain the
previous deployment and audit, author and package the current model, and verify
a fresh synthetic assertion before cutover. The rehearsal refuses to start
from an earlier release, as the floor below describes. A current-source lifecycle run proves the normalized model,
not compatibility with an earlier release.

`v0.45.0` is a migration boundary for the retired Evidence Source form. The
`v0.44.0` `evidencectl init --transport sqlite-extract` writes a tagged
`sqlite-extract` Source, and the `v0.45.0` reader refuses it with
`evidence.project.source-acquisition-retired`. Operators migrate an Evidence
project by hand, following the
[migration steps](../products/evidence/reference/authoring-projects/CONFIG.md#migrate-a-retired-source-project),
and verify a fresh synthetic assertion before cutover. The current rehearsal
starts at the later floor named below.

Install v0.63.0 from scratch. Upgrades from v0.62.0 are unsupported.
When the latest eligible published release is older than v0.63.0 and the
target is v0.63.0 or later, the workflow reports the target version and stops
before the build. For v0.63.0 the line reads
`nothing to rehearse: v0.63.0 is for new installations only`.
Expect no upgrade report. Verify a fresh installation separately.
The same rule applies if an abandoned tag makes v0.63.1 the first release
across this boundary. As soon as a v0.63.x release is public, require the
full rehearsal from it. An empty or unreadable release list fails the job.
If a manifest records a release from v0.63.0 through the target version
as released but the public list shows only older eligible versions,
the job stops with an error. Check the publication record before retrying.

For releases that support upgrades before 1.0, the forward path covers the
immediate predecessor and follows the documented state boundary for each
product. From v0.49.0, Evidence and
Messaging upgrade in place.
Operators normally upgrade one release at a time.
A patch release does not move the floor of its minor line, so its rehearsal
may still start from the release before that line. The workflow does not do
that by itself: it starts from the newest published release, which for a patch
release is the previous release of the same line. To rehearse a patch release
from the floor, dispatch the workflow with `-f from_tag=<floor tag>`.
The release PR adds its manifest under `release/manifests/`, which starts
`release-upgrade-rehearsal.yml` on that PR. A PR that changes a rehearsed
product starts it too. The workflow builds Evidence,
Notifications, BReg, Casework, and Booking from the PR and runs
`release/scripts/rehearse-upgrade.py`. The script
downloads the previous published release's binaries for eligible products,
authenticates `SHA256SUMS` with its protected-main Sigstore identity, and checks
each asset against it as `release/VERIFY.md` describes. Evidence uses
the predecessor to activate authority and write a signed assertion and audit.
The current binary reads the same authority history and appends a verified
disclosure while retaining the existing audit. Notifications reads the
predecessor package on a disposable copy of its PostgreSQL ledger and
checks the earlier audit streams.
It fails when captured views differ, retained tables lose rows, or either audit
stream is short.

The workflow checks the finished report against the required legs. Evidence,
Notifications, BReg, Casework, Booking and the separate Casework v0.53.0
migration must all pass, and so must `breg-answers` wherever the answers of
BReg can be compared. The workflow checks the predecessor tag and
verification details and requires a summary for each product. Wait for the
full run to succeed before merging the release PR.

After a successful or failed rehearsal, download
`upgrade-rehearsal-report-<run-id>-<attempt>` from the workflow run. GitHub
keeps it for eight days. Only `upgrade-rehearsal-report.json` is uploaded.
Check `from` for the predecessor tag and `fromProvenance` for how the binaries
were verified. In `legs`, look for `failed` and check which later legs say
`not run`. If `legs` is empty, check the setup steps in the workflow log.
The report keeps counts and verification details. It excludes credentials,
record values, audit entries and logs.

To rehearse without a release PR, dispatch it by hand:

```sh
gh workflow run release-upgrade-rehearsal.yml \
  --repo registrystack/registry-stack \
  --ref <branch>
```

`FORWARD_PATH_FLOOR` in `release/scripts/rehearse-upgrade.py` names the
earliest predecessor covered by this rehearsal, `v0.63.0`. An earlier
`--from-tag` can only select the new installation exception above, and only
when it names the latest eligible published release. It never starts an
upgrade from that version.
`v0.43.0` continued the forward state path from `v0.42.0`; `v0.44.0` retained
Evidence and Messaging state while starting the product baselines described
below; `v0.45.0` retained Messaging state and moved Evidence projects to Adapter
packs, described above. `v0.46.0` retained Evidence and Messaging state and
renamed Messaging's `role` to `actsAs`, so Messaging projects from `v0.45.0` are
re-authored as the Messaging changelog describes. `v0.47.0` reads Messaging's
`providers`, `senderProfiles` and `accessProfiles` as maps keyed by id, so a
`v0.46.0` project is rewritten as the Messaging changelog describes.
`v0.48.0` retained both products' state without a migration. In the move to `v0.49.0`, Messaging continued its state. Evidence
kept `v0.48.0` authority and audit readable with the matching release and
started fresh authority and audit for the migrated authoring. `v0.50.0`
retained both products' state without a migration. Bring older Evidence and
Messaging state through each intervening release first.
The retained path started at `v0.42.0` because no product reads `v0.41.0` state:
BReg and Casework start on a fresh database, Evidence starts at its normalized
`v0.42.0` baseline, and Messaging and Scheduling each install a fresh schema
baseline and refuse a pre-1.0 ledger. The earlier `v0.40.0` fresh-install boundary still excludes
`v0.39.0` state. The script also refuses to run when the floor is older than
the newest release manifest recorded as `status: released` below the first
release of the
workspace version's minor line, or newer than the workspace version.
Outside the fresh installation described above, the workflow fails if it
cannot find a published predecessor at or above the floor or if it selects no leg. The script also refuses `--fetch-only`
when there is no eligible release to download.

`v0.44.0` starts Casework and Scheduling at a fresh baseline: each installs
schema version 200 and refuses a ledger below 200 as a pre-1.0 schema at plan,
apply, and startup. BReg in `v0.44.0` likewise refuses the `v0.43.0`
attachment verification schema at startup, in `bregctl doctor`
(`startup.database.pre-1-0-schema`), and in `bregctl plan` and `apply`
(`apply.database.pre-1-0-schema`). For each, keep the old release and its
database, provision a fresh database, and activate the current package on it;
for BReg, rebuild the package with the current `bregctl test` and
`bregctl package`, then run `bregctl apply --package DIR --initial`. Messaging
keeps its version 100 baseline and migrates a `v0.43.0` ledger forward through
version 101; its leg also checks that the upgraded dispatch job shape refuses
a leased job without a lease expiry.

In the Casework leg, the starting release activates its standalone review
package, accepts a review request, and serves the pending reviewer task. The candidate must plan against
the same package and role-bound database. It applies the package only if the
plan has pending schema migrations. The rehearsal checks the activation
history and compares the Review request view before and after the upgrade. It
checks that the result endpoint returns HTTP 202 while the review is pending
and compares the pending task's identity, revision and state. Only then does
the reviewer claim that task and use the revision returned by the claim to
record a `confirmed` answer. The requester must receive HTTP 200 and an
`answered` result with that outcome for the same request, subject, policy and
submission digest. The runtime audit must keep every earlier byte and append
the committed claim and decision in order for the same review and task.

For the v0.62.0 to v0.63.0 transition follow the
[copy, restart and recovery procedure](exercises/product-names.md). Include
the [corresponding warnings](exercises/product-name-warnings.yaml) when
preparing the minor release. Match every change to its product changelog
and the exact heading in the unreleased notes.

In the Booking leg, the starting release initializes the
`standalone-exact-time` starter, activates its package, applies its supply records, and creates one confirmed appointment and one live hold through the runtime
API. The rehearsal then stops the service, dumps the database, and restores it
into a second database in the same PostgreSQL container. Every table count
must match before the upgrade continues on the restored database.

There the rehearsal converts supply from lists to maps keyed by ID, as the
v0.56.0 upgrade instructions describe. It converts the
[v0.55.1 supply file](https://github.com/registrystack/registry-stack/blob/v0.55.1/products/scheduling/examples/standalone-exact-time/records.yaml)
of the same starter, with the closure date that `init` chose, and the result
must equal the starting release's supply. Only that file comes from `v0.55.1`.
The candidate runs `bookingctl check` and `bookingctl test` on the
converted project, and the starting release applies the converted records under
its still active package.

The candidate rebuilds the same project with a new package revision, so
the package digest changes and the policy digest does not. It plans and
applies that successor over the restored ledger and reapplies the converted
records. The rehearsal checks the activation history, that no table lost a
row, and that the service document, the appointment, and the availability view
read the same before and after the upgrade. A mismatched digest must be
refused before any migration. A second apply must leave the activation
history intact. Replaying the hold request must return its original ID,
and confirming it twice with one key must return one appointment ID.
In the report's `booking`
section, `restoredTables` counts the restored tables, `supplySource` names the
release of the list-form file, and `convertedSupply` counts the converted
records that were applied.

With `--casework-v053-migration`, the rehearsal also downloads and verifies the
published v0.53.0 Casework binaries, including their checksum provenance, then creates a separate disposable
database with them. The `caseworkV053Migration` report records the advance from
schema 202 through migration 203 and verifies the same retained review state.
The `casework` report records the ordinary predecessor leg, starting from the
release selected under `FORWARD_PATH_FLOOR`. For ledgers below version 200,
drain or reconcile reviews under the writing release, keep that database, and
provision a fresh database with the current release.

In the Notifications leg the starting release schedules three messages,
cancels one, and dispatches two more to a loopback SMS gateway. The gateway
takes the first request but returns an ambiguous response. It acknowledges
the second with a provider reference. The stopped database is copied before
the upgrade. The new operator checks both the old package and a newly
packaged starter. The upgraded runtime continues with the original package.
`notificationsctl plan` must retain its active digest. Only pending schema
versions over that digest may be applied. A second plan must be clean.

Every captured message view and replayed receipt must agree. The operator
settles the uncertain send after consulting the test gateway. The service
accepts a verified delivery callback for the referenced send twice. The
gateway must still have seen precisely the two original requests. The
retention command must add its requested and erased audit events without
losing earlier entries. The rehearsal then reopens an untouched snapshot
with the predecessor and compares the views and counts again. The Linux
amd64 run exercises this leg. The macOS download mode omits it and records
the reason under `omitted`. Naming `--product notifications` explicitly
on an unsupported platform fails.

For Evidence, the rehearsal runs the current binary against the predecessor's
installed bundle and runtime file, with its original authority root and audit
paths. It runs the runtime dependency check, waits for readiness, and verifies
a new ES256 signed assertion against the same key and a fresh request nonce.
It reads the original activation at sequence 1 in authority history and matches
it to the activation pair in `evidence.activation.jsonl`. It also matches the
appended disclosure in `evidence.jsonl` to the verified assertion's Evidence ID
and signing key ID. The predecessor's authority and activation audit remain
byte-identical and the original disclosure remains in the service audit. The
report counts files per audit stream.

The historical Evidence transition from `v0.48.0` to `v0.49.0` used a separate
production deployment. It migrated lookup and OIDC issuer declarations in a
copy of the authored project and target, then verified the initial activation
and a fresh signed assertion. The original authority state and the active and
numeric sealed files of both audit streams stayed byte-identical and readable
with `v0.48.0`.

Notifications checks the runtime stream and preserves the old operator
stream. The new operator writes its own companion file beside the configured
runtime audit file. Earlier records remain under their original names.

Every table remains subject to the row-preservation rule, with no empty-table
allowance. When the rehearsal reports row loss, fix the migration so that it
refuses with an error naming what it would lose, or keeps the rows. Do not
accept the loss or narrow the comparison to make the run pass.

This control guards against a release that loses or stops serving state its
predecessor wrote. The release operator owns it for each release. Remove it
only when every product with persisted state carries its own predecessor
upgrade test over equivalent state.

## Request and verify one candidate

Resolve current protected `main` and request the candidate:

```sh
git fetch origin main
source_sha="$(git rev-parse origin/main)"

release/scripts/registry-release request-candidate \
  --version <version> \
  --release-id <release-id> \
  --source-sha "${source_sha}" \
  --wait
```

The command prints the exact candidate run ID and URL immediately after the
dispatch is correlated. Candidate builds start alongside protected-main CI.
A separate candidate job waits for successful `ci.yml` from a push to `main`
at the exact source SHA; attestation cannot run until that job succeeds.
That push run is short when merge queue runs already tested the same push: it
verifies the run of each entry, links it in the `Changed paths` summary, and runs only
what the queue leaves out. Otherwise it runs every selected job itself.
The queue run can in turn leave out a job that a successful review run did at
the exact pull request head it merges, when the difference between the two
trees cannot affect that job. Its own `Changed paths` summary links that run. A
successful push run therefore still stands for every selected job.
Add `--wait-for-ci` only to wait locally before dispatch; this optional wait
refreshes protected `main` again immediately before dispatch. `--wait` follows
only that uniquely identified candidate run.
Both waits print only workflow state changes by default. If a protected
environment is waiting for approval, the command names the environment, links
the exact run, and prints a read-only command for inspecting the pending
deployment. An authorized reviewer must approve it through **Review
deployments** in that run. Add `--verbose-wait` to retain the raw `gh run watch`
display when detailed live job output is useful.
Omit either flag when another operator or monitor owns the corresponding wait.

The request is accepted only when `source_sha` is the exact protected-main
workflow revision. Before dispatch, the CLI also requires that exact commit to
have a conventional subject and a Git-parseable `Signed-off-by` trailer matching
its author. The candidate workflow repeats the same commit-message validation,
so literal escape text such as `\\n\\nSigned-off-by:` is rejected before build or
publication destinations are touched. Builds may run while that revision's CI
is pending, but a failed, cancelled, or timed-out CI wait prevents candidate
attestation and publication. Only unadmitted candidate artifacts and private
candidate images can be produced before CI passes. Request the candidate
immediately after the release PR merges. If `main` advances before dispatch,
the CLI stops without creating a candidate. Inspect the
intervening commits, rerun `prepare` and the applicable validators and
rehearsal against the new tip, and use the new protected-main revision only
when the release identity and notes remain accurate. Otherwise update them in
another release PR. A later `main` advance does not invalidate a candidate that
the workflow already accepted and bound to its exact source. The candidate
workflow then:

- Validates the release identity, manifests, pins, recipes, and destinations.
- Builds the release payloads and OCI images once. Starting with `v0.21.0`, the
  image set is Relay, Registry Evidence, and Registry Mint. Discovery joins at
  `v0.24.0`, Base Registry Engine joins at `v0.26.0`, and Casework joins at
  `v0.30.0`. Mint is excluded from `v0.31.0` onward. Scheduling joins at
  `v0.33.0`; `breg-mcp`, `breg-review`, Messaging, Registry Render, and the
  Evidence OID4VCI image join at `v0.38.0`. The images of `breg-mcp` and
  `breg-review` are excluded from `v0.63.0` onward.
- Builds the exact locked release documentation archive once, in parallel with
  binary and client builds, and includes it in the candidate payload closure.
- Publishes images only to private candidate packages.
- Generates image-specific SPDX and Syft reports, exports each exact candidate
  rootfs, and scans every image digest. A version-4 advisory exception passes
  only when the independently resolved candidate digest agrees with both scan
  reports, its OCI labels name the protected source revision, and the candidate
  retains the complete ordered reference OCI `.rootfs.diff_ids`, component
  layer, and
  exact safe production process configuration. Its definition-digested exposure
  assertion must also match each reviewed file in native Syft evidence and the
  exported rootfs. The full `crane config` document independently confirms that
  Grype and Syft reported the authoritative ordered uncompressed DiffIDs.
  Ordered DiffIDs cover every filesystem input, including
  libraries, interpreters, loader inputs, and symlinks. Each baseline records its
  exact reviewed reference image, source revision and provenance, including a
  local reproduction when reviewed through the read-only rehearsal. The candidate
  independently verifies its own image identity and protected source. Runtime
  equality uses ordered rootfs DiffIDs rather than requiring the candidate
  manifest digest to equal the recorded reference, avoiding revision-label
  self-reference.
- Runs the release payload checks.
- Asks the built `rstack` on Linux amd64, Linux arm64 and macOS for a preview of
  the update from v0.60.0 to v0.61.0. It must accept the signed release, and
  refuse the same release with one changed character.
- Seals a candidate manifest and bundle that remain promotable for seven days.
- Attests the manifest and bundle after re-verifying their bytes.
- For Stack candidates that ship the Session image, runs the
  business-registration Compose host in separate BReg and Casework jobs with
  read-only permissions. Both use the same candidate attempt's attested BReg
  and Session image digests, and the Casework profile also uses its Casework
  image digest. The candidate Session CLI generates and checks the gateway.
  The browser build uses the sealed web client tarball and BReg serves the
  package sealed from a separate production-posture schema test. The Casework
  browser checks that the same reviewer reads both products with one Session
  sign-in, verifies the two role refusals, and checks for browser Authorization
  headers. The source profile runs the reviewed-source service with Casework in session mode.
  At the review door, Session verifies the reviewer's Casework bearer and
  returns the matching BReg bearer for the gateway to attach to the source
  request. This profile uses the same attempt's images and runs without a
  browser. Each job retains its checked receipt for two days. Promotion
  requires a successful candidate workflow run.

### Replay the candidate reference host locally

Use a clean checkout at the protected candidate source, the compact artifact
from the exact successful run attempt, and an authenticated GitHub CLI with
read access to its attestations. On a disposable Linux amd64 Docker host with
Node.js 24 and noninteractive sudo, choose a new absolute staging directory.
The host needs the Compose v2 plugin, Chromium's system libraries and unused
loopback ports 8443 and 9443. Set `PROFILE` to `breg`, `casework`,
or `source`. Run one profile at a time with a fresh stage and receipt path.

```sh
python3 release/scripts/candidate_host_inputs.py verify \
  --profile "$PROFILE" \
  --source-sha "$CANDIDATE_SOURCE" --version "$CANDIDATE_VERSION" \
  --release-id "$CANDIDATE_RELEASE_ID" --run-id "$CANDIDATE_RUN_ID" \
  --run-attempt "$CANDIDATE_RUN_ATTEMPT" \
  --manifest "$ARTIFACT/release-candidate-manifest.json" \
  --bundle "$ARTIFACT/registry-stack-v${CANDIDATE_VERSION}-candidate.tar.gz" \
  --output "$STAGE"
```

With read access to the private candidate packages, pull the exact
references from `jq -er '.images[]' "$STAGE/inputs.json"` for
`linux/amd64`. Then run the staged driver with no GitHub credentials in its
environment.

```sh
bash "$STAGE/source/release/scripts/candidate-host-smoke.sh" \
  "$STAGE" "$RECEIPT"
```

Use a new absolute receipt path. The driver checks the local image digests and
OCI source labels, runs the production-posture reference host with synthetic
users and writes the receipt only after teardown succeeds. The browser
receipts bind the candidate, preview bundle, checked BReg package and gateway
configuration to the result. The Casework receipt also binds its image and both
executables to the same manifest and candidate attempt. The source profile
checks the reviewed read through Session without a browser.

#### Check the standard image receipt

For the planned v0.64.0 pair use `PROFILE=casework` in the replay above.
Require the two service images, native BReg and Casework rollback images and
Session from the same authenticated attempt. Use only fresh disposable
databases and synthetic users. The driver verifies the exact image IDs,
applies the packages with the tools image and checks readiness. It restarts
Casework alone and then restores its native image from that attempt. The
peer containers must retain their original start times.

Run this check with the verified stage and the new receipt. Stop if either
image is missing, the binding differs or any lifecycle step failed.

```sh
jq -se --slurpfile inputs "$STAGE/inputs.json" '
  length == 1 and ($inputs | length) == 1 and
  (.[0] as $proof | $inputs[0] as $binding |
   $binding.profile == "casework" and
   ($binding.images | has("registry-service-runtime") and has("registry-service-tools")
     and has("casework") and has("breg") and has("registry-session")) and
   all($binding | keys[]; $proof[.] == $binding[.]) and
   $proof.service_images == {
     tools_applied: true, casework_restarted: true,
     casework_native_rollback: true, peers_unchanged: true
   })
' "$RECEIPT"
```

Keep the receipt with the exact manifest and bundle digests. A four-product
launcher check or a local test of the selector alone cannot establish this
lifecycle result. Repeat the check after any source or image change.

### Renew an image advisory fingerprint

Treat a fingerprint failure as a stopped candidate, not as a mechanical digest
update. The failed job does not publish renewal evidence. The exact image stays
in its private candidate package, so an authorized operator can regenerate the
evidence with the scanner versions pinned in the candidate workflow:

```sh
run_id=<failed-run-id>
run_attempt=<failed-run-attempt>
name=evidence # or discovery, breg, casework, booking, notifications, registry-document-generation, evidence-oid4vci, or evidence-oid4vp
candidate_tag="ghcr.io/registrystack/${name}-candidate:candidate-${run_id}-${run_attempt}"
digest="$(crane digest "${candidate_tag}")"
candidate_ref="ghcr.io/registrystack/${name}-candidate@${digest}"
evidence_dir="advisory-renewal-${name}-${run_id}-${run_attempt}"
mkdir -p "${evidence_dir}/rootfs"
crane config "${candidate_ref}" > "${evidence_dir}/oci-config.json"
docker pull --platform linux/amd64 "${candidate_ref}" >/dev/null
SYFT_FILE_METADATA_SELECTION=all SYFT_FILE_METADATA_DIGESTS=sha256 \
  syft "${candidate_ref}" -o syft-json="${evidence_dir}/syft.json"
grype "${candidate_ref}" -o json > "${evidence_dir}/grype.json"
crane export "${candidate_ref}" - | tar --extract --file=- \
  --directory="${evidence_dir}/rootfs" \
  --no-same-owner --no-same-permissions
```

The pull is what makes the scan admissible, not a convenience. Syft and Grype
fill the `architecture` and `os` fields of their image target only from a
daemon-backed provider. Resolved straight from the registry they leave both
empty, and `check-advisory-baselines.py` rejects that evidence with
`grype image target must be linux/amd64`. On an `amd64` candidate the message
does not mean the architecture is wrong; it means the scan never went through
the daemon. The candidate workflow satisfies this incidentally, by running the
image once to record its `--version` before it scans.

Select the matching baseline and confirm its pinned base is still the exact
prefix of the candidate's authoritative uncompressed DiffIDs:

```sh
baseline="release/security/${name}-advisory-baseline.json"
jq --slurpfile baseline "${baseline}" -e '
  .rootfs.diff_ids[0:($baseline[0].runtime.layer_ids | length)]
    == $baseline[0].runtime.layer_ids
' "${evidence_dir}/oci-config.json"
jq --slurpfile baseline "${baseline}" '
  .rootfs.diff_ids[($baseline[0].runtime.layer_ids | length):]
' "${evidence_dir}/oci-config.json"
```

These are `.rootfs.diff_ids`, not the compressed digests in a manifest's
`.layers` descriptors. For a runtime built `FROM scratch`, record `scratch`
as the image, leave `runtime.layer_ids` empty, and review every DiffID as an
application layer. Then:

1. Copy the authoritative ordered DiffID suffix into
   `runtime.application_layer_ids` only after confirming the intended base and
   application boundary.
2. Review the candidate OCI process configuration and update `runtime.config`
   only when `User`, `Entrypoint`, `Cmd`, `WorkingDir`, `Env`, `Healthcheck`,
   `ArgsEscaped`, `ExposedPorts`, and `StopSignal` are the intended production
   contract and `Labels` contains exactly the three current OCI identity labels
   plus the fixed `org.registrystack.runtime.uid=65532` and
   `org.registrystack.runtime.gid=65532` labels.
3. Review every assertion file and copy its native Syft SHA-256 only after it
   matches the same path in the exported rootfs. If the verified package model
   moved, update `component_layer_id` from the matching Grype/Syft location.
4. Set every assertion's `reference_image_digest` to the reviewed `${digest}`,
   `reference_source_revision` to the independently copied protected source SHA,
   and `reference_provenance` to the truthful `official_candidate` or
   `local_reproduction` kind. Update each exception rationale to describe that
   same evidence. Then compute the runtime digest with the checker's canonical
   JSON rule and set it in `runtime.definition_digest`, every exception's
   `runtime_definition_digest`, and every assertion's
   `runtime_definition_digest`:

   ```sh
   python3 - "${baseline}" <<'PY'
   import hashlib, json, sys
   data = json.load(open(sys.argv[1], encoding="utf-8"))
   def digest(value):
       payload = {key: item for key, item in value.items() if key != "definition_digest"}
       encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
       return "sha256:" + hashlib.sha256(encoded).hexdigest()
   print(digest(data["runtime"]))
   PY
   ```

   Only after those bindings are saved, recompute each assertion digest. This
   second read-only command prints one line per shared assertion definition:

   ```sh
   python3 - "${baseline}" <<'PY'
   import hashlib, json, sys
   data = json.load(open(sys.argv[1], encoding="utf-8"))
   def digest(value):
       payload = {key: item for key, item in value.items() if key != "definition_digest"}
       encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
       return "sha256:" + hashlib.sha256(encoded).hexdigest()
   seen = set()
   for exception in data["exceptions"]:
       assertion = exception["exposure_assertion"]
       key = digest(assertion)
       if key not in seen:
           print("assertion", key)
           seen.add(key)
   PY
   ```

5. Move the live pins in `release/scripts/test_check_advisory_baselines.py`
   forward by hand: `LIVE_REFERENCE_IMAGE_DIGESTS`,
   `LIVE_REFERENCE_SOURCE_REVISION`, and `LIVE_REVIEW_EVALUATION_DATE`. That
   test restates the reviewed evidence instead of reading it back out of the
   baselines, so a renewal that skips this step fails it. A service renewed for
   the first time also joins `LIVE_BASELINES`, `LIVE_REFERENCE_PROVENANCE`, and
   `LIVE_EXECUTABLES`. When a new image has a different review source, pin
   that image in `LIVE_RENEWED_SOURCE_REVISIONS`. Clear the per-image entry
   after the next whole-roster renewal binds it to the shared source.
6. Check the edited baseline against the regenerated candidate evidence, then
   rerun the focused advisory tests and candidate workflow. Never invent a
   digest or reuse evidence from a different candidate.

   ```sh
   # Copy this independently from the failed run's protected source_sha.
   source_revision=<protected-source-sha>
   python3 release/scripts/check-advisory-baselines.py \
     grype "${evidence_dir}/grype.json" \
     --baseline "${baseline}" \
     --syft-report "${evidence_dir}/syft.json" \
     --rootfs "${evidence_dir}/rootfs" \
     --candidate-image-digest "${digest}" \
     --source-revision "${source_revision}" \
     --oci-config "${evidence_dir}/oci-config.json" \
     --subject "${name}-image"
   python3 -m unittest release/scripts/test_check_advisory_baselines.py
   ```

Use the successful candidate run ID for local verification:

```sh
release/scripts/registry-release verify-candidate \
  --version <version> \
  --release-id <release-id> \
  --candidate-run <run-id> \
  --plan-output <candidate-plan.json>
```

The command verifies the exact source and workflow ancestry, candidate
attestations, bundle payload hashes, image digests, SPDX SBOMs, scans, and
advisory verdict. For an initial publication it also requires the release tag,
GitHub Release, and final image destinations to be unused.

Before publishing, merge a reviewed `registrystack-id` synchronization pull
request for this exact release source commit and identifier catalog digest.
That commit exists only once the release PR above has merged, so this step
cannot happen earlier. Publication dispatches `registrystack-id` with the
released tag, source commit, and catalog digest, and fails closed if the
committed bundle differs. That dispatch runs after the tag is pushed, so
`publish` refuses to create the tag until the pin is in place.
`verify-candidate` makes the same read and prints a warning, without failing,
while `registrystack-id` `main` does not yet pin this release source.

## Tag and publish

Review the saved plan as the human publication checkpoint. It binds the source,
release identity, candidate run and attempt, manifest, documentation archive,
repository, tag command, and publication command. Then run:

```sh
release/scripts/registry-release publish \
  --plan <candidate-plan.json> \
  --wait
```

The command re-verifies the plan against the exact candidate, protected-main
ancestry, source commit policy, and current public destinations. Before it
creates or pushes the tag of an initial publication, it reads
`src/upstream/source.json` from `registrystack-id` `main` and refuses unless
`commit` is the plan's source commit and `catalog_sha256` is the SHA-256 of
`products/identifiers/generated/catalog.v1.json` at that commit. A pin it cannot
read is a refusal too. The refusal names the expected and found values; merge
the reviewed synchronization pull request, then rerun. It creates and
inspects the exact annotated candidate tag, pushes only that tag ref, dispatches
publication with a unique correlation ID, follows only the correlated run, runs
the public verifier, and waits for the correlated documentation and identifier
deployments. The tag is annotated but not cryptographically signed. The command
never approves a protected environment. It prints the environment and exact run
URL when an authorized reviewer must use **Review deployments**. Status output
is flushed line by line, so redirecting it to a log file still shows a pending
approval as soon as it appears instead of only after the command exits.

The command is resumable. Rerun the same `publish --plan ... --wait` invocation
after an interruption. It accepts only an exact local-only or immutable remote
tag, resumes one active correlated publication, retries a stopped publication
through the fail-closed workflow, and treats an already public release as
complete only after public verification. If publication became immutable before
its documentation dispatch completed, the same command reuses a healthy
correlated docs run or dispatches a new exact tag-and-digest-bound docs run. It
also dispatches the identifier publisher again with the same released tag,
source commit, and catalog digest; that deployment is idempotent and performs
its live smoke before succeeding. It never moves a tag or overwrites mismatched
public state. Add `--verbose-wait` only when raw job output is useful.

For break-glass manual operation, omitting `--plan-output` from
`verify-candidate` still prints the three low-level tag, push, and dispatch
commands. The reviewed-plan path is the maintained default. The low-level
commands do not check the `registrystack-id` pin; resolve the `verify-candidate`
warning before running them.

The publication workflow runs from protected `main`, while the candidate and
tag remain bound to the release source commit. This separation permits a
release-workflow repair and exact retry without moving the source tag.
Publication:

1. Verifies the tag binding, source ancestry, seven-day candidate validity, and
   candidate attestations.
2. Creates or reconciles the nonpublic draft GitHub Release with the exact
   candidate payloads.
3. Signs `SHA256SUMS` and attests its provenance. Checks the Sigstore bundle
   and SLSA provenance against the release workflow on protected `main` before
   adding all three files to the draft. The provenance bundle is named
   `registry-stack-v<version>-SHA256SUMS.intoto.jsonl` and recorded in the
   repository attestation store.
4. In the read-only installer job, the pinned `cosign` verifies each checksum
   list against the trusted root, issuer and protected workflow identity.
   The job checks each required file against that list before executing
   anything from that release. It installs this release with its own installer.
   Its `rstack` must also confirm the publisher. No exception applies to either
   check. Then it installs the highest stable release below the tag and
   asks its `rstack` for a dry run of the update to this release. `rstack` checks
   signatures from v0.63.0 on. An earlier one compares only checksums.
   v0.63.0 supports new installations only. When the update crosses the v0.63.0
   boundary, require the [specific refusal](#the-check-of-the-previous-rstack-fails).
5. Downloads the bound draft again and checks every name, size and digest
   against the final inventory, including both bundles. Checks `SHA256SUMS`
   and candidate expiry before promoting any image. An absent final tag is
   copied at the candidate digest, an existing exact digest is accepted, and
   a mismatch stops publication.
6. Reconciles the exact version-appropriate client wheels on PyPI and root and
   platform packages on npm. v0.22.0 through v0.26.0 use the historical
   product projects. v0.26.1 and later use only `registry-stack-client` and
   `@registrystack/client-node` plus its three platform implementation packages
   and the Fetch-based `@registrystack/client` package.
   Absent packages use trusted short-lived credentials; existing packages must
   match the candidate bytes.
7. Rechecks the full asset inventory, checksum signature, image digests, and
   completed client registry jobs, then publishes a public, non-prerelease
   GitHub Release.
8. Dispatches the docs workflow with the exact released documentation digest.
   The same workflow rebuilds `/dev/` on every push to protected `main` while
   retaining the latest authenticated docs-bearing release at the canonical
   and versioned routes.
9. Dispatches `registrystack-id` with the exact released tag, source commit,
   and catalog SHA-256, waits for the correlated deployment, and requires the
   complete live catalog smoke. The publisher verifies the tag target and main
   ancestry, requires its reviewed committed bundle to match that source and
   digest, retains older identifiers and digest-addressed artifacts, and deploys
   only after its deterministic checks pass. It never imports unreviewed source
   during deployment.

The candidate attestations bind the payload build, while the signed checksum
chain and checksum provenance authenticate the public inventory and its
publication execution. Consumers verify each payload against `SHA256SUMS`
after authenticating that file; the checksum statement is not direct build
provenance for each binary. The public
verifier requires the provenance asset from v0.27.1 and verifies it whenever it
is present. Pre-v0.19 release finalizers remain only in their immutable
historical release tags.

`publish --wait` runs the minimum public verifier automatically. It can also be
rerun independently from a checkout whose `origin` is the Registry Stack
repository:

```sh
release/scripts/registry-release verify-public --tag v<version>
```

It verifies the annotated tag target, latest published non-prerelease state,
every downloadable asset against GitHub's digest metadata, the exact
`SHA256SUMS` closure, its protected-main Sigstore identity and provenance, the
release-body manifest binding, every final OCI digest, and one maintained binary version
smoke. For v0.22.0 and later, the publication workflow also verifies the npm
SHA-512 integrity and PyPI SHA-256 digest of every version-appropriate client
package before docs promotion. The verifier selects the historical individual
projects through v0.26.0 and only the unified projects from v0.26.1. It is
read-only and can be rerun independently.

For read-only incident classification, or when the original reviewed plan is
unavailable, inspect an interrupted publication after the annotated tag exists:

```sh
release/scripts/registry-release verify-recovery --tag v<version>
```

This command is read-only. For an absent release or a bound draft, it verifies
that the local annotated tag exactly matches `origin`, revalidates the original
candidate and its lifetime, and checks the draft's candidate binding. It then
prints the exact protected-main `release.yml` retry command. The workflow owns
the fail-closed reconciliation of draft assets, OCI digests, npm packages, and
PyPI wheels immediately before each write. If the release is already
published, the command runs `verify-public`, reports the release complete, and
does not recommend a retry. It never approves environments or dispatches a
workflow, and it adds no release gate.

### Open the next development version

Once `verify-public` passes, open one PR against protected `main` that bumps
`workspace.package.version` in `Cargo.toml` to the next planned version,
refreshes `Cargo.lock`, and moves any other version surface the protected
checks hold equal to it. Until it merges, source on `main` still claims the
released number: its crates carry the released version, and a development
build reports `<version>-dev`, which SemVer orders before the release it
follows. Do not wait for the next release PR to make this change.
The release manifest, notes, changelogs, and documentation archive stay with
that release PR.

The surfaces to move are the ones `registry-release prepare` holds equal to
the workspace version in its `workspace-versions`, `client-package-versions`,
`excluded-fuzz-locks`, and `openapi-versions` checks: path dependencies and
`Cargo.lock`, the native client packages and generated loaders, the lockfiles
in `FUZZ_LOCK_RELEASE_SURFACE_PATHS`, and the committed OpenAPI documents.
From the planned v0.64.0 transition, update the package versions in
`crates/registry-flow/Cargo.toml` and `crates/registry-flow-host/Cargo.toml`
and refresh `crates/registry-flow/Cargo.lock` with the same path versions.
The Rust tests also hold two committed report examples to a development build's
`<version>-dev`:
`products/breg/examples/formats/ctl-report.json` and
`products/casework/examples/formats/reports/check-report.json`; move their
`version` member in the same PR.
The upgrade promise moves to the release just published once `main` both
names the next minor version and records that release as published. Naming a
patch version of the same minor line leaves the floor where it is. The PR that
completes the two moves it: this one when the publication record below has
already merged or rides with it, and the publication record's PR when this bump
merges first. A floor that already names that release, because the forward
state path started there, needs no move. That PR sets `FORWARD_PATH_FLOOR` in
`release/scripts/rehearse-upgrade.py` to that release, moves the tags
`release/scripts/test_rehearse_upgrade.py` asserts on either side of it, and
restates the floor where this file's rehearsal section and
`docs/site/src/content/docs/reference/api-stability.mdx` name the earliest
release the rehearsal covers. `check_floor_is_current` in the same script refuses a
floor older than the newest release manifest recorded as `status: released`
below the workspace version's minor line, so the release tooling tests fail on
the PR that leaves the floor behind, and the rehearsal refuses to run with one. A
manifest whose release was abandoned never gains that status, so a fix-forward
release keeps the floor at the last published release.
The release is closed only once this PR and the
documentation promotion below have merged. The one exception is a next
release already in preparation when `verify-public` passes: its release PR
then carries the bump.

### Promote the published documentation

Once `verify-public` passes, record the release as published in one PR against
protected `main`, on its own or with the next development version. Publication
serves the release's documentation at `/` from its release asset, but the
`released` selector in `docs/site/src/data/docsets.yaml` still names the
previous release, because preparation never moves it. That selector is the
release the `/dev/` banner sends readers to as supported guidance, and the
docset rebuilt archives mark indexable.

1. Resolve the commit the tag dereferences to:

   ```sh
   git ls-remote origin "refs/tags/v<version>^{}"
   ```

2. In `release/manifests/registry-stack-<release-id>.yaml`, add
   `source_ref: <commit>` before `source_tag` and `status: released` after it.
   When the next development version has already merged, this is the change
   that moves the upgrade promise, as "Open the next development version"
   describes.
3. In `docs/site/src/data/docsets.yaml`, set `released: v<version>`. In the
   `v<version>` docset, set `availability: released`, begin the description with
   `Released Registry Stack v<version> <release-id>` and drop `candidate`, and
   set every product `ref` to the same commit, except a product the manifest
   lists under `external`, which keeps its own pinned ref. Leave the archive
   lock and every other docset unchanged.
4. In `deploy/helm/registry-stack/Chart.yaml`, set `appVersion` to
   `"<version>"`. In `deploy/examples/local-breg/values.json`, set the BReg
   image `digest` to the published `v<version>` image's digest:

   ```sh
   docker buildx imagetools inspect "ghcr.io/registrystack/breg:v<version>"
   ```

   The release tooling tests refuse a chart `appVersion` that differs from
   the newest released manifest.
5. From `docs/site`, run `npm test`, `npm run check:docset`, and
   `npm run check:release-manifests`. Then, from the repository root, check the
   selector against the live release list:

   ```sh
   gh api --paginate --slurp "repos/registrystack/registry-stack/releases?per_page=100" \
     | jq 'add' > published-releases.json
   release/scripts/registry-release validate-docsets \
     --published-releases published-releases.json
   ```

The docs test and `validate-docsets` allow one prepared candidate ahead of the
selector. If this step is skipped, the next release preparation fails `npm test`
and `validate-docsets`, and the Pages deployment fails once a published release
other than that newest candidate is newer than the selector, until every
published release before it is promoted.

## Failure handling

| Failure state | Response |
| --- | --- |
| Validation failure before a candidate is sealed | Fix the source or metadata, then request a candidate from protected `main` |
| Candidate infrastructure failure before sealing | Rerun the candidate workflow |
| Candidate byte, recipe, scan, or advisory decision changes | Build and verify a new candidate |
| Candidate expires before the tag is pushed | Request and verify a new candidate |
| `publish` refuses because `registrystack-id` `main` does not pin the release source, or the pin cannot be read | The tag has not been pushed. Merge the reviewed `registrystack-id` synchronization pull request for the exact release source commit and identifier catalog digest, or restore read access to the pin, then rerun `registry-release publish --plan <candidate-plan.json> --wait` |
| Bound draft or publication step fails while the candidate remains valid | Fix the workflow on protected `main` if needed, then rerun `registry-release publish --plan <candidate-plan.json> --wait` |
| `check-previous-rstack` fails, or `stage-draft` with "The draft notes lack the announced reason" | Read the title of the error. [The check of the previous rstack fails](#the-check-of-the-previous-rstack-fails) says what to do for each one |
| Documentation dispatch or deployment fails after publication | Rerun `registry-release publish --plan <candidate-plan.json> --wait`; it verifies the immutable release and safely dispatches a new exact docs request when no healthy correlated run remains |
| Identifier dispatch, deployment, or live smoke fails after publication | The identifier catalog is published by the same bound `release.yml` run as the images and tag, not by a separate closeout dispatch. Recover that run directly with `gh run rerun <run> --failed`, then rerun `registry-release publish --plan <candidate-plan.json> --wait` to verify; it reports the bound run's exact conclusion and refuses to report completion while it is failed. If the publisher bundle does not match, merge the reviewed synchronization for that exact released source before retrying. If it reports conflicting immutable bytes, stop and fix forward with a new release |
| One final image tag already has the expected digest | Retry; publication accepts and re-verifies the exact digest |
| npm or PyPI already has every expected client byte | Retry; publication accepts and re-verifies the exact registry state |
| npm or PyPI has only an exact subset of the client packages | Retry; publication uploads only the absent exact packages |
| npm or PyPI publication fails while the GitHub Release is still a draft | Fix the protected workflow if needed, then retry the same exact candidate and tag; the draft remains nonpublic |
| An npm or PyPI package version has different bytes | Stop and patch forward with a new version |
| A final image tag has a different digest, or a published asset differs | Stop and patch forward with a new version |
| Repeatability, canary, Scorecard, telemetry, hosted, or announcement failure | Record follow-up work; do not change the public release result |

Never move a pushed tag, replace a published release asset, or overwrite a
mismatched final image tag. Exact partial state is retryable; incompatible
immutable state requires a new version.

### The check of the previous rstack fails

**Unexpected update result.** When the latest stable release is older
than v0.63.0 and the candidate is v0.63.0 or later, the old launcher must
refuse the dry run with exit 3 and the exact unknown-field diagnostic for
`oldest_release_to_update_from`. Check that field in the signed component
manifest and compare the launcher output with `check-previous-rstack.sh`.
Acceptance, another refusal or a stopped installer blocks publication.
A publisher exception cannot replace this proof.

The job reports `new-installation` even if an unpublished v0.63.0 draft
made v0.63.1 the first release across the boundary. On the same side of
the boundary, expect the previous launcher to accept the update.

The job `check-previous-rstack` runs after signing and before public image
promotion, npm, PyPI and the release page. It asks the new `rstack` first,
and then the previous one. A failure leaves the signed draft in place.
No input, variable or label skips this check. Never publish the draft by hand.

**Unexpected verifier checksum.** Stop and find out why the `cosign` download
changed. Do not change the checksum to make the job pass.

**`rstack vB cannot install vB`.** The verifier refused the candidate or
the new release refused its own files. No reason in the release manifest
helps. The cause is above the error.

- `cosign` cannot confirm the candidate signature. Neither installer ran.
  Check the handed-over checksum file, bundle, issuer, signing workflow and
  trust root before retrying. Never run the candidate to diagnose this failure.
- A file is missing, empty or does not match the list: the run handed over wrong
  files. Fix the workflow on protected `main` if needed, then run
  `registry-release publish` again. It signs again.
- `rstack` cannot confirm the publisher: compare the trust root in
  `crates/registry-rstack/sigstore/` with the published one. If Sigstore signs
  with a key that this release does not know, renew the trust root as the README
  there describes and publish a new version. The trust root is part of the built
  program, so a new run does not help.
- The candidate was built before this job existed: its `rstack` does not check the
  publisher, so it cannot pass. Build a new candidate. If the tag is already
  pushed, publish a new version.
- Anything else: find the cause and publish a new version.

**`The check did not run`.** GitHub did not answer three times in a row, so nobody
asked the previous `rstack`. This says nothing about the release. The check needs
no Sigstore service, because it uses the trust root in
`crates/registry-rstack/sigstore/`. When GitHub answers again, start the failed
job and the jobs after it, and then follow the run:

```sh
gh run rerun <run> --failed
release/scripts/registry-release publish --plan <candidate-plan.json> --wait
```

Keep this order. The first command builds, signs and uploads nothing again.
Without it, the second one starts a new run, and that run signs again. The files
of a run are kept for two days. After that, start a new run.

**`The previous release cannot be used`.** The job did not start the previous
release. Confirm that the expected stable predecessor is available.

- `cosign` does not confirm the signature, or a file does not match the list. This
  has two possible causes. Run
  `release/scripts/registry-release verify-public --tag v<previous-version>`:
  - It refuses the signature or a checksum: a published file changed. Stop and
    follow `SECURITY.md`.
  - It accepts: the trust root in the repository is too old for this signature.
    Renew it on protected `main` as the README in
    `crates/registry-rstack/sigstore/` describes. Then run
    `registry-release publish` again. The new run reads the renewed file.

**`rstack vA refuses vB`** or **`The installer of vA stops`.** People with the
previous release cannot update to this one. In the second case the previous release
does not even install itself. Another try gives the same answer. The words of the
previous release are above the error.

1. Find out why. If nobody planned it, stop. When the fault is in the release
   workflow, fix it on protected `main` and run `registry-release publish` again.
   When it is in this release, publish a new version. When it is in the previous
   release, this release can be the repair: go on with step 2. Do not announce a
   refusal that you cannot explain.
2. If the refusal is right and you cannot avoid it, add `publisher_check_break`
   with the reason to the release manifest on protected `main`, as
   [Announce a release that the previous rstack refuses](#announce-a-release-that-the-previous-rstack-refuses)
   describes. If the job says that the announced reason does not excuse the
   refusal, this way is closed, because the publisher check is not the cause. If
   the previous `rstack` installs but always fails for another cause, a new version
   does not help, because it stops at the same place. Only a reviewed change of
   `release/scripts/check-previous-rstack.sh` on protected `main` does. Then run
   `registry-release publish` again.
3. Before you start the run, add the same reason to the notes of the draft, and say
   there that people install this release with its own installer. Keep the last
   line, a hidden comment that binds the draft to the candidate:

   ```sh
   gh release view v<version> --json body --jq .body > notes.md
   # Add the reason to notes.md.
   gh release edit v<version> --notes-file notes.md
   ```

4. Run `registry-release publish --plan <candidate-plan.json> --wait`. It starts a
   new run, which reads the manifest from protected `main`. "Re-run failed jobs"
   is not enough, because it reads the old one.

The candidate is valid for seven days. If the review and the merge on `main` take
longer, publish a new version.

**`The draft notes lack the announced reason`.** The job `stage-draft` stops here,
before this run signs or publishes anything. Add the reason to the notes of the
draft as in step 3, then run `gh run rerun <run> --failed`.

## Asynchronous controls

The following controls stay outside ordinary Beta publication unless the
release changes or explicitly claims their surface:

- Scheduled release canary and clean repeatability proof.
- OpenSSF Scorecard, CodeQL, dependency, and image monitoring.
- Extended provenance or historical archive review.
- Hosted, external conformance, and 1.0-readiness exercises.
- Storage telemetry, retrospective, and announcement work.

Add one of these controls to the release clock only for a named threat or user
claim. Record the invariant, owner, duration, and removal condition.

Candidate promotion validity is seven days. The final candidate artifact and
private candidate images are retained for eight days, leaving one day of
cleanup margin without adding an operator step. Cleanup cannot target public
package names.
