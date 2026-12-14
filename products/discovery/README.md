# Registry Discovery

Registry Discovery is a curated, read-only index of public service
descriptions. It helps an application find providers. It does not
establish provider trust, authorize a caller, proxy a native request, issue a
credential, or carry credentials.

The Evidence provider representation is the closed `registry-discovery-v1`
JSON-LD profile. The public profile resources
are in `profile/`; standards alignment, security traceability, and the
Definition of Done contract are in `contracts/`.

You can also approve a public Registry Manifest `catalog.json` in
`origins.yaml` with `profile: registry-manifest-catalog/v1`. Discovery indexes
the publisher's participant claim even if it lists no data services.
[Add a Manifest catalogue](../../docs/site/src/content/docs/configure/discovery.mdx#add-a-manifest-catalogue)
describes the publication and the package update.

Upgrade every runtime and index reader before you deploy a package with
Manifest origin claims or operations. Older readers can refuse the added fields.
Keep the previous whole package and digest pin for rollback.

Use `GET /v1/participants` to find one row per Manifest origin. Filter
participants and both catalogue routes by `originId` or `participantId`.
The publisher's participant ID may default to its catalogue base URL.
Identical claims stay separate. Evidence contributes no participant rows.

Choose a service from `GET /v1/catalog`, then pass its `recordId` to
`GET /v1/operations`. [Publish selected operations](../manifest/README.md#publish-selected-operations)
shows how to advertise two Adapter lookups. Discovery neither contacts the
provider nor checks the caller's access. Review the publication and the
advertised operation against your own approved connection before use.

An external connector can read the service descriptions as DCAT 3 JSON-LD at
`GET /v1/catalog.jsonld`. This export implements no Dataspace Protocol
operations and includes no offers or grants. It omits operation descriptions
and participants without services. Its use of DCAT terms makes
no claim of DCAT-AP conformance. Use each catalogue record's
`dct:identifier` to correlate records across exports. The blank node
references in `foaf:primaryTopic` apply only within one export.

The existing `GET /v1/services`
and `POST /v1/evidence-types/resolve` operations remain specific to Evidence.

`catalogRevision` covers service descriptions, participant claims and
selected operations including their OpenAPI file digests. It excludes
`originContentDigest`, `originFetchedAt` and `builtAt`. Rebuilding
identical semantic inputs keeps record identities, semantic fields, and
revisions; fetch and build timestamps may change, and index bytes are not
promised identical across builds.

The profile uses a deliberately selected DCAT 3 / DCAT-AP 3.0.1 / BRegDCAT-AP
alignment subset. It claims neither full DCAT-AP nor BRegDCAT-AP conformance.
The pinned versions and terms are in `contracts/standards-profile.yaml`.

The Evidence selection SDK is available in Rust as `registry-discovery-client`, and
in Node.js and Python as the `discovery` namespace of the maintained Registry
Stack client packages. All three perform the same bounded, product-specific
search and ambiguity-safe selection. Evidence selections retain the complete
resolved AND-list and mapping provenance. Persisted selections can be revalidated
before local trust accepts them and their advertised base URL is handed to the
native Evidence client. A selection remains inert public metadata, not a trust
decision or native request.

The published `registry-discovery-v1alpha1` resources validate historical
Evidence and Relay descriptions offline. The live v1 profile covers Evidence.
When upgrading an alpha deployment, republish Evidence catalogs, update the
origins and mapping files, remove any Relay origins, and build a fresh package.
Point the v1 runtime configuration at that package and update any
`package.expectedDigest` pin before starting the runtime.

Use the SDK version selected by the recommended Stack distribution. For v0.49.0
and later, install the Node.js package as `@registrystack/client-node@<version>`.
The unified Python package is `registry-stack-client==<version>` from v0.26.1.
Discovery and discoveryctl can also ship together under an independent
`discovery/vX.Y.Z` release. A newer compatible Discovery patch does not require
republishing the SDK; use a combination named in the distribution or release notes. The Python distribution imports as `registry_client`.

Run `scripts/check-contracts.sh` to validate the resources and their
traceability. The normal operator flow, owned by `discoveryctl`, is offline
`check`, one explicit `package`, deployment of the immutable package directory,
then restart. The runtime verifies `SHA256SUMS` and an optional
`package.expectedDigest` pin before consuming the exact packaged index bytes.

`discoveryctl api` has no local `--client` credential adapter. Discovery's
endpoint is public, so the product resolver directs operators to an anonymous
saved connection, meaning the connection supplies no automatic credential.
The shared CLI also permits one explicit `Authorization` header on that raw
request, or lets an operator deliberately select an explicit or saved
authenticated connection. Such a credential is operator-supplied transport
state: it is never derived from catalog metadata, creates no Discovery
authority, and does not make Discovery a native-provider proxy. Endpoint and
request handling follow the shared
[`registry-cli-api` security boundary](../../crates/registry-cli-api/README.md#security-boundary).

## Start a development run

Install the product with `rstack install` or set the binary overrides for a source build.
See [Build from source](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#build-from-source) for the override names.

```sh
discoveryctl init ./discovery
rstack dev start ./discovery
```

Copy the run ID and loopback URL from the report. Read the local index with curl.
Set `RUN` and `ORIGIN` to those reported values before running the commands.

```sh
curl --fail "$ORIGIN/v1/services"
rstack dev stop "$RUN"
```

## Install a deployment you operate

For a published Discovery unit release, download its `discovery-vX.Y.Z-install.sh`
from the `discovery/vX.Y.Z` GitHub Release, authenticate its checksum chain as
explained in [release verification](../../release/VERIFY.md), then run it. The
installer installs both `discovery` and `discoveryctl` on Linux amd64. Set
`DISCOVERY_INSTALL_DIR` to choose the destination and `DISCOVERY_ASSET_DIR` to
use already verified offline assets. It requires an explicit version or the
version embedded in a release installer, because GitHub's latest release names
the recommended Stack distribution.

The client accepts additive HTTP response members while rejecting duplicate
members, invalid known values, and unsupported service kinds. Persisted
selections, provider descriptions, and server configuration remain strict.

## HTTP problems

Discovery uses the [shared problem contract](https://docs.registrystack.org/reference/errors/),
including fixed safe `detail`, `family.reason` `code`, and a `traceId` matching
`traceparent`. Existing problem type URIs remain stable. An indeterminate
503 has no synthetic Retry-After interval.
