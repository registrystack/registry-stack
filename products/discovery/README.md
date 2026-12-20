# Registry Discovery

Registry Discovery is a curated, read-only index of public service and dataset
descriptions. It helps an application find providers. It does not establish
provider trust, authorize a caller, proxy a native request, issue a credential,
or carry credentials.

## Origin profiles

`origins.yaml` approves each origin under one of three explicit profiles:

- `registry-discovery-v1`: closed JSON-LD profile for Evidence services. The
  public profile resources are in `profile/`; standards alignment, security
  traceability, and the Definition of Done contract are in `contracts/`.
- `dcat-jsonld`: public DCAT 3 JSON-LD from Manifest or another publisher.
  Use inline contexts or full IRIs. Link services by IRI from exactly one
  `dcat:Catalog` in the default graph using `dcat:service`. Each service needs
  a `dct:title`. Supply at most one `dct:publisher` per catalog or service
  and at most one IRI each for `dcat:endpointURL` and
  `dcat:endpointDescription` per service. Discovery reads the graph offline,
  preserves optional descriptions and language tags, keeps empty origins visible
  on `GET /v1/participants`, and never invents a `participantId`. To index
  public operations for a DCAT data service, approve the exact OpenAPI contract
  URL in the origin's `contracts` list. With a URL alone, each build reads
  the current document. To use reviewed bytes, set `contractFile` beside
  `url` to a project-relative file. Check the package before activation.
  The [Evidence example](examples/evidence-dcat/) shows the two public files
  and how an independent reader finds the signed operation.
- `dsp-2025-1`: unauthenticated public Eclipse Dataspace Protocol (DSP) 2025-1
  catalog consumer. Set `catalogUrl` to the connector root, including any
  deployment prefix. The `dsp` block names the advertised `path` and optional
  `serviceId`. Discovery reads `<root>/.well-known/dspace-version`,
  requests catalogs from `POST <base>/catalog/request`, follows RFC 8288 `Link`
  `rel="next"` headers on the same origin and protocol base path using `POST`
  with `CatalogRequestMessage` (tolerating `rel="previous"` and refusing loops,
  conflicting links, or more than 64 pages), validates responses offline against
  pinned Draft 2019-09 schemas and pinned JSON-LD 1.1 contexts under
  `dsp/2025-1-err2/`, indexes connector `dsp-connector` services and
  `dspDatasets` metadata, and never persists ODRL offers, policies, or
  continuation URLs. Only top-level services and datasets on each page are
  indexed. Changes to offer IDs can change the response digest. Use
  `discoveryctl dsp-dataset` to fetch and verify one dataset from
  `GET <base>/catalog/datasets/{id}`. Multi-page `POST`
  continuation is verified against local fixtures; interoperability against a
  single-page third-party DSP 2025-1 connector is verified separately.

Use a DSP origin for connectors. A DCAT service declaring the DSP profile
(`https://w3id.org/dspace/2025/1`) cannot be indexed as an ordinary API.

Upgrade every runtime and index reader before deploying a package built with
`dcat-jsonld` or `dsp-2025-1` origins. Older readers refuse the updated index
schema. Retain only still-approved rollback packages. Keep their digest pins
under separate deployment control.

## Public HTTP surface

- `GET /v1/services` and `POST /v1/evidence-types/resolve` remain specific to
  Evidence and unchanged.
- `GET /v1/catalog` searches Evidence (`evidence`), ordinary DCAT 3
  (`data-service`), and DSP 2025-1 connector (`dsp-connector`) records. Filter
  by `recordId`, `serviceId`, `serviceKind`, `conformsTo`, `originId`, or
  `participantId`. An absent `participantId` never matches a `participantId`
  filter.
- `GET /v1/participants` lists one row per `dcat` and `dsp` origin (including
  origins with zero services), keeping identical publisher claims from distinct
  origins separate. Evidence contributes no rows.
- `GET /v1/operations?recordId=...` lists public operations extracted from an
  approved OpenAPI source for one `data-service` record, along with
  `contractUrl` and `openapiDigest`. `operationId` is optional. Listing an
  operation grants no access.
- `GET /v1/catalog.jsonld` exports matching records as a DCAT 3 JSON-LD 1.1
  dataset using `dcat:CatalogRecord` entries in the default graph and one named
  graph per record. Named graphs preserve original service and dataset IRIs
  while isolating claims from distinct origins. DSP dataset named graphs carry
  distributions and their referenced connector `dcat:DataService` nodes, with
  zero ODRL offers or policies. This export claims no DCAT-AP or BRegDCAT-AP
  conformance and implements no Dataspace Protocol negotiation or transfer.
  Read it with an RDF dataset reader. To populate another Discovery index,
  configure the original sources. The export has no default-graph
  `dcat:service` links for the `dcat-jsonld` reader.

`catalogRevision` covers Evidence services, data services, DSP connectors, DSP
datasets, origin publisher and participant claims, and approved operation sets
(including `contractUrl` and `openapiDigest`). It excludes
`originContentDigest`, `originFetchedAt`, and `builtAt`. Evidence-only indexes
keep their exact v1 `catalogRevision`.

## Publish, refresh, withdraw, and rollback

1. Author `origins.yaml` (and optional `mappings/*.yaml` and local
   `contractFile` OpenAPI JSON documents), then run offline verification:
   `discoveryctl check <project-dir> --runtime-config <runtime.yaml>`.
2. Build a new immutable package directory (never overwrite an existing one):
   `discoveryctl package <project-dir> --output <new-package-dir>`.
   Any fetch, schema, contract, pagination, or bound failure leaves the previous
   package untouched.
3. Update `package.root` and `package.expectedDigest` in `runtime.yaml`. Confirm
   the package is mounted and contains `SHA256SUMS`. Run
   `discoveryctl check --runtime-config <runtime.yaml> --environment` with
   the deployment's variables. The check skips package verification if the
   directory is absent or the package settings are unresolved placeholders.
   Restart `discovery`. Startup verifies `SHA256SUMS`, the optional digest pin,
   posture rules, and that the unfiltered full catalogue fits
   `limits.maximumResultRecords` and `limits.maximumResponseBytes` before
   binding the listener. From 0.60 this also applies to Evidence-only upgrades.
   Keep the current deployment running until the candidate passes. The maximum
   is 10,000 records and 16 MiB per response. Above either ceiling, reduce the
   catalogue and rebuild. The JSON-LD export also counts DSP datasets.
4. On withdrawal, retire every deployment and rollback pin containing the
   listing. Disable the origin with `enabled: false`, rebuild, pin and restart
   every replica immediately. Take affected replicas offline until a verified
   replacement is ready. Check the listing is gone and clear any cached copies.
   The provider revokes access separately.
5. Roll back only to a package still approved for all its contents. Set
   `package.expectedDigest` from the current deployment approvals, verify the
   selected `package.root` as in step 3, then restart. Never restore an archived
   pin alongside its package. Discovery checks integrity but cannot detect
   that an operator restored both withdrawn bytes and their old pin.

## Clients, profiles, and development

The profile uses a deliberately selected DCAT 3 / DCAT-AP 3.0.1 / BRegDCAT-AP
alignment subset. It claims neither full DCAT-AP nor BRegDCAT-AP conformance.
The pinned versions and terms are in `contracts/standards-profile.yaml`.

The Evidence selection SDK is available in Rust as `registry-discovery-client`,
and in Node.js and Python as the `discovery` namespace of the maintained
Registry Stack client packages. All three perform the same bounded,
product-specific search and ambiguity-safe selection. Evidence selections
retain the complete resolved AND-list and mapping provenance. Persisted
selections can be revalidated before local trust accepts them and their
advertised base URL is handed to the native Evidence client. A selection
remains inert public metadata, not a trust decision or native request.

The published `registry-discovery-v1alpha1` resources validate historical
Evidence and Relay descriptions offline. The live v1 profile covers Evidence.
When upgrading an alpha deployment, republish Evidence catalogs, update the
origins and mapping files, remove any Relay origins, and build a fresh package.
Point the v1 runtime configuration at that package and update any
`package.expectedDigest` pin before starting the runtime.

Use the SDK version selected by the recommended Stack distribution. For v0.49.0
and later, install the Node.js package as `@registrystack/client-node@<version>`.
The unified Python package is `registry-stack-client==<version>` from v0.26.1.
Discovery and `discoveryctl` can also ship together under an independent
`discovery/vX.Y.Z` release. A newer compatible Discovery patch does not require
republishing the SDK; use a combination named in the distribution or release
notes. The Python distribution imports as `registry_client`.

Run `scripts/check-contracts.sh` to validate the resources and their
traceability. The normal operator flow, owned by `discoveryctl`, is offline
`check`, one explicit `package`, deployment of the immutable package directory,
then restart. The runtime verifies `SHA256SUMS` and an optional
`package.expectedDigest` pin before consuming the exact packaged index bytes.
Discovery keeps no activation ledger and has no package activation step, so
`discoveryctl` has no `status` subcommand. Validate the runtime file and its
configured package offline with `discoveryctl check --runtime-config <FILE>`,
and query `/ready` on the running `discovery` process to confirm that it loaded
the index and is serving with its declared posture (`/ready` reports readiness
and posture, not a package digest or activation history).

`discoveryctl api` has no local `--client` credential adapter. Discovery's
endpoint is public, so the product resolver directs operators to an anonymous
saved connection, meaning the connection supplies no automatic credential. The
shared CLI also permits one explicit `Authorization` header on that raw
request, or lets an operator deliberately select an explicit or saved
authenticated connection. Such a credential is operator-supplied transport state:
it is never derived from catalog metadata, creates no Discovery authority, and
does not make Discovery a native-provider proxy. Endpoint and request handling
follow the shared
[`registry-cli-api` security boundary](../../crates/registry-cli-api/README.md#security-boundary).

## Start a development run

Install the product with `rstack install` or set the binary overrides for a
source build. See
[Build from source](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#build-from-source)
for the override names.

```sh
discoveryctl init ./discovery
rstack dev start ./discovery
```

Copy the run ID and loopback URL from the report. Read the local index with
curl. Set `RUN` and `ORIGIN` to those reported values before running the
commands.

```sh
curl --fail "$ORIGIN/v1/services"
rstack dev stop "$RUN"
```

## Install a deployment you operate

For a published Discovery unit release, download its
`discovery-vX.Y.Z-install.sh` from the `discovery/vX.Y.Z` GitHub Release,
authenticate its checksum chain as explained in
[release verification](../../release/VERIFY.md), then run it. The installer
installs both `discovery` and `discoveryctl` on Linux amd64. Set
`DISCOVERY_INSTALL_DIR` to choose the destination and `DISCOVERY_ASSET_DIR` to
use already verified offline assets. It requires an explicit version or the
version embedded in a release installer, because GitHub's latest release names
the recommended Stack distribution.

The client accepts additive HTTP response members while rejecting duplicate
members, invalid known values, and unsupported service kinds. Persisted
selections, provider descriptions, and server configuration remain strict.

## HTTP problems

Discovery uses the
[shared problem contract](https://docs.registrystack.org/reference/errors/),
including fixed safe `detail`, `family.reason` `code`, and a `traceId` matching
`traceparent`. Existing problem type URIs remain stable. An indeterminate 503
has no synthetic Retry-After interval.
