# Registry Manifest

> **Experimental:** This codebase is under active development. Its APIs are evolving quickly and may be unstable.

Release label: pre-1.0 technical release for evaluation and integration pilots.

Registry Manifest is the commons contract and schema kernel for registry
metadata. It is a portable set of Rust crates for modeling, validating, and
rendering standards-facing registry metadata without running a service.

It owns metadata manifests, compiled metadata models, validation, vocabulary prefix expansion, and pure renderers for catalog JSON, DCAT JSON-LD, BRegDCAT-AP JSON-LD, CPSV-AP JSON-LD, SHACL, JSON Schema Draft 2020-12, form JSON Schema, OGC API Records item collections, policy documents, evidence-offering metadata, and embedded SKOS-shaped codelist metadata.

Metadata files open with `apiVersion: id.registrystack.org/formats/manifest/metadata/v1` and `kind: ManifestMetadata`.
Profile descriptors open with `apiVersion: id.registrystack.org/formats/manifest/profile/v1` and `kind: ManifestProfile`.
Authored members use camelCase, including `baseUrl`, `conformsTo`, and `supportedInputArtifacts`.

## Monorepo layout

- [`crates/registry-manifest-core`](../../crates/registry-manifest-core/README.md):
  manifest contracts, validation, compilation, and renderers.
- [`crates/registry-manifest-cli`](../../crates/registry-manifest-cli/README.md):
  command-line validation, rendering, static publication, and profile fixture validation.
- `profiles/`: non-normative profile descriptors and metadata fixtures.
- `examples/`: runnable static publication examples and notes.
- `docs/`: repository-level design and release notes.

The checked-in profiles are examples until reviewed against official OpenCRVS, OpenSPP, OpenIMIS, SP DCI, or maintainer-provided artifacts.

## Commands

Run these commands from `products/manifest` in the Registry Stack monorepo.
Cargo discovers the root workspace from this directory. Root CI runs the same
Manifest tests and profile-fixture validation as part of the workspace gate.

Format:

```sh
cargo fmt --all -- --check
```

Lint:

```sh
cargo clippy --workspace --all-targets -- -D warnings
```

Unit and golden renderer tests:

```sh
cargo test --locked -p registry-manifest-core
```

CLI tests:

```sh
cargo test --locked -p registry-manifest-cli
```

Validate profile descriptors and fixtures:

```sh
cargo run --locked -p registry-manifest-cli -- validate-profiles profiles
```

Validate a metadata manifest:

```sh
cargo run --locked -p registry-manifest-cli -- validate profiles/example-civil-registration/fixtures/metadata.yaml
```

`validate` and `validate-profiles` are the offline checks for the metadata
manifest and the profile descriptor: they print every finding with its code,
location, and fix, accept `--format json`, and exit 0, 1 (refused), 2 (usage),
or 3 (unreadable). `schemas/metadata.schema.json` and
`schemas/profile.schema.json` are generated from the reader types for editors;
regenerate them with:

```sh
cargo run -p registry-manifest-cli --features schema --example manifest-schema -- --output products/manifest/schemas
```

Render one artifact:

```sh
cargo run --locked -p registry-manifest-cli -- render profiles/example-civil-registration/fixtures/metadata.yaml --artifact-format bregdcat-ap
```

Publish a static metadata directory:

```sh
cargo run --locked -p registry-manifest-cli -- publish profiles/example-civil-registration/fixtures/metadata.yaml --output target/metadata/public
```

Workspace build:

```sh
cargo build --workspace --all-targets
```

Optional ITB/SEMIC smoke check for selected DCAT and BRegDCAT-AP artifacts:

```sh
scripts/itb-semic-smoke.sh
ITB_SEMIC_REMOTE=1 scripts/itb-semic-smoke.sh
```

See [ITB/SEMIC validation smoke checks](docs/itb-semic-validation.md) for the
claim boundary and known BRegDCAT-AP warning behavior.

## Publish selected operations

You can show a benefits team which lookups two Registry Adapter services
describe without sending a birth registration or a health record.
The [OpenCRVS](../adapter/examples/opencrvs-consultation/generated/openapi.json)
and [DHIS2](../adapter/examples/dhis2-consultation/generated/openapi.json)
examples describe Adapter's consultation API. They make no claims about the
native systems' APIs or a caller's permissions.

From `products/manifest`, save this example as `metadata.yaml`.

```yaml
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: directory
  baseUrl: https://metadata.example.test
  title: Public services
  publisher:
    name: Registry Directory
dataServices:
  - id: civil
    title: Civil registry
    endpointUrl: https://civil.example.test/govstack/registries
    servesDatasets: [births]
  - id: health
    title: Health registry
    endpointUrl: https://health.example.test/govstack/registries
    servesDatasets: [people]
datasets:
  - id: births
    title: Birth registrations
  - id: people
    title: People
```

Use each local `dataServices` ID to pair one file with the operations you
intend to make public. Repeat `--operation` to select more than one.
Preview the catalogue before you publish it.

```sh
cargo run --locked -p registry-manifest-cli -- render metadata.yaml --artifact-format catalog \
  --openapi civil=../adapter/examples/opencrvs-consultation/generated/openapi.json \
  --operation civil=lookupBirthRegistrations \
  --openapi health=../adapter/examples/dhis2-consultation/generated/openapi.json \
  --operation health=searchPeople
```

Review each service's `operations` in `data_services`. Both examples use
`POST`. Check that each path starts where the service's `endpointUrl` ends.
Check any summary for private details. Manifest reads no remote references
and takes no endpoint from OpenAPI's `servers`.

Use the same files and selection to write the static bundle.

```sh
cargo run --locked -p registry-manifest-cli -- publish metadata.yaml --output target/metadata/consultation \
  --openapi civil=../adapter/examples/opencrvs-consultation/generated/openapi.json \
  --operation civil=lookupBirthRegistrations \
  --openapi health=../adapter/examples/dhis2-consultation/generated/openapi.json \
  --operation health=searchPeople
```

With the installed launcher, replace `cargo run --locked -p registry-manifest-cli --`
with `rstack manifest`. Check the complete `catalog.json` before making it public.
Each `openapi_digest` covers the exact local file, including unselected operations.
Omit both flags to publish the original catalogue without operation metadata.
Check the operation count for each service after every publication. If you omit
the flags, the count drops to zero and the next Discovery rebuild removes
those operations. Save the reviewed arguments with your publication command.
The JSON report lists `id`, `operationCount` and, when present, `openapiDigest`
under `dataServices`.

If Manifest refuses the selection, check these limits.

- Give each selected service an HTTPS endpoint without credentials, query
  or fragment. For local tests, HTTP works on `localhost`, `127.0.0.1` or `[::1]`.
- Use local OpenAPI 3.0.x or 3.1.x JSON files up to 4 MiB each and 16 MiB in total.
  Inline path items and operations. Use distinct paths and unique operation IDs.
- Select up to 256 operations per service. Each ID allows 1 to 128 ASCII letters,
  digits, dots, underscores or hyphens.
- Start each path with `/` and keep it within 2,048 characters. Use unreserved
  characters or a whole segment such as `{recordId}` for each distinct parameter.
- Omit the summary or use up to 512 characters of public text on one line.

[Registry Discovery](../discovery/README.md) accepts a public `catalog.json`
up to 1 MiB. Its DCAT export describes the services without these operations.

## Evidence Offering Metadata

Registry Manifest can publish public metadata that helps a partner find and
connect to a service that answers evidence requests:

- top-level `evaluationProfiles` that bind public profile IDs and `ruleset`
  IDs to public claim IDs and subject ID types, optionally with `evidencePack`
  policy identity metadata;
- top-level `ecosystemBindings` that publish governed evidence binding IDs,
  versions, profiles, and ODRL enforcement metadata for runtime PDP selection;
- evidence offerings whose `access.ruleset` references one of those evaluation
  profile rulesets.

The `access.kind` vocabulary is open. Registry Manifest checks endpoint shape
for one kind, `registry-evidence`, because that kind names a service whose shape
this repository defines. Any other kind is left to the runtime that consumes it.

This metadata is discovery and documentation only. It does not grant runtime
access; the service that answers the offering still enforces its own
authentication, authorization, purpose handling, and audit behavior.

## Boundary

Registry Manifest must stay portable. `registry-manifest-core` must not depend on
Axum, DataFusion, Postgres, auth, audit,
observability, runtime row access, secret handling, `utoipa`, or `clap`.

Another service may publish these artifacts over HTTP and scope them for callers, but those runtime concerns stay outside this repository.
