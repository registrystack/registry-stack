# Registry Manifest

> **Experimental:** This codebase is under active development. Its APIs are evolving quickly and may be unstable.

Release label: pre-1.0 technical release for evaluation and integration pilots.

## Publication and Discovery

Registry Manifest is a publishing toolkit. A developer can validate one
description, preview the public metadata and produce a directory for the
registry owner to review, all offline. Try the
[child support example](examples/README.md#publish-a-service-and-its-verification-api)
with the installed CLI. Applications such as BReg can use the Rust library
directly.

[Registry Discovery](../discovery/README.md) can index the reviewed DCAT 3
file or a catalogue from another publisher. Neither tool requires the other
to be installed. Publishing an endpoint grants no access to it.

Manifest owns metadata manifests, compiled metadata models, validation, vocabulary prefix expansion, and pure renderers for catalog JSON, DCAT JSON-LD, BRegDCAT-AP JSON-LD, CPSV-AP JSON-LD, SHACL, JSON Schema Draft 2020-12, form JSON Schema, OGC API Records item collections, policy documents, evidence-offering metadata, and embedded SKOS-shaped codelist metadata.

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

## Project a public OpenAPI contract and validate DCAT 3

You can show a partner which operations a Registry Adapter service exposes
without publishing internal operations, unreferenced schemas, or private
examples. The
[OpenSPP](../adapter/examples/openspp-consultation/generated/openapi.json),
[OpenCRVS](../adapter/examples/opencrvs-consultation/generated/openapi.json),
and [DHIS2](../adapter/examples/dhis2-consultation/generated/openapi.json)
examples describe Adapter's consultation API. They make no claims about the
native systems' APIs or a caller's permissions.

Project a self-contained public OpenAPI document containing only the operations
you intend to advertise, along with their transitive local `#/components/...`
references and referenced security schemes:

```sh
cargo run --locked -p registry-manifest-cli -- select-openapi \
  ../adapter/examples/openspp-consultation/generated/openapi.json \
  --operation lookupIndividuals > status.openapi.json
```

Pass `--server https://adapter.example.org/govstack/registries` when you want
to override the projected document's `servers` list with an explicit public
endpoint URL. `select-openapi` removes example annotations and refuses external
or unresolved reference pointers. It preserves literal JSON in schema
`const`, `enum` and `default` values, including fields named `example`, `examples`
or `$ref`. Review the entire output before publication. Descriptions, path parameters,
`x-` extensions and source server addresses can contain internal information.
Remove private metadata at the source. Use `--server` to set a public base URL.

Point each `dcat:DataService` in your DCAT 3 catalog (whether rendered from a
Manifest via `render --artifact-format dcat` or authored directly as standalone
DCAT 3 JSON-LD) at that projected OpenAPI document via
`dcat:endpointDescription`, then validate the DCAT catalog offline before
publishing:

```sh
cargo run --locked -p registry-manifest-cli -- render \
  ../adapter/examples/openspp-consultation/manifest.json \
  --artifact-format dcat > dcat.jsonld
cargo run --locked -p registry-manifest-cli -- validate-dcat dcat.jsonld \
  --document-url https://social.example.org/metadata/dcat.jsonld
```

With the installed launcher, replace `cargo run --locked -p registry-manifest-cli --`
with `rstack manifest`. `validate-dcat` checks that JSON-LD contexts are
embedded inline (refusing remote `@context` URLs and `@import`), validates
`@base`, enforces size and quad bounds, and reports the service count, dataset
count, publisher claim, and whether any ODRL policy claims appear.

If `select-openapi` refuses a document, check these limits:

- Use local OpenAPI 3.0.x or 3.1.x JSON files up to 4 MiB with no duplicate
  keys and no external or unresolved `$ref` pointers.
- Inline path items and operations, use distinct paths, and keep `operationId`
  values unique across the document.
- Select 1 to 256 distinct `operationId` values; each ID allows 1 to 128 ASCII
  letters, digits, dots, underscores, or hyphens.
- Start each selected path with `/` within 2,048 characters, using unreserved
  characters or distinct whole `{name}` parameter segments.
- Omit the summary or use 1 to 512 characters of public text on one line.
- Keep `servers` unambiguous without server variables, using HTTPS (or HTTP on
  `localhost`, `127.0.0.1`, or `[::1]` for local tests).

## Prepare X-Road REST registration (experimental)

Use [the X-Road operator guide](docs/reference.md#x-road-8-connector-registration-experimental)
to preview, compare and add a disabled REST service on an existing X-Road 8 subsystem.
The planner reads local DCAT 3 and OpenAPI JSON without a Discovery server or OpenFn.
Only `xroad diff` and `xroad apply` contact the operator's HTTPS admin API.
The portable library, ordinary rendering and static publication stay offline.

Run the OpenSPP example from the monorepo root to try the offline step.

```sh
example=products/adapter/examples/openspp-consultation
mkdir -p target/openspp
registry-manifest render "$example/manifest.json" --artifact-format dcat > target/openspp/dcat.jsonld
registry-manifest xroad plan target/openspp/dcat.jsonld \
  --document-url https://adapter.example.org/dcat.jsonld \
  --service-id https://social.example.org/services/openspp \
  --openapi "$example/generated/status.openapi.json" --operation lookupIndividuals \
  --subsystem DEV:GOV:123:Registry --service-code openspp
```

The preview includes one service registration and one endpoint for
`POST /v1/collections/individuals/lookup`. Use your own approved backend for live work.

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
