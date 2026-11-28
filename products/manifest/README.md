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
