# Validate and render a manifest

Check a `metadata.yaml` file for errors, render single artifacts, project a public OpenAPI contract, check DCAT 3 JSON-LD offline, or publish a static bundle.

The rendered artifacts are service catalogues, catalogue metadata, validation shapes, JSON Schemas, form schemas, and authored policies.

The validator reports every problem at each stage together: first every problem with the
document's shape, then, once the document reads, every manifest rule it breaks.
You do not need to fix one error at a time and re-run.

For profile fixture validation, see [Validate against profile fixtures](./profile-fixtures.md) instead.

## Prerequisites

- Rust 1.95.0 through rustup, the version the checkout's `rust-toolchain.toml` pins.
- A Registry Stack checkout
  (`git clone https://github.com/registrystack/registry-stack.git`). Run every command below
  from its root.

Build the CLI before running commands:

```sh
cargo build --bin registry-manifest
```

Each command below uses `cargo run --bin registry-manifest --` as a prefix. Each release also
publishes the Linux amd64 binary `registry-manifest-<tag>-linux-amd64`, with `<tag>` from the
[latest release](https://github.com/registrystack/registry-stack/releases/latest); installed as
`registry-manifest`, it replaces that prefix.

The fixtures of the five `example-*` profiles serve as ready-made manifest inputs.
Each command below uses
[`products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml`](../profiles/example-civil-registration/fixtures/metadata.yaml)
as the example path.

## Steps

### 1. Validate the manifest

```sh
cargo run --bin registry-manifest -- validate \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml
```

On success, the CLI prints:

```text
metadata manifest valid: products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml
source_manifest_digest: sha256:3867f310494f2817077e8fc44f5c64d424a60ed9caa047d8284ff650f85a4abc
0 errors, 0 warnings in 1 file
```

On a refusal, the CLI prints one sentence and then every finding to standard error, and
exits 1. Each finding names its code, the file, line, and column, the member's JSON
Pointer, and the fix, and never repeats the refused value. For a `baseUrl` with no scheme:

```text
registry-manifest validate refused the manifest.
error[manifest.metadata.invalid-url] metadata.yaml:4:13 /catalog/baseUrl
  URL must start with http:// or https://
  next: Write an absolute URL with the scheme the message names and a host.
1 error, 0 warnings in 1 file
```

Add `--format json` for a machine-readable report. The exit codes are listed in the
[reference](./reference.md#check-exit-codes-and-diagnostics).

Validation checks include:

- `apiVersion` equals `id.registrystack.org/formats/manifest/metadata/v1` and `kind` equals `ManifestMetadata`.
- Catalog `baseUrl` is a valid HTTP URL.
- Entity names match the required identifier pattern.
- A relationship's `cardinality` value is one of `one`, `zero_or_one`, `many`, or
  `zero_or_more`.
- Codelist references resolve to defined codelists.
- Grouped evidence type lists reference known evidence types that prove the owning requirement.
- Public service, authority, channel, form, and data-service references resolve.
- Every distribution names one existing dataset, names a serving data service
  when `accessService` is present, and declares at least one access mechanism.
- ODRL policy terms use recognised action and operator values when declared.
- Evidence offering references are internally consistent.
- Runtime-only keys such as table names, source paths, scopes, and backend bindings are absent.

### 2. Render a single artifact

Use `render` to write one renderer's exact JSON output to stdout.
The `--artifact-format` flag selects the renderer. Report `--format` does not
apply to this artifact stream.

Render the catalog JSON:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format catalog
```

Render base DCAT JSON-LD:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format dcat
```

`dcat`, `bregdcat-ap`, and `cpsv-ap` emit `odrl:hasPolicy` only for datasets that declare a
`policy` block. Omitting `datasets[].policy` never generates a default `odrl:Offer`.
A missing offer leaves the terms unspecified and grants no permission.

Render a Core Public Service Vocabulary Application Profile (CPSV-AP) service catalogue:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml \
  --artifact-format cpsv-ap
```

To render the BRegDCAT-AP profile variant with `--artifact-format dcat`, pass
`--profile bregdcat-ap`. The shorthand `--artifact-format bregdcat-ap` renders the same output:

Render BRegDCAT-AP JSON-LD:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format bregdcat-ap
```

For optional public ITB/SEMIC validator smoke checks against rendered DCAT and
BRegDCAT-AP artifacts, see
[ITB/SEMIC validation smoke checks](itb-semic-validation.md).

Render SHACL (Shapes Constraint Language) node shapes:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format shacl
```

Render a JSON Schema Draft 2020-12 for a specific dataset and entity.
The civil-registration fixture has dataset `vital-events` with entities `person` and
`vital_event`. Substitute accordingly for your manifest:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format json-schema \
  --dataset vital-events \
  --entity person
```

Render a form JSON Schema Draft 2020-12 document:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml \
  --artifact-format form-json-schema \
  --form child-support-review-form
```

Render OGC API Records item bodies:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format ogc-records
```

Render the ODRL (Open Digital Rights Language) policy collection:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format policies
```

Registry Manifest never fabricates default `odrl:Offer` or `odrl:use` terms when
`datasets[].policy` is omitted. When no dataset declares `policy` (including
`example-civil-registration`), `--artifact-format policies` renders an empty `@graph` list.

Render a per-dataset ODRL policy document only for a dataset that declares a `policy` block.
None of the checked-in example fixtures author dataset policies. Substitute your own manifest
path and dataset ID:

```sh
cargo run --bin registry-manifest -- render \
  path/to/metadata.yaml \
  --artifact-format policy \
  --dataset my-dataset
```

Running `--artifact-format policy` against a dataset with no authored `policy` exits 1.

Render evidence offerings (the civil-registration fixture declares none, so this uses the
CPSV-AP fixture):

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml \
  --artifact-format evidence-offerings
```

Render a single evidence offering by ID (substitute the offering ID defined in your manifest's
`evidenceOfferings` list):

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml \
  --artifact-format evidence-offering \
  --offering health-coverage-evidence-offering
```

All `render` output goes to stdout.
Redirect to a file when you want to inspect or diff it:

```sh
cargo run --bin registry-manifest -- render \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --artifact-format bregdcat-ap > /tmp/breg.jsonld
```

### 3. Publish a static bundle

`publish` runs every renderer, writes all artifacts to a directory, and creates an
`index.json` that lists every artifact with its relative path, media type, and SHA-256
digest.

```sh
cargo run --bin registry-manifest -- publish \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --output target/metadata/public
```

The output directory contains `catalog.json`, `dcat.jsonld`, `shacl.jsonld`, per-entity JSON
Schema files, form JSON Schema files, `ogc-records/items.json`, and evidence-offering files.
`publish` writes `cpsv-ap.jsonld` or `dcat.<profile>.jsonld` only when the manifest declares that
application profile.
It writes `policies.jsonld` and `policies/<dataset-id>.jsonld` only when at least one dataset
declares `policy`. When present, `index.json` adds `policies` and `policy_documents`, and
`.well-known/api-catalog` adds a `policies` link.
Publish into a fresh staging directory and replace the complete publication after review.
When no dataset declares a policy, in-place publication cleans up `policies.jsonld` and
`policies/*.jsonld` but can leave older profile outputs containing obsolete offers.
`publish` always writes two well-known documents under `.well-known/` too:
`api-catalog` (a linkset of the published artifact URLs) and `registry-manifest.json` (schema
`registry-manifest-discovery/v1`, which points to `/metadata/index.json` and the main artifacts).
Linked-data outputs include embedded SKOS-shaped codelist nodes when the manifest declares
codelists.
See [Registry Manifest reference](./reference.md) for the full artifact list.

`render` and `publish` do not accept `--openapi` or `--operation`. Use `select-openapi` to
project a standalone public OpenAPI document instead.

By default, `.well-known/*` writes under `--output` alongside every other artifact. Pass
`--site-root <dir>` to write the two well-known documents under a separate directory instead,
useful when the metadata bundle is published as a sibling of a larger site root:

```sh
cargo run --bin registry-manifest -- publish \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
  --output target/metadata/public \
  --site-root target/site
```

The `index.json` at the root of the output directory carries schema version
`registry-manifest-index/v1`, links to every artifact, and includes:

- `source_manifest_digest`: the canonical digest of the typed source manifest.
- `package_digest`: a digest over the source manifest digest and the published artifact inventory.
- `artifacts`: per-artifact `path`, `media_type`, and `sha256` entries.

`artifacts` excludes `index.json` itself and the `.well-known/*` documents. The index
is excluded because it contains the package digest, and `.well-known/*` may be written under
`--site-root` while still discovering the same metadata bundle.

Future publish bundles may add optional artifacts and corresponding `index.json` entries.
Readers should ignore artifact paths, top-level index links, and artifact metadata members
they do not understand, while continuing to validate known required fields and digests. Adding
an artifact changes the `package_digest` because the digest covers the full artifact inventory.

### 4. Project a public OpenAPI contract

Use `select-openapi` to project selected public operations from a local OpenAPI 3.0.x or 3.1.x
JSON file to stdout. The command keeps only the chosen `operationId` entries, their transitive
local `#/components/...` definitions, and referenced `securitySchemes`. Retained callbacks keep
their explicit or inherited security requirements too. Response links survive only when an
`operationId` or an exact local `operationRef` such as `#/paths/~1items/get` points to a
selected operation. Links never add operations to the selection. For `discriminator.mapping`,
use a local schema name or `#/components/schemas/Name`. The command includes the mapped
schemas and their dependencies, and refuses unresolved or external targets.

The command removes example annotations. Check schema `const`, `enum` and `default` values
and any response link parameters and request bodies before publishing. These retain literal
data, including fields named `example` and `examples`.

```sh
cargo run --bin registry-manifest -- select-openapi \
  products/adapter/examples/openspp-consultation/generated/openapi.json \
  --operation lookupIndividuals > /tmp/status.openapi.json
```

Repeat `--operation` for each operation to publish. Pass `--server <url>` to replace the
projected document's `servers` list with an explicit public endpoint URL:

```sh
cargo run --bin registry-manifest -- select-openapi \
  products/adapter/examples/openspp-consultation/generated/openapi.json \
  --operation lookupIndividuals \
  --server https://adapter.example.org/govstack/registries > /tmp/status.openapi.json
```

Review the whole output before publishing. Selected operations and their dependencies can
keep `x-` extensions, descriptions, path parameters and source server URLs. Check for internal
names, examples in free text and private routing information. Remove sensitive fields from
the source and rerun the command. Set `--server` to override the selected API's base URL.

Point a `dcat:DataService` entry's `dcat:endpointDescription` at the hosted OpenAPI file.
`select-openapi` enforces these bounds:

- Local JSON file up to 4 MiB with no duplicate keys. Use document-local JSON pointers
  for `$ref` and `$dynamicRef`. The command preserves `jsonSchemaDialect` and refuses
  external or unresolved references, named anchors as targets, `$recursiveRef` and
  references inside a schema that sets its own `$id`.
- Inline path items and operations, distinct paths, and unique `operationId` values across the file.
- Between 1 and 256 distinct `operationId` selections, each 1 to 128 ASCII letters, digits, dots,
  underscores, or hyphens.
- Paths starting with `/` within 2,048 characters, with unreserved segments or distinct whole
  `{name}` parameters.
- Optional single-line summaries of 1 to 512 characters with no control characters.
- Unambiguous `servers` without server variables, using HTTPS (or HTTP on `localhost`,
  `127.0.0.1`, or `[::1]` for local tests).

### 5. Validate a DCAT 3 JSON-LD catalogue

Use `validate-dcat` to check a W3C DCAT 3 JSON-LD catalogue offline before publishing or
submitting it to Registry Discovery. Pass `--document-url` as the base IRI for JSON-LD expansion:

```sh
cargo run --bin registry-manifest -- validate-dcat \
  target/metadata/public/dcat.jsonld \
  --document-url https://civil.example.org/metadata/dcat.jsonld
```

`validate-dcat` checks that all `@context` definitions are inline, refusing remote context URLs
and `@import`. It validates `@base` and enforces 1 MiB input size and 64 JSON nesting levels.
Expansion is capped at 100,000 quads, 1,024 services, and 4,096 datasets.
Discovery checks publication and deployment rules separately during packaging. For example,
a valid IRI with a query string cannot serve as a Discovery endpoint or contract URL.

On success, human output prints the validated path, `services`, `datasets`, `publisher_claim`,
and `has_policy_claims`. Pass `--format json` for a `ManifestCtlReport` carrying `serviceCount`,
`datasetCount`, `publisherClaim`, and `hasPolicyClaims`. Exit codes match `validate`: 0 means
valid, 1 refused, and 3 unreadable file. Usage errors, including a URL or non-local path, exit 2.

## Verification

After `validate` or `validate-dcat`, confirm the exit code is zero (1 means refused,
2 that the arguments were not understood, and 3 that the file could not be read):

```sh
cargo run --bin registry-manifest -- validate \
  products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml
echo "exit code: $?"
```

After `publish`, confirm the key artifacts are present:

```sh
ls target/metadata/public/catalog.json \
   target/metadata/public/dcat.jsonld \
   target/metadata/public/ogc-records/items.json \
   target/metadata/public/shacl.jsonld \
   target/metadata/public/index.json \
   target/metadata/public/.well-known/api-catalog \
   target/metadata/public/.well-known/registry-manifest.json
```

Profile-specific artifacts such as `cpsv-ap.jsonld` or `dcat.<profile-id>.jsonld` are only
written when the manifest declares the corresponding application profile. Policy artifacts
(`policies.jsonld` and `policies/<dataset-id>.jsonld`) appear only when at least one dataset
declares `policy`.

## Troubleshooting

### `config.unsupported-api-version` on `/apiVersion`

The manifest root must declare `apiVersion: id.registrystack.org/formats/manifest/metadata/v1` and `kind: ManifestMetadata`.
Check the first line of your YAML.

### `config.null-value` or `config.substitution-not-allowed`

A manifest never writes `null`: omit an optional member instead. A manifest is a
portable description that nothing substitutes values into, so text that contains
`${...}` is refused; write the value itself.

### Validation prints errors about cardinality values

A relationship's `cardinality` field must be one of `one`, `zero_or_one`, `many`, or
`zero_or_more`. Check each entity's `relationships` list.

Profile-level cardinality expectations (`cardinalityExpectations` in a profile descriptor)
are a different check, run by `validate-profiles`. See
[Validate against profile fixtures](./profile-fixtures.md).

### `--artifact-format json-schema` produces no output or errors

The `json-schema` artifact format requires both `--dataset <id>` and `--entity <name>`.
Confirm both flags are present and match IDs defined in your manifest.

### `--artifact-format policy` errors on missing dataset or missing policy

The `policy` artifact format requires `--dataset <id>`.
The ID must match a `DatasetManifest` entry in your manifest, and that dataset must declare a
`policy` block. Registry Manifest exits 1 rather than fabricating default `odrl:Offer` terms for
a dataset with no authored policy.

### `validate-dcat` refuses a remote context or URL input

`validate-dcat` reads a local file path and performs no network fetches. Passing an HTTP URL as
the file argument exits 2. Inline every `@context` definition in the JSON-LD document and remove
`@import` entries so `manifest.dcat.remote-context-not-allowed` does not trigger.

### `select-openapi` refuses an OpenAPI document

Confirm the file is local OpenAPI 3.0.x or 3.1.x JSON up to 4 MiB. Remove duplicate keys and any
external or unresolved `$ref` pointers. Check that each selected `--operation` matches a unique
`operationId` and that `servers` resolves unambiguously without server variables.

### `publish` writes an empty or partial directory

A validation failure inside `publish` aborts the run.
Run `validate` first to confirm the manifest is clean before running `publish`.

### Validation rejects a key like `source`, `table`, or `scope`

Portable manifests cannot include runtime binding keys. Move data-source locations, database
tables, caller scopes, credentials, caller allowlists, signing keys, and replay-store settings to
runtime configuration.
