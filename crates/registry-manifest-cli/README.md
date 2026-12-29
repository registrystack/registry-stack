# registry-manifest-cli

Command-line validation, rendering, static publication, and profile fixture
validation for Registry Manifest. The optional
[X-Road commands](../../products/manifest/docs/reference.md#x-road-8-connector-registration-experimental)
plan offline and use a separately configured HTTPS admin connection for live comparison
and approved additions. They never activate services or grant access.

The binary name is `registry-manifest`.
Run the commands below from the monorepo root.

## Commands

Validate a metadata manifest:

```sh
cargo run -p registry-manifest-cli -- validate products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml
```

Render one artifact:

```sh
cargo run -p registry-manifest-cli -- render products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml --artifact-format catalog
```

Render a service-form JSON Schema:

```sh
cargo run -p registry-manifest-cli -- render products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml --artifact-format form-json-schema --form child-support-review-form
```

Publish into a fresh directory for local review. The metadata goes under
`metadata/` and the two discovery documents under `.well-known/`.

```sh
site="$(mktemp -d)"
cargo run --locked -p registry-manifest-cli -- publish products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml \
    --output "$site/metadata" --site-root "$site"
```

Review every file, including the copied source YAML, before serving any of
them. With the layout above, `/metadata/index.json` is the canonical entry
point. It includes the canonical `source_manifest_digest`, a package digest
and SHA-256 digests for each indexed artifact. `/.well-known/api-catalog` is
the standards-facing discovery document. Older clients can still use
`/.well-known/registry-manifest.json`.

Without `--site-root`, the CLI writes `.well-known/` and `index.json` directly
inside `--output`. Map the metadata files to `/metadata/` and the discovery
documents to `/.well-known/` if using that layout.
Publishing reports in human-readable form by default. Pass `--format json` for
the versioned JSON report; artifact files still go only to `--output` and never
to standard output. The retired `--out` option is refused with `--output` named
as its replacement.

Validate one standalone DCAT 3 JSON-LD catalog document offline:

```sh
cargo run -p registry-manifest-cli -- validate-dcat path/to/dcat.jsonld --document-url https://social.example.org/metadata/dcat.jsonld
```

Project selected public operations from a local OpenAPI 3.0 or 3.1 JSON document:

```sh
cargo run -p registry-manifest-cli -- select-openapi products/adapter/examples/openspp-consultation/generated/openapi.json --operation lookupIndividuals
```

Validate all checked-in profile descriptors and fixtures:

```sh
cargo run -p registry-manifest-cli -- validate-profiles products/manifest/profiles
```

`validate` and `validate-profiles` read through `registry-platform-yaml` and
print every finding as `severity[code] file:line:column /pointer` with the fix.
Both accept `--format json` and `--deny-warnings`, and exit 0 when nothing was
refused, 1 on a refusal, 2 on a usage error, and 3 when a file cannot be read.
The retired `--json` flag is refused with `--format json` named as its
replacement. `render` writes exact artifact JSON to standard output, so it uses
`--artifact-format` and refuses report `--format`.

Regenerate the editor schemas after changing a reader type:

```sh
cargo run -p registry-manifest-cli --features schema --example manifest-schema -- --output products/manifest/schemas
```

## Supported Render Formats

- `catalog`
- `evidence-offerings`
- `evidence-offering` with `--offering <id>`
- `policies`
- `policy` with `--dataset <id>` (for datasets that author an explicit `policy`)
- `dcat`
- `bregdcat-ap`
- `cpsv-ap`
- `shacl`
- `json-schema` with `--dataset <id> --entity <name>`
- `form-json-schema` with `--form <id>`
- `ogc-records`

## Boundary

The CLI wraps `registry-manifest-core`. It reads and writes local files, but it
does not contact a running service, read secrets, or
inspect runtime data sources.

## Testing

```sh
cargo test -p registry-manifest-cli
```

## License

Apache-2.0.
