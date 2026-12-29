# Examples

Run these commands from the repository root.

## Publish a service and its verification API

Use the [synthetic child support description](../fixtures/cpsv-ap/health-linked-child-support.metadata.yaml)
with an installed `rstack manifest` and `jq`. These commands write only local
files. Start with a fresh directory so the index covers just this publication.

```sh
fixture="$PWD/products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml"
site="$(mktemp -d)"
rstack manifest validate "$fixture"
rstack manifest render "$fixture" --artifact-format dcat > "$site/preview.json"
rstack manifest publish "$fixture" --output "$site/metadata" --site-root "$site"
rstack manifest validate-dcat "$site/metadata/dcat.jsonld" \
  --document-url https://child-support.example.gov/metadata/dcat.jsonld
jq -se '.[0] == .[1]' "$site/preview.json" "$site/metadata/dcat.jsonld"
```

Expect two datasets, one data service and a matching preview. In
`metadata/cpsv-ap.jsonld`, the child support review names the Child Support
Authority and the requirement *Child has active health coverage*. Its
`registry_manifest:usesDataService` link points to
`https://health.example.gov/data-services/coverage-verification`. Follow that
identifier in `metadata/dcat.jsonld` to find **Health coverage verification API**
at `https://health.example.gov/api/coverage/verify`. It serves **Health Coverage**.
The review itself is a public service. It does not advertise an API operation.

Review `metadata/index.json` and each file before sharing anything. The output
includes a copy of the authored YAML. To offer just the DCAT description to
[Discovery](../../discovery/README.md#origin-profiles), serve only the reviewed
`dcat.jsonld` as `application/ld+json`. A contract link alone does not approve
operation extraction.

## Run the civil registration example from source

Validate:

```sh
cargo run --locked -p registry-manifest-cli -- validate products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml
```

Render BRegDCAT-AP JSON-LD:

```sh
cargo run --locked -p registry-manifest-cli -- render products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml --artifact-format bregdcat-ap
```

Publish a static metadata bundle:

```sh
cargo run --locked -p registry-manifest-cli -- publish products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml --output target/metadata/public
```
