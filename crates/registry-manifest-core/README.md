# registry-manifest-core

Portable metadata contracts, validators, compilers, and renderers for registry
catalogs. This crate is the commons contract/schema kernel used by Registry
Stack metadata workflows and external adopter fixtures such as Solmara Lab.

This crate is the source of truth for metadata manifests. It stays independent
of runtime concerns so static publishers, CLIs, and services can share the same
metadata model.

## What It Provides

- Manifest structs for catalogs, datasets, distributions, data services,
  entities, fields, policies,
  codelists, requirements, profiles, evidence offerings, and evaluation
  profiles.
- Strict validation with unknown-field rejection through Serde.
- Manifest compilation into lookup-friendly metadata models.
- Pure renderers for catalog JSON, DCAT JSON-LD, BRegDCAT-AP JSON-LD, CPSV-AP JSON-LD, SHACL,
  JSON Schema Draft 2020-12, OGC API Records items, authored policies, and evidence
  offerings. Datasets without an authored `policy` never receive fabricated default ODRL terms.
- An offline, bounded DCAT 3 JSON-LD catalog reader (`dcat_reader`) that expands inline
  contexts with `oxjsonld` and refuses remote contexts and `@import`.
- Offline OpenAPI 3.0 and 3.1 public contract extraction and operation projection (`openapi`).
- A pure ODRL 2.2 policy-collection renderer with explicit profiles, projected
  targets and constraints. Consumers own translation and profile semantics;
  rendering a policy does not enforce it or establish interoperability.

## Typical Use

```rust
use registry_manifest_core::{compile_manifest, render_catalog, MetadataManifest};

fn render(manifest: &MetadataManifest) -> Result<serde_json::Value, registry_manifest_core::MetadataError> {
    let compiled = compile_manifest(manifest)?;
    Ok(render_catalog(&compiled))
}
```

## Boundary

This crate must remain portable. It must not depend on Axum, DataFusion,
Postgres, auth, audit, observability, runtime row access, secret
handling, `utoipa`, or `clap`.

Runtime source access, authentication, authorization, audit, and secret handling
remain responsibilities of the consuming service.

## Testing

```sh
cargo test -p registry-manifest-core
```

The CPSV-AP integration tests include a project contract validator named
`validate_cpsv_ap_service_first_contract`. It first parses the rendered fixture
through a JSON-LD-to-RDF parser, then checks the service-first profile contracts
that Registry Manifest relies on. This is not a replacement for official SEMIC
CPSV-AP SHACL/profile validation, which remains an external conformance check.

The service-first form profile is intentionally local. It supports validation
references, sections, repeatable sections, field cardinality, one-level
conditional visibility, fulfillment modes, and generated JSON Schema artifacts
for smoke-test payload validation.

## License

Apache-2.0.
