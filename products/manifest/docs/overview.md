# Registry Manifest overview

A registry manifest is one `metadata.yaml` file that describes a registry for the systems that
need to find and understand it: its catalogue and publisher, its datasets, entities, and fields,
the public services and forms around it, the codelists it uses, and the Evidence it can offer.
Registry Manifest is the Rust library and the `registry-manifest` command that check that file
and render it into standards-shaped metadata. Validation, rendering and static publication
run offline without credentials. Only the optional X-Road administration commands
`xroad diff` and `xroad apply` need a network connection and a separate operator key.

## What a manifest holds, and what it refuses

A manifest opens with `apiVersion: id.registrystack.org/formats/manifest/metadata/v1` and
`kind: ManifestMetadata`. It declares a `catalog`, then lists what the
registry offers under `datasets`, `publicServices`, `forms`, `requirements`, `evidenceTypes`,
and the other top-level collections. Its format is closed: it refuses unknown keys, dangling
references, and runtime bindings such as a source path, a table name, a database scope, a
caller allowlist, a credential, or a signing key. Those belong to the runtime that serves the
registry, so the same manifest stays portable across deployments.

The [Registry Manifest reference](./reference.md) documents the data model and every field.

## Who writes one

A registry publisher or integrator writes `metadata.yaml` by hand to publish catalogue metadata
for a registry, whatever runs it. A Base Registry Engine (BReg) project does not write one by
hand: `bregctl generate manifest` projects one from the project's `manifestProjection` through
the Registry Manifest library, with a DCAT catalogue. The projection's `authorities` become the
manifest's `authorities[]`, and each `publicServices[].competentAuthority` becomes that public
service's `competentAuthority`. The projection carries only the datasets within its access
profile and classification ceiling, and keeps the labels and identifiers of every other dataset
out of both the manifest and the catalogue, relationship edges included.

## The `registry-manifest` commands

- `validate` checks one manifest offline and reports every finding at each stage together:
  first the document's shape, then the manifest rules. Each finding has its code, line, column,
  and fix.
- `render` writes one artifact format to standard output. Formats cover catalogue JSON, DCAT,
  BRegDCAT-AP, CPSV-AP, SHACL, JSON Schema, form JSON Schema, OGC API Records, ODRL policies,
  and Evidence offerings. It renders BRegDCAT-AP and CPSV-AP only when
  `catalog.applicationProfiles` lists that profile. It emits ODRL policy terms only for datasets
  that declare `policy`, and never generates a default `odrl:Offer`.
- `publish` writes a static bundle into an output directory. It always writes catalogue JSON, DCAT,
  SHACL, JSON Schema, form JSON Schema, OGC API Records, and Evidence offerings. It writes
  `cpsv-ap.jsonld` (and its extensionless alias `cpsv-ap`) or `dcat.<profile>.jsonld` only for
  profiles listed in `catalog.applicationProfiles`. It writes `policies.jsonld`, `policies/`
  files, and policy links in `index.json` and `.well-known/api-catalog` only when a dataset
  declares `policy`. On re-publish, it removes stale policy files from the output directory.
  `index.json` records the digest of the source manifest and every artifact so an operator can
  compare or pin a bundle. Other files are not removed first, so publish into a clean directory.
- `validate-dcat` checks a W3C DCAT 3 JSON-LD catalogue offline. It requires inline `@context`
  definitions and refuses remote context fetches or `@import`. It reports service and dataset
  counts, any publisher claim, and whether ODRL policy claims appear.
- `select-openapi` projects chosen `operationId` entries from a local OpenAPI 3.0 or 3.1 JSON
  file to standard output. It keeps transitive local `#/components/...` definitions and referenced
  security schemes. It removes example annotations and preserves literal schema values.
- `validate-profiles` checks profile descriptors and their fixture manifests.
- `xroad plan` previews a disabled REST service from local DCAT and OpenAPI files.
  `xroad diff` checks a Connector and `xroad apply` adds the missing registration
  and selected endpoints after approval. Activation and permissions stay with the operator.

[Validate and render a manifest](./validate-and-render.md) walks through validating, rendering,
projecting public OpenAPI contracts, checking DCAT 3 files, and publishing a bundle.
[Validate against profile fixtures](./profile-fixtures.md) covers `validate-profiles`.
[ITB/SEMIC validation smoke checks](./itb-semic-validation.md) runs rendered DCAT and
BRegDCAT-AP through the public EU Interoperability Test Bed validators.

## What metadata does not do

Published metadata is descriptive. It grants no access, and naming a service in a manifest does
not make it trusted. BReg and Registry Evidence each keep their own access decisions.
Host the published directory as static files, and replace the whole directory to publish a new revision.

Registry Manifest is pre-1.0. Its `apiVersion` and `kind` are enforced in code, and
the five `example-*` profiles under `products/manifest/profiles/` are non-normative.
