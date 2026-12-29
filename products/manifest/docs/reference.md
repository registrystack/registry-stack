# Registry Manifest reference

Look up CLI subcommand flags, manifest key definitions, evidence and evaluation metadata, publish output paths, and the runtime-only key list.

## CLI subcommands

Source:
[`crates/registry-manifest-cli/src/main.rs`](../../../crates/registry-manifest-cli/src/main.rs)

### `validate`

Checks one metadata manifest offline. Prints `"metadata manifest valid: <path>"`, the
canonical `source_manifest_digest`, and a summary line on success. On a refusal it
prints one sentence and then every finding to standard error, each placed at the
member it names.

```text
validate <metadata.yaml> [--format human|json] [--deny-warnings]
```

`--format json` writes one `ManifestCtlReport` document (`apiVersion:
id.registrystack.org/formats/manifest/ctl-report/v1alpha1`) to standard output
instead, carrying `ok`, `command`, `status`, `filesChecked`, `errors`, `warnings`,
`sourceManifestDigest` on success, and the `diagnostics` themselves.
`--deny-warnings` refuses a manifest that has warnings. See
[Check exit codes and diagnostics](#check-exit-codes-and-diagnostics).

### `render`

Compiles the manifest and writes one renderer's output to stdout.

```text
render <metadata.yaml> --artifact-format <format> [--profile <id>] [--dataset <id>] [--entity <name>] [--form <id>] [--offering <id>]
```

### `publish`

Compiles the manifest, runs all renderers, writes the full artifact tree to `<dir>`, and writes `index.json`.

```text
publish <metadata.yaml> [--output <dir>] [--site-root <dir>] [--format human|json]
```

`--output` defaults to `public/metadata`. `--site-root` is optional. When set,
the two `.well-known/*` discovery documents are written under `--site-root`
instead of `--output`; every other artifact still writes under `--output`.
The default human report and the JSON `ManifestCtlReport` describe the completed
publication separately from its artifact files. See
[Publish output artifacts](#publish-output-artifacts).

### `validate-profiles`

Checks every `<profile>/profile.yaml` descriptor under `profiles-dir` (default
`profiles`), every fixture manifest each descriptor lists, and each fixture
against the expectations its descriptor declares. A YAML file under
`profiles-dir` that is neither a descriptor nor a listed fixture is reported as a
`manifest.profile.unlisted-file` warning, since no check reads it.

```text
validate-profiles [profiles-dir] [--format human|json] [--deny-warnings]
```

`--format json` writes the same `ManifestCtlReport` document as `validate`, with a
`profiles` count instead of the digest.

### `validate-dcat`

Validates one standalone W3C DCAT 3 JSON-LD catalogue document offline without
network context fetches. Reports findings in human or JSON report form.

```text
validate-dcat <file> --document-url <url> [--format human|json]
```

### `select-openapi`

Projects selected public operations from a local OpenAPI 3.0 or 3.1 JSON
document into a self-contained public OpenAPI JSON document on standard output,
retaining only the local `$ref` closure, used security schemes, and optional
`--server` override.

```text
select-openapi <file> --operation <operation-id>... [--server <url>]
```

### X-Road 8 Connector registration (experimental)

An operator can register selected REST operations on an existing subsystem.
Start with an institution's local DCAT 3 JSON-LD catalogue and the local OpenAPI
3.0 or 3.1 JSON document it describes. Manifest can generate both files. An
independent publisher can supply them directly. You need no Discovery server.

#### Review the proposed service offline

Run these examples in the same shell. Replace the public URLs, service IRI, operation ID,
subsystem and code with the values you reviewed. The subsystem has four
colon-separated parts, in order of instance, member class, member code and
subsystem code. Use letters, digits and hyphens within each part and in the
unversioned REST code. Confirm the code is available on the target Connector.

```sh
openspp_xroad() {
  registry-manifest xroad "$@" dcat.jsonld \
    --document-url https://adapter.example.org/dcat.jsonld \
    --service-id https://social.example.org/services/openspp \
    --openapi status.openapi.json \
    --operation lookupIndividuals \
    --subsystem DEV:GOV:123:Registry \
    --service-code openspp
}
openspp_xroad plan
```

`plan` reads only those files. Review the two source digests, the selected
service and operations, and each proposed `POST` path and body in the JSON.
An empty subsystem would need one REST description and one endpoint for
each selected operation. In this example, the only business operation is
`POST /v1/collections/individuals/lookup`.

- Use one catalogue in the default graph. Link the service by IRI with
  `dcat:service`. Provide a title, `dcat:endpointURL` and
  `dcat:endpointDescription`. Use HTTPS and inline contexts.
- Obtain the files from the approved publisher. The CLI uses the description
  URL to resolve relative OpenAPI servers. It never fetches the URL or
  verifies that a local copy matches the publisher. The effective server
  must match the backend. Review the backend and its authentication requirements
  independently. A REST registration does not install provider credentials.
- Repeat `--operation` for each named operation. Choose a small set of
  literal paths. The CLI refuses DSP connectors, path templates, encoded
  segments, wildcards and double dots. It does not import a whole API.

#### Compare with a Connector

Only `diff` and `apply` contact the Connector. They require Unix file permissions.
Choose the trusted admin origin and CA separately from the catalogue.
Use a dedicated key file containing only the API key, mode `0600`, in a
directory you control. Keep the key outside all publication directories.
Store a private CA's public certificate bundle in a protected PEM file
(up to 64 KiB). With `--ca-file`, only that bundle is trusted. Omit the option
to use the default trusted roots. The CLI verifies TLS and refuses redirects.

Use an API key with `VIEW_CLIENT_SERVICES`, `VIEW_SERVICE_ACL` and
`VIEW_ENDPOINT_ACL` for comparison. Adding the registration and endpoints
also needs `ADD_OPENAPI3` and `ADD_OPENAPI3_ENDPOINT`. Obtain those rights
through your Connector administrator. The key is sent to the configured
admin origin on the first read, before any approval check.

```sh
openspp_admin() {
  openspp_xroad "$@" \
    --admin-url https://connector.example.org:4000 \
    --api-key-file /secure/xroad/admin.key \
    --ca-file /secure/xroad/ca.pem
}
openspp_admin diff
```

`diff` uses read-only requests. Review the admin origin and trust setting,
the existing configuration identifiers under `current`, and the proposed
`changes`. An empty array means no additions are needed. Conflicts stop
the command with a nonzero exit. Inspect them in the Connector.

The CLI only extends an exact, disabled REST registration with backend TLS
verification, the 60-second default timeout and no grants. The generated
wildcard endpoint must exist. Keep it ungranted. Service-wide permission
could expose operations beyond the selected endpoints. The CLI checks
service-wide, wildcard and individual endpoint grants and refuses extra endpoints,
an enabled service or a conflicting registration.

#### Apply a reviewed diff

Schedule a single writer for the subsystem. Copy the `approvalDigest` from
the reviewed diff into the following command. Keep the same files, selection,
admin origin and trust settings. Do not automate approval by piping the
digest directly from `diff`.

```sh
openspp_admin apply --approve '<approvalDigest>'
openspp_admin diff
```

`apply` reads the Connector again before writing. A mismatch stops the
command. The digest binds the reviewed input bytes, selection, admin origin,
trust setting, relevant state and proposed additions. It is a comparison
check. It does not replace the operator's rights or expire after one use.
Restoring identical state can reproduce a digest.

The CLI checks the resulting state after each addition. Success reports
`"applied": true` and a `changesApplied` count, including zero when the
registration already matches. Expect the final diff to show `"changes": []`.
The calls are not atomic. Exit 4 means a write failed or its result could
not be verified. Stop and avoid automatic retries. Check the service, disabled state
and permissions in the Connector. Run `diff` again, review what remains
and approve that result separately. The CLI never deletes, updates, enables
or grants access. The operator still configures backend trust, reviews each
grant and tests the data exchange before making the service available.

The implementation targets the
[X-Road 8 administration API](https://github.com/nordic-institute/X-Road/blob/ea7d2ad4537595dbbec0ffdabd479fd0497924b3/src/security-server/openapi-model/src/main/resources/META-INF/openapi-definition.yaml).
The registration check covers the administration API only. It does not
provision a node, enrol a member or verify a federated exchange.

### Check exit codes and diagnostics

`validate` and `validate-profiles` are the offline checks for the metadata
manifest and the profile descriptor. Both exit with:

| Exit | `status` | Meaning |
| --- | --- | --- |
| 0 | `complete` | Nothing was refused. Warnings, if any, are printed. |
| 1 | `domain-refusal` | A file was refused, or `--deny-warnings` was given and a warning was found. |
| 2 | `usage-error` | The arguments were not understood. Every subcommand uses this exit. |
| 3 | `operational-failure` | A file or directory could not be read. |

Every finding is `severity[code] file:line:column /json/pointer`, then the problem,
then `next:` with the fix. Findings never repeat the value that was refused. The
reader refuses, before any manifest rule runs:

- a file larger than 1 MiB (`yaml.too-large`), YAML that does not parse
  (`yaml.syntax`), and anchors or aliases (`yaml.anchor`, `yaml.alias`);
- a key the format does not model (`config.unknown-key`, which lists the
  accepted keys), a duplicate key, and an explicit `null` (`config.null-value`):
  omit an optional member instead;
- `${...}` in any text (`config.substitution-not-allowed`): a manifest is a
  portable description, and nothing substitutes values into it.

The manifest rules then report `manifest.metadata.*` codes, such as
`manifest.metadata.unsupported-version`, `manifest.metadata.runtime-only-key`,
`manifest.metadata.secret-bearing-key`, `manifest.metadata.missing-member`, and
`manifest.metadata.invalid-url`. Profile checks report `manifest.profile.*` codes,
such as `manifest.profile.id-mismatch`, `manifest.profile.missing-fixture`, and
`manifest.profile.claim-missing`.

`render` and `publish` read the manifest the same way and print the same findings
when they refuse it. None of them makes a network request. `validate` and `render` read only the manifest file.
`publish` also reads back the files in its output directory to record their digests in
`index.json`, so publish into an empty directory. The rendered artifacts follow the shapes of the
standards they name, and the CLI does not validate them against those standards.

JSON Schemas generated from the reader types are published at
`products/manifest/schemas/metadata.schema.json` and
`products/manifest/schemas/profile.schema.json` for editors. The checks remain the
authority: a schema cannot express every manifest rule.

### Render format values

The `--artifact-format` flag on `render` accepts:
Terms used in the table include Data Catalog Vocabulary (DCAT), BRegDCAT-AP, Core Public Service
Vocabulary Application Profile (CPSV-AP), Shapes Constraint Language (SHACL), Open Digital
Rights Language (ODRL), OGC API Records, and SKOS-shaped codelist metadata.

| Format value | Required flags | Output |
| --- | --- | --- |
| `catalog` | None | Catalog JSON |
| `evidence-offerings` | None | All evidence offerings JSON |
| `evidence-offering` | `--offering <id>` | Single evidence offering JSON |
| `policies` | None | ODRL policy collection JSON-LD |
| `policy` | `--dataset <id>` | Per-dataset ODRL policy document JSON-LD |
| `dcat` | `--profile <id>` optional | Base DCAT JSON-LD. With `--profile bregdcat-ap`, renders the BRegDCAT-AP variant. `--profile dcat` and `--profile dcat-ap` also render base DCAT. |
| `bregdcat-ap` | None | BRegDCAT-AP JSON-LD (shorthand; equivalent to `--artifact-format dcat --profile bregdcat-ap`) |
| `cpsv-ap` | None | CPSV-AP 3.2.0 service catalogue JSON-LD |
| `shacl` | None | SHACL node shapes JSON-LD |
| `json-schema` | `--dataset <id>` and `--entity <name>` | JSON Schema Draft 2020-12 |
| `form-json-schema` | `--form <id>` | Form JSON Schema Draft 2020-12 |
| `ogc-records` | None | OGC API Records FeatureCollection JSON |

Valid `--profile` values for `--artifact-format dcat`: `dcat`, `dcat-ap` (both render base DCAT), and `bregdcat-ap` (renders BRegDCAT-AP JSON-LD).
Use `--artifact-format cpsv-ap` for the service catalogue rather than `--artifact-format dcat --profile cpsv-ap`.
`render --format` is refused: the report flag `--format` applies to `validate`, `validate-profiles`, and `publish`.

## Manifest top-level keys

The enforced envelope is `apiVersion: id.registrystack.org/formats/manifest/metadata/v1` and `kind: ManifestMetadata`.
Source:
[`crates/registry-manifest-core/src/lib.rs`](../../../crates/registry-manifest-core/src/lib.rs)
(`MetadataManifest` struct).

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `apiVersion` | string | Yes | Must equal `id.registrystack.org/formats/manifest/metadata/v1`. |
| `kind` | string | Yes | Must equal `ManifestMetadata`. |
| `catalog` | `CatalogManifest` | Yes | Catalog title, publisher, base URL, application profiles list, standards versions. |
| `datasets` | list of `DatasetManifest` | No | One entry per dataset. |
| `vocabularies` | map | No | Prefix expansions used by concept, requirement, form, and evidence references. |
| `profiles` | list of `ProfileClaim` | No | Local profile claims included in catalog output. |
| `requirements` | list of `RequirementManifest` | No | CCCEV-aligned requirement definitions. |
| `evidenceTypes` | list of `EvidenceTypeManifest` | No | Evidence type definitions. |
| `authorities` | list of `AuthorityManifest` | No | Public authority records referenced by public services. |
| `publicServices` | list of `ServiceManifest` | No | CPSV-AP public services and channels. |
| `dataServices` | list of `DataServiceManifest` | No | DCAT data services referenced by services and evidence offerings. |
| `distributions` | list of `DistributionManifest` | No | Concrete deliveries or representations, each belonging to exactly one dataset. Empty and absent collections are canonically equivalent. |
| `forms` | list of `FormManifest` | No | Local form-profile records linked from public services and channels. |
| `codelists` | list of `CodelistManifest` | No | Enumerated value schemes with concept URIs. |
| `evaluationProfiles` | list of `EvaluationProfileManifest` | No | Public profile-to-ruleset bindings for delegated evaluation. |
| `modules` | list of `ModuleManifest` | No | Static descriptions of adopter-owned modules. See [Adopter-owned modules](#adopter-owned-modules). |
| `ecosystemBindings` | list of `EcosystemBindingManifest` | No | Ecosystem-specific integration bindings for governed evidence. See [Ecosystem binding keys](#ecosystem-binding-keys). |

### Collection limits

`validate` refuses a collection that exceeds its limit and reports it before any rule other than the schema version check.
Source:
[`crates/registry-manifest-core/src/lib.rs`](../../../crates/registry-manifest-core/src/lib.rs)
(`validate_collection_limits`).

| Collection | Most items |
| --- | --- |
| `profiles`, `catalog.conformsTo` | 64 |
| `catalog.applicationProfiles` | 32 |
| Each other top-level list: `evaluationProfiles`, `ecosystemBindings`, `requirements`, `evidenceTypes`, `authorities`, `publicServices`, `modules`, `dataServices`, `distributions`, `forms`, `datasets`, `codelists` | 256 |
| `entities` in one dataset | 256 |
| `fields` or `relationships` in one entity | 512 each |
| `concepts` in one codelist | 1024 |
| Each URI list, such as `conformsTo`, `applicableLegislation`, `procedureContexts`, `informationConcepts`, and a field's `concepts` | 128 |

### CatalogManifest keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | string | Yes | Catalog identifier string. |
| `title` | `LocalizedText` | Yes | Human-readable catalog title. Plain string or `{en: "...", fr: "..."}` locale map. |
| `description` | `LocalizedText` | No | Human-readable catalog description. Same shape as `title`. |
| `publisher` | `PublisherManifest` | Yes | Publisher record with `name` (string, required), `iri` (optional), and `authorityType` (optional). |
| `baseUrl` | string | Yes | HTTP URL used as the base for all relative artifact references. |
| `participantId` | string | No | Federation participant identifier. Defaults to `baseUrl` when omitted. Rendered in catalog JSON. |
| `conformsTo` | list of string | No | Conformance URIs, expanded through `vocabularies`. Rendered as `dcterms:conformsTo` in DCAT output and as `conforms_to` in catalog JSON. |
| `applicationProfiles` | list of `ApplicationProfile` | No | Profile IDs and versions the catalog declares support for (for example, `[{id: "bregdcat-ap", version: "3.0.0"}]`). |
| `standards` | `StandardsManifest` | No | Declares DCAT, SHACL, and JSON Schema versions in use. |

### DatasetManifest keys (common keys; see [source](../../../crates/registry-manifest-core/src/lib.rs) for the full type definition)

| Key | Description |
| --- | --- |
| `id` | Dataset identifier string (alphanumeric and dashes). Must be unique. |
| `iri` | Optional canonical dataset IRI. When absent, the existing fragment identity `#dataset-<id>` is retained. |
| `version` | Optional deliberate dataset release version. It is independent of records, schemas, and package activation. |
| `title` | Human-readable dataset title. |
| `entities` | List of `EntityManifest` entries describing domain resources and their fields. |
| `policies` | List of `DatasetPolicyManifest` entries describing ODRL access policies. |
| `evidenceOfferings` | List of `EvidenceOfferingManifest` entries. |
| `publicServices` | Dataset-scoped public registry services, when a dataset is itself the produced registry resource. |
| `codelists` | List of codelist IDs referenced by this dataset's fields. |

### Semantic concept keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `datasets[].entities[].conceptUri` | IRI or configured CURIE | No | Class concept for the entity. Rendered as the node shape `sh:targetClass` and as `concept_uri` in catalog JSON. |
| `datasets[].entities[].fields[].concepts` | ordered list of IRI or configured CURIE | No | Semantic concepts the field carries. See [Ordering and authority of `fields[].concepts`](#ordering-and-authority-of-fieldsconcepts). |
| `datasets[].entities[].relationships[].conceptUri` | IRI or configured CURIE | No | Property concept for the relationship. Rendered as the relationship property shape `sh:path`. |

#### Ordering and authority of `fields[].concepts`

`fields[].concepts` is an ordered list and the order is part of the published
contract:

- The **first entry is the generated property identifier** for the field. SHACL
  renders it as the property shape `sh:path`, and the entity JSON Schema renders
  it as `x-concept-uri`.
- **Every entry is preserved in author order** in catalog JSON under
  `datasets[].entities[].fields[].concepts`. Entries after the first are
  additional references. They change no generated identifier.
- **An empty list falls back to a deterministic manifest URI**,
  `<baseUrl>/metadata/datasets/<dataset>/entities/<entity>/fields/<field>`. The
  entity JSON Schema then omits `x-concept-uri`, and catalog JSON reports an
  empty `concepts` list rather than the fallback.

Reordering the list moves the generated property identifier and changes SHACL
and JSON Schema output. Appending a concept does not. Treat a reorder as a
breaking metadata change and an append as an additive one.

#### Uniqueness and IRI case of `fields[].concepts`

A field carries a set of terms, so `fields[].concepts` must not name one term
twice. Entries are compared after prefix expansion, so a CURIE and the absolute
IRI it expands to are one entry, and two prefixes bound to one namespace, such
as the built-in `cccev:` and `cv:`, are one entry. A repeated term fails
validation with a diagnostic that names the expanded IRI and the position of the
first occurrence.

RFC 3987 makes an IRI's scheme and host case-insensitive and everything after
them case-sensitive, and that split decides when two spellings are one term.

- **Scheme and host case is folded for comparison.**
  `https://vocab.example.gov/person#identifier` and
  `HTTPS://Vocab.Example.GOV/person#identifier` name one term, so a field that
  lists both fails validation.
- **Path, query, and fragment case is not folded.**
  `https://vocab.example.gov/person#identifier` and
  `https://vocab.example.gov/person#Identifier` are two terms, as are
  `.../person#identifier` and `.../Person#identifier`. A vocabulary that
  separates two terms by case keeps both.
- **Comparison never rewrites the manifest.** Folding happens in the comparison
  key alone. Every renderer publishes the spelling the manifest was authored
  with, so a manifest that already validated keeps its typed canonical bytes and
  its `source_manifest_digest`.

Host folding is ASCII-only. Two Unicode spellings of one non-ASCII host are not
recognised as one host.

#### What a concept reference does not do

A concept IRI describes the meaning of published metadata. It carries no
authority of its own.

- **It asserts no relation between concepts.** Listing several concepts on one
  field records several independent vocabulary references. Registry Manifest
  renders no `skos:exactMatch`, `skos:closeMatch`, `owl:sameAs`, or other
  mapping predicate between them, and the first entry has no precedence over the
  rest beyond supplying the generated property identifier. Where two vocabulary
  terms are equivalent, that claim belongs to the vocabularies that publish it,
  not to the manifest that references both.
- **It grants no access and triggers no safeguard.** Concepts do not activate
  service authorization, redaction, filtering, purpose handling, or
  privacy classification, and no Registry Stack service changes its disclosure
  decisions because a field names a particular concept. `concepts` is not a
  classification field.
- **It is not validated against the vocabulary it names.** Validation checks
  that each entry is a well-formed `http`/`https` IRI, a `urn:`/`did:` IRI, or a
  CURIE whose prefix is declared in `vocabularies` or built in. It does not check
  that the term exists, that its domain matches the entity, or that its range
  matches the field type.
- **It is never resolved.** Vocabulary prefix expansion concatenates the
  declared namespace with the suffix and checks the result is a well-formed IRI.
  Nothing is fetched, dereferenced, or reasoned over at validate, compile,
  render, or publish time, so a manifest validates and renders identically
  offline.

#### Multi-vocabulary example

[`products/manifest/fixtures/semantic-concepts/aligned-person-concepts.metadata.yaml`](../fixtures/semantic-concepts/aligned-person-concepts.metadata.yaml)
is a non-normative example that binds one `birth_date` field to a PublicSchema
term and to an EU SEMIC Core Person Vocabulary term:

```yaml
- name: birth_date
  type: date
  concepts:
    - https://publicschema.org/date_of_birth
    - http://data.europa.eu/m8g/birthDate
```

That renders one property shape with `sh:path` set to
`https://publicschema.org/date_of_birth`, and catalog JSON publishes both IRIs
in that order. No equivalence between the two terms is rendered or implied.

The example also carries a field with no concept and a field with one concept,
so it shows all three generated outcomes in one manifest.

Vocabulary references in that example were checked on 2026-09-06:

- PublicSchema publishes `https://publicschema.org/manifest.json`, which reports
  version `0.3.0` with maturity `draft` and base URI `https://publicschema.org/`.
  Terms are rooted directly at that base URI, so `https://publicschema.org/Person`
  and `https://publicschema.org/date_of_birth` are the canonical forms. The
  vocabulary publishes no stable release tag, so the example is pinned to that
  draft snapshot and is non-normative.
- The EU SEMIC Core Person Vocabulary 2.00, published 2022-04-01, defines
  `http://www.w3.org/ns/person#Person` and `http://data.europa.eu/m8g/birthDate`.

Registry Manifest makes no PublicSchema or SEMIC conformance claim on behalf of
a manifest that references their terms.

### DistributionManifest keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | string | Yes | Unique distribution identifier. |
| `dataset` | string | Yes | Exactly one existing dataset id. |
| `accessService` | string | No | Existing data-service id. The service must include the distribution dataset in `servesDatasets`. |
| `accessUrl` | HTTP(S) URL | No | Access location for the distribution. |
| `downloadUrl` | HTTP(S) URL | No | Direct download location for the distribution. |
| `mediaType` | string | No | IANA `type/subtype` value without parameters, rendered as its IANA media-type IRI. |
| `format` | IRI or configured CURIE | No | Distribution format identifier rendered as `dcterms:format`. |
| `title` | `LocalizedText` | No | Human-readable title. |
| `description` | `LocalizedText` | No | Human-readable description. |
| `iri` | IRI or configured CURIE | No | Canonical distribution IRI. A deterministic metadata IRI is derived when absent. |

A distribution must declare at least one of `accessService`, `accessUrl`, or
`downloadUrl`.

### CodelistManifest keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | string | Yes | Codelist identifier. Must be unique within the manifest. |
| `schemeIri` | string | Yes | Concept scheme IRI or CURIE. |
| `version` | string | No | Version marker for this codelist scheme. Rendered on generated codelist nodes when present. |
| `validFrom` | string | No | Start date or instant for this codelist version's validity window. Rendered on generated codelist nodes when present. |
| `validTo` | string | No | End date or instant for this codelist version's validity window. Rendered on generated codelist nodes when present. |
| `externalReference` | string | No | Optional external codelist document IRI. |
| `concepts` | list of `CodelistConcept` | No | Code values and optional concept IRIs or labels. |

### Service-first keys

| Key | Description |
| --- | --- |
| `publicServices[].holdsRequirements` | Requirement IDs rendered as `cv:holdsRequirement`. |
| `publicServices[].channels` | CPSV-AP channel records for online, office, phone, or other access paths. |
| `publicServices[].forms` | Form IDs linked through the local `registry_manifest:hasForm` predicate. |
| `requirements[].evidenceTypeLists` | Grouped CCCEV evidence options. All evidence types inside one list are required together; multiple lists are alternatives. |
| `forms[].sections[].fields[].concept` | Information concept IRI collected by the form field. |
| `forms[].sections[].fields[].supportsRequirement` | Requirement ID supported by the field. |
| `forms[].sections[].fields[].fulfillment` | Manual input, file upload, registry lookup, evidence exchange, self-declaration, or already-known mode metadata. |

Every `dataServices[]` entry requires a non-empty `servesDatasets` list of
distinct, existing dataset ids. The published metadata schema requires the
list, so an editor marks a missing, empty or repeated link; run
`registry-manifest validate` to find an id that no `datasets[]` entry has. Filtered metadata removes hidden dataset memberships,
hidden-only data services, and public-service relationships to either.

### Evidence offering access keys

An evidence offering's `access` block is public discovery metadata, not an access grant. The
`kind` vocabulary is open: a manifest may name any access kind, and the runtime that consumes
the manifest decides which kinds it can serve. Registry Manifest checks the endpoint shape of
one kind, `registry-evidence`, because that kind names a service whose shape this repository
defines.

Fields of `EvaluationProfileManifest`.

| Key | Required | Description |
| --- | --- | --- |
| `id` | Yes | Public profile id. Must be unique. |
| `ruleset` | Yes | Public ruleset id. Must be unique and referenced by `registry-evidence` offerings. |
| `claimId` | Yes | Public claim id evaluated for the profile. |
| `subjectIdType` | Yes | Subject id type the profile accepts. |
| `maxSourceObservedAgeSeconds` | No | Optional public freshness hint. Runtime enforcement belongs to the service that answers the offering, not to the manifest. |
| `evidencePack` | No | Optional `EvidencePackMetadata` object. Shares its shape with `ecosystemBindings[].evidencePack`. See [Ecosystem binding keys](#ecosystem-binding-keys). |

For `EvidenceOfferingAccessManifest` with `kind: registry-evidence`:

- `conformsTo` must be present and non-blank. It names the response profile the endpoint
  returns, for example `registry.assertion-evidence/v1`. The manifest layer does not pin a
  particular profile version, so it is not required to be a URI.
- `endpointUrl` is required and must be HTTPS.
- `discoveryUrl` is required and must be HTTPS. It points at the document a relying party
  reads to verify what the endpoint returns, for example an issuer JWKS.
- `ruleset`, when set, must reference an existing `evaluationProfiles[].ruleset`.

For every other `kind`, `conformsTo` is validated as an ordinary optional URI and the rest of
the `access` block is left to the consuming runtime.

### Ecosystem binding keys

Ecosystem bindings declare ecosystem-specific integration metadata. The only binding type
currently valid is `governed-evidence`, which describes an evidence pack and its
ODRL enforcement profile. Registry Evidence does not enforce these terms.
A complete worked example is the
`baseline-dpi/v1` binding in
[`ecosystem_binding_parses_validates_compiles_and_renders_catalog`](../../../crates/registry-manifest-core/tests/metadata_core.rs).

Fields of `EcosystemBindingManifest`.

| Key | Required | Description |
| --- | --- | --- |
| `id` | Yes | Binding identifier. The `id`/`version` pair must be unique among ecosystem bindings. |
| `version` | Yes | Binding version string. |
| `profile` | Yes | Profile identifier the binding applies to. |
| `type` | Yes | Binding type. Only `governed-evidence` is currently valid. |
| `title` | No | `LocalizedText`. Must be non-empty when present. |
| `description` | No | `LocalizedText`. Must be non-empty when present. |
| `vocabulary` | No | Opaque object. Not structurally validated. |
| `requestEnvelope` | No | Opaque object. Not structurally validated. |
| `responseEnvelope` | No | Opaque object. Not structurally validated. |
| `transport` | No | Opaque object. Not structurally validated. |
| `trustFramework` | No | Opaque object. Not structurally validated. |
| `credentialFormat` | No | Opaque object. Not structurally validated. |
| `assuranceModel` | No | Opaque object. Not structurally validated. |
| `conformance` | No | Opaque object. Not structurally validated. |
| `evidencePack` | Conditional | `EvidencePackMetadata` object. Required, with the fields marked Yes in the `EvidencePackMetadata` table, when `type` is `governed-evidence`. Optional otherwise, though any fields present are still validated. |
| `profiles` | No | List of `ProfileClaim` (`id`, `version`). Each `id` must be unique within the binding. |

Fields of `EvidencePackMetadata`. This type is shared by `ecosystemBindings[].evidencePack`
and `evaluationProfiles[].evidencePack`. Whenever an `evidencePack` is present, every field
in this table is validated for shape (object fields must be objects, string lists must use only
supported values and be unique, `policyHash` must match the `sha256:<64 lowercase hex>`
pattern, `odrlPolicyUrl` must be HTTPS). The "Required" column applies only when the
`evidencePack` belongs to a `governed-evidence` ecosystem binding; outside that case, every
field is optional.

The `policyHash` pattern is exact. A digest whose hex uses an uppercase digit,
or whose prefix is not the literal `sha256:`, is refused with a diagnostic that
names the field rather than normalised into the documented spelling, because the
manifest is a closed contract and the digest is compared byte for byte against
the canonical inline policy.

| Key | Required (governed-evidence) | Description |
| --- | --- | --- |
| `packId` | Yes | Evidence pack identifier. |
| `packVersion` | Yes | Evidence pack version string. |
| `sourceBasis` | Yes | Object describing the evidence pack's source basis. |
| `semanticProfile` | Yes | Object describing the evidence pack's semantic profile. |
| `evidenceEnvelope` | Yes | Object describing the evidence pack's evidence envelope shape. |
| `requiredGates` | Yes | Must include all of: `purpose`, `jurisdiction`, `legal-basis`, `consent`, `authority-basis`, `requester-identity`, `subject-identity`, `subject-relationship`, `assurance`, `source-binding`, `source-freshness`, `requested-disclosure`, `credential-format`, `route-scope`. |
| `allowedOutputs` | Yes | Must include `minimized-json`, currently the only supported output value. |
| `policyId` | Yes | Policy identifier. |
| `policyVersion` | No | Policy version string. |
| `policyHash` | Yes | Digest of the canonical inline policy, formatted `sha256:<64 lowercase hex>`. Must match the digest of `policy` when `policy` is present. |
| `sourceMapping` | No | Opaque object. Not structurally validated. |
| `policy` | No | Canonical inline policy object. When present, its digest must match `policyHash`. |
| `fixtures` | No | Opaque list. Not structurally validated. |
| `syntheticData` | No | Opaque list. Not structurally validated. |
| `odrlPolicyUrl` | No | Must be an HTTPS URL when present. |
| `odrlEnforcement` | Yes | `OdrlEnforcementProfile` object; see the `OdrlEnforcementProfile` table that follows. |

Fields of `OdrlEnforcementProfile`.

| Key | Required | Description |
| --- | --- | --- |
| `profile` | Yes | Must equal `registry-evidence-gateway-pdp/v1`. This is a legacy name, kept from the retired Registry Relay policy decision point. Nothing in the stack enforces these terms. |
| `constraintTerms` | Yes | At least one term. Each must be `odrl:purpose` or `odrl:spatial`. Terms must be unique. |

Source:
[`crates/registry-manifest-core/src/lib.rs`](../../../crates/registry-manifest-core/src/lib.rs)
(`EcosystemBindingManifest`, `EvidencePackMetadata`, `OdrlEnforcementProfile`).

### Runtime-only keys

The following keys must not appear in a portable manifest.
Their presence causes `validate`, `publish`, and `validate-profiles` to fail.
They belong in a service's runtime configuration, not in a metadata manifest.

`admin_bind`, `admin_listener`, `audit`, `auth`, `bind`, `bindings`, `capabilities`,
`column`, `config_trust`, `file_path`, `listener`, `listeners`, `peer_allowlist`,
`peers`, `private_jwk`, `private_jwk_env`, `query`, `replay`, `required_filters`,
`rows_scope`, `scope`, `secret_provider`, `secret_providers`, `signing_keys`,
`source`, `source_connections`, `source_id`, `table`, `token_url`, `url`, `url_env`, `visibility`

Source:
[`crates/registry-manifest-core/src/lib.rs`](../../../crates/registry-manifest-core/src/lib.rs)
(`RUNTIME_ONLY_KEYS`).

## Schema versions

Metadata opens with `apiVersion: id.registrystack.org/formats/manifest/metadata/v1` and `kind: ManifestMetadata`.
Profile descriptors open with `apiVersion: id.registrystack.org/formats/manifest/profile/v1` and `kind: ManifestProfile`.
Authored member names use camelCase. Published artifacts carry the following `schema_version` markers:

| Format | `schema_version` value |
| --- | --- |
| Publish index | `registry-manifest-index/v1` |
| Catalog JSON | `registry-manifest-catalog/v1` |
| Evidence offerings collection JSON | `registry-manifest-evidence-offerings/v1` |
| Single evidence offering JSON | `registry-manifest-evidence-offering/v1` |
| ODRL policy collection JSON-LD | `registry-manifest-policy-collection/v1` |
| Single ODRL policy JSON-LD | `registry-manifest-policy/v1` |
| SHACL JSON-LD | `registry-manifest-shacl/v1` |
| Generated codelist node | `registry-manifest-codelist/v1` |
| Entity JSON Schema | `registry-manifest-entity-json-schema/v1` |
| Form JSON Schema | `registry-manifest-form-json-schema/v1` |
| OGC Records FeatureCollection JSON | `registry-manifest-ogc-records/v1` |

Codelist source definitions use `version` for the codelist scheme version and
`validFrom` / `validTo` for the codelist validity window.
Manifest-owned JSON-LD maps these bare keys to stable Registry Manifest RDF terms:
`schema_version` -> `registry_manifest:schemaVersion`,
`version` -> `registry_manifest:version`,
`valid_from` -> `registry_manifest:validFrom`, and
`valid_to` -> `registry_manifest:validTo`.

### Extension policy

The authored metadata format and the manifest-owned `*/v1` generated formats reject an
unknown key at parse time (issue #249). `MetadataManifestFields` and its nested
manifest structs carry `deny_unknown_fields`. The command line reports the offending
key as `config.unknown-key` at its JSON Pointer, line, and column, for example
`/catalog/publisher/x_post_beta_publisher_hint`; the library's `Deserialize` impl
reports it by its full dotted path, for example
`catalog.publisher.x_post_beta_publisher_hint: unknown field`. A manifest that
carries a misspelled or ad-hoc key fails `validate`, `render`, and `publish` instead
of parsing with the key silently dropped.

The runtime-only and secret-bearing key checks run first, over the read document,
before the strict key check runs. Readers must reject unrecognized or extension keys
that look credential-bearing, including keys such as `client_secret`, `password`,
`credential`, `credentials`, `api_key`, `private_key`, `token`, or `secret`, plus
compound variants such as `secret_key`, `credential_env`, `password_env`, and
`client_secret_env`.

Extensions belong in the manifest's modeled extension points, not in ad-hoc keys.
`EvidencePackMetadata` (`sourceBasis`, `semanticProfile`, `evidenceEnvelope`,
`sourceMapping`, `policy`, `fixtures`, `syntheticData`) and
`EcosystemBindingManifest` (`vocabulary`, `requestEnvelope`, `responseEnvelope`,
`transport`, `trustFramework`, `credentialFormat`, `assuranceModel`,
`conformance`) hold arbitrary JSON under a named, already-modeled field, and the
top-level `vocabularies` map holds an open set of prefix expansions. A field that is
not one of these must be added to the struct in `registry-manifest-core` before a
producer can send it; the schema no longer tolerates a key it does not model.

Before Registry Stack v1.0.0, a minor release may make a breaking Manifest
change while retaining its `apiVersion`. The affected Manifest changelog
must mark it `BREAKING:` and give concrete migration steps. Breaking changes include removing or renaming
required fields, changing the meaning or type of an existing field, or making
previously valid V1 manifests invalid except for validation bugs and security
fixes. From Registry Stack v1.0.0, such a change requires a new manifest schema
version.

## Publish output artifacts

Source:
[`crates/registry-manifest-cli/src/main.rs`](../../../crates/registry-manifest-cli/src/main.rs)
(`publish_command`).

All paths are relative to the `--output` directory, except the two `.well-known/*` discovery
documents, which are relative to `--site-root` when that flag is set.

| Artifact path | Format | Source renderer | Version marker |
| --- | --- | --- | --- |
| `metadata.yaml` | YAML | Copy of input manifest | Root `apiVersion` and `kind` |
| `catalog.json` | JSON | `render_catalog()` | `schema_version: registry-manifest-catalog/v1` |
| `dcat.jsonld` | JSON-LD | `render_base_dcat()` | Standards profile output |
| `cpsv-ap` | JSON-LD | `render_cpsv_ap()` when the catalog declares the `cpsv-ap` profile | Standards profile output |
| `cpsv-ap.jsonld` | JSON-LD | `render_cpsv_ap()` when the catalog declares the `cpsv-ap` profile | Standards profile output |
| `dcat.<profile-id>.jsonld` | JSON-LD | `render_dcat_profile()` per application profile | Standards profile output |
| `shacl.jsonld` | JSON-LD | `render_shacl()` | `schema_version: registry-manifest-shacl/v1` |
| `evidence-offerings.json` | JSON | `render_evidence_offerings()` | `schema_version: registry-manifest-evidence-offerings/v1` |
| `evidence-offerings/<offering-id>.json` | JSON | `render_evidence_offering()` per offering | `schema_version: registry-manifest-evidence-offering/v1` |
| `policies.jsonld` | JSON-LD | `render_policy_collection()` when at least one dataset authors a `policy` | `schema_version: registry-manifest-policy-collection/v1` |
| `policies/<dataset-id>.jsonld` | JSON-LD | `render_dataset_policy_document()` for each dataset with an authored `policy` | `schema_version: registry-manifest-policy/v1` |
| `schema/<dataset-id>/<entity-name>/schema.json` | JSON Schema Draft 2020-12 | `render_entity_schema_draft_2020_12()` per entity | `schema_version: registry-manifest-entity-json-schema/v1` |
| `forms/<form-id>/schema.json` | JSON Schema Draft 2020-12 | `render_form_schema_draft_2020_12()` per form | `schema_version: registry-manifest-form-json-schema/v1` |
| `ogc-records/items.json` | GeoJSON FeatureCollection | `render_ogc_records_items()` | `schema_version: registry-manifest-ogc-records/v1` |
| `profiles/<profile-id>.json` | JSON | Compiled profile structure | Profile id and version |
| `index.json` | JSON | Bundle manifest index | `schema_version: registry-manifest-index/v1` |
| `.well-known/api-catalog` | JSON | `write_api_catalog()`, always written | n/a; a linkset object with no `schema_version` field |
| `.well-known/registry-manifest.json` | JSON | `write_legacy_registry_manifest_discovery()`, always written | `schema_version: registry-manifest-discovery/v1` |

The `index.json` structure contains the schema version, digest metadata, top-level
artifact URLs, and arrays for per-profile, per-schema, per-policy, and per-offering
documents.
Source:
[`crates/registry-manifest-cli/src/main.rs`](../../../crates/registry-manifest-cli/src/main.rs)

Digest fields use `sha256:<hex>` values:

- `source_manifest_digest`: canonical digest of the typed `metadata.yaml` manifest after
  parsing. YAML comments, formatting, and mapping order do not affect this digest, but
  semantic manifest changes do.
- `package_digest`: canonical digest of the published package inventory. It covers the
  `source_manifest_digest` plus the sorted `artifacts` entries.
- `artifacts[].sha256`: content digest for each published metadata artifact listed in
  `artifacts`.

The `artifacts` inventory uses paths relative to `--output`, records each artifact's media type,
and excludes `index.json` because it contains the package digest. Discovery documents under
`.well-known/` are also excluded because they may be written under a separate `--site-root`
while still pointing at the same `/metadata/index.json` entry point.

Publish bundles follow the same additive compatibility rule. A future producer may add
new artifact files, new typed index links, and new `artifacts[]` entries without breaking
beta-era readers. Readers must consume the artifact paths and index links they understand
and ignore unknown top-level index members or artifact metadata members. The
`package_digest` covers the complete sorted `artifacts` inventory, so adding an artifact
intentionally changes the package digest. Artifacts that describe the bundle digest, such
as a future `provenance.jsonld`, must avoid a circular digest dependency by either
describing the source manifest digest, describing a separately defined pre-provenance
inventory, or being excluded by an explicitly versioned future digest rule.

Minimal example shape:

```json
{
  "schema_version": "registry-manifest-index/v1",
  "source_manifest_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "package_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  "artifacts": [
    {
      "path": "metadata.yaml",
      "media_type": "application/yaml",
      "sha256": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    },
    {
      "path": "catalog.json",
      "media_type": "application/json",
      "sha256": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    }
  ],
  "manifest": "/metadata/metadata.yaml",
  "catalog": "/metadata/catalog.json",
  "evidence_offerings": "/metadata/evidence-offerings.json",
  "evidence_offering_documents": [],
  "dcat": "/metadata/dcat.jsonld",
  "dcat_profiles": [],
  "service_catalogues": [
    {
      "id": "cpsv-ap",
      "version": "3.2.0",
      "url": "/metadata/cpsv-ap.jsonld",
      "aliases": ["/metadata/cpsv-ap"],
      "media_type": "application/ld+json"
    }
  ],
  "shacl": "/metadata/shacl.jsonld",
  "schemas": [],
  "form_schemas": [
    {
      "form": "child-support-review-form",
      "url": "/metadata/forms/child-support-review-form/schema.json"
    }
  ],
  "profiles": [],
  "application_profiles": [
    {
      "id": "cpsv-ap",
      "version": "3.2.0"
    }
  ]
}
```

## Golden fixture coverage

The test suite in
[`crates/registry-manifest-core/tests/metadata_core.rs`](../../../crates/registry-manifest-core/tests/metadata_core.rs)
asserts exact output for the following renderer and profile combinations.
These golden files live under `crates/registry-manifest-core/tests/fixtures/golden/`.

| Golden file | Renderer | Profile |
| --- | --- | --- |
| `example-civil-registration.catalog.json` | `render_catalog()` | `example-civil-registration` |
| `example-civil-registration.base-dcat.json` | `render_base_dcat()` | `example-civil-registration` |
| `example-civil-registration.breg-dcat-ap.json` | `render_breg_dcat_ap()` | `example-civil-registration` |
| `example-civil-registration.shacl.json` | `render_shacl()` | `example-civil-registration` |
| `example-social-benefits.enrollment.schema.json` | `render_entity_schema_draft_2020_12()` | `example-social-benefits` |
| `example-benefits-sync.ogc-records-items.json` | `render_ogc_records_items()` | `example-benefits-sync` |

## Adopter-owned modules

Describe a real data service through existing `dataServices` and its actual
`servesDatasets` references. A worker or another non-data module can use
optional static `modules` metadata instead:

```yaml
modules:
  - id: renewal-worker
    title: Renewal reminder worker
    description: Prepares reminder requests for the licensing application.
    documentationUrl: https://example.org/renewal-worker
```

Each module has an `id` unique within `modules` and a non-empty `title`.
`description` and the absolute HTTP(S) `documentationUrl` are optional.
Titles and descriptions use the existing localized-text form. The catalog
JSON renders these descriptions separately under `modules`; they do not
become DCAT data services or introduce datasets.

Manifest inclusion is optional descriptive metadata. Generation is offline:
it performs no health probe, registration, authentication, outbound request,
or runtime capability enforcement. An entry neither certifies availability
nor grants access, and a module remains usable without one. Omit operational
URLs, live status, credentials, and claimed capability enforcement.
