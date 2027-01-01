# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.63.0]

- Registry Stack beta-77 packages Registry Manifest 0.63.0.

- The metadata schema requires `servesDatasets` on each data service, with at
  least one dataset and no repeats, as the compiler already did. An editor now
  marks the mistake, and `registry-manifest validate` says how to repair a
  missing, repeated or unknown dataset link.

## [0.62.0]

- Registry Stack beta-76 packages Registry Manifest 0.62.0.

## [0.61.0]

- Registry Stack beta-75 packages Registry Manifest 0.61.0.

- BREAKING: `visibleWhen` on form sections and form fields is removed and
  refused, and compiled metadata no longer carries it. Delete it. Enforce the
  condition where the data is written, for a Base Registry Engine register with
  `allowedWhen` or `requiredWhen` on the governed field. Then run
  `registry-manifest validate metadata.yaml`.

  ```yaml
  # Before, on a Manifest form field
  visibleWhen: { field: marital-status, equals: married }
  ```

  ```yaml
  # After, on the Base Registry Engine field that stores the answer
  allowedWhen: { field: marital-status, equals: married }
  ```

## [0.60.0]

- Registry Stack beta-74 packages Registry Manifest 0.60.0.

- Add experimental `registry-manifest xroad plan`, `diff` and `apply` for
  existing X-Road 8 subsystems. Preview REST registration offline from DCAT
  and OpenAPI, compare it with the Connector and approve only missing additions
  to a disabled service. Credentials, activation and access grants remain
  outside the metadata. See the [operator guide](docs/reference.md#x-road-8-connector-registration-experimental).

- BREAKING: datasets that omit `policy` no longer receive a fabricated default
  `odrl:Offer` proposing unconstrained `odrl:use` (which v0.59.0 synthesized as
  `#policy-<id>-offer`). `CompiledDataset.policy` is now
  `Option<CompiledDatasetPolicy>`, `render_base_dcat`, `render_breg_dcat_ap`,
  `render_cpsv_ap`, and BReg's projected `dcat.jsonld` emit `odrl:hasPolicy`
  only for datasets with an authored `policy`, `render_policy_collection`
  includes only authored policies (`@graph: []` when none are authored), and
  `render_dataset_policy_document` returns `None` when a dataset declares no
  policy. `registry-manifest render --artifact-format policy --dataset <id>`
  refuses a dataset without an authored policy, and `registry-manifest publish`
  omits `policies.jsonld`, `policies/`, the `policies` and `policy_documents`
  keys in `index.json`, and the `policies` item in `.well-known/api-catalog`
  when no dataset declares a policy (cleaning stale policy files on
  re-publication). An absent offer makes no statement about terms and grants
  no access. Migrate from 0.59 in this order.

  1. Upgrade readers of `index.json` and `.well-known/api-catalog` to accept
     missing `policies` and `policy_documents` and absent policy files.
  2. Author explicit `policy` blocks only for datasets with approved terms.
     Regenerate DCAT, BRegDCAT-AP and CPSV-AP in an empty staging directory.
     Republish the complete bundle to retire any old offers.
  3. Rebuild affected [BReg packages](../breg/CHANGELOG.md) and review the
     changed compiled revisions. Update approved pins and dependent source
     exports. Rebuild and verify any Discovery package before activating it.

- Added an offline, bounded DCAT 3 JSON-LD catalog reader
  (`registry_manifest_core::dcat_reader::parse_dcat_catalog`) and
  `registry-manifest validate-dcat <FILE> --document-url <URL> [--format human|json]`
  that expands inline contexts with `oxjsonld`, refuses remote `@context` URLs
  and `@import`, validates `@base`, and normalizes catalogs, publishers,
  datasets, and data services deterministically.

- Added offline OpenAPI 3.0 and 3.1 contract extraction and projection
  (`registry_manifest_core::openapi::extract_public_openapi` and
  `select_public_openapi`) and
  `registry-manifest select-openapi <FILE> --operation <OPERATION_ID>... [--server <URL>]`
  to project selected operations, transitive local `#/components/...`
  dependencies, and referenced security schemes while removing example annotations.
  Keep response links only when they point to a selected operation by ID or
  exact local path reference.
  Preserve the schema dialect and include local `$dynamicRef` pointer targets and
  mapped discriminator schemas. Preserve literal schema values
  in `const`, `enum` and `default` and literal arguments in response links.

## [0.59.0]

- Registry Stack beta-73 packages Registry Manifest 0.59.0.

## [0.58.0]

- Registry Stack beta-72 packages Registry Manifest 0.58.0.

## [0.57.0]

- Registry Stack beta-71 packages Registry Manifest 0.57.0.

## [0.56.1]

- Registry Stack beta-70 packages Registry Manifest 0.56.1.

## [0.56.0]

- Registry Stack beta-69 packages Registry Manifest 0.56.0.

## [0.55.1]

- Registry Stack beta-68 packages Registry Manifest 0.55.1.

## [0.55.0]

- Registry Manifest 0.55.0 is packaged with Registry Stack beta-67.

## [0.54.0]

- No user-visible product changes in this release.

## [0.53.0]

- No user-visible product changes in this release.

## [0.52.0]

- No user-visible product changes in this release.

## [0.51.0] - 2026-12-03

- No user-visible product changes in this release.

## [0.50.0] - 2026-12-01

- No user-visible product changes in this release.

## [0.49.0] - 2026-12-01

- BREAKING: Metadata and profile descriptors use apiVersion and kind envelopes with camelCase members. Migration: replace schema_version with the ManifestMetadata or ManifestProfile apiVersion and kind, rename authored snake_case members to camelCase, and use externalReference for external_ref.

## [0.48.0] - 2026-11-23

- No user-visible product changes in this release.

## [0.47.0] - 2026-11-20

## [0.46.0] - 2026-11-08

## [0.45.0] - 2026-11-03

- BREAKING: `registry-manifest` adopts the shared report envelope. Machine-readable
  reports gain `version`, being the binary version, and their members now run
  `ok`, `command`, `status`, `apiVersion`, `kind`, flat members, `version` and
  `diagnostics`.

- BREAKING: A filesystem failure exits 3 with status `operational-failure` and
  code `manifest.io-failure`. It exited 1 with `manifest.operation.refused`. A
  refused destination still exits 1.

## [0.44.0] - 2026-10-27

- `registry-manifest validate` and `validate-profiles` read an optional
  `check-acceptances.yaml`. An exact, reasoned acceptance keeps its warning
  visible while allowing `--deny-warnings` to pass; errors remain refusals.

- BREAKING: `render` selects its artifact with `--artifact-format`; report
  `--format` does not apply to artifact stdout. `publish` writes its bundle to
  `--output` and can emit a separate human or JSON report. Replace `render
  --format <artifact>` with `render --artifact-format <artifact>`, `publish
  --out <directory>` with `publish --output <directory>`, and `--json` with
  `--format json`. Retired spellings are refused before file reads or writes
  and name their replacement.

## [0.43.0] - 2026-10-21

- BREAKING: metadata display fields use the shared display-text rules, and
  checked definition namespaces reject identifiers differing only by `-` versus
  `_`. Equivalent peer labels produce warnings. Run metadata and profile
  validation before upgrading; see [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).

- BREAKING: profile descriptor names, descriptions, and unsupported-mapping explanations
  now reject prohibited display controls and Unicode noncharacters, with the
  same rule in the reader and editor schema. Remove the prohibited character
  from the field named by the diagnostic; supported multilingual shaping and
  direction marks remain valid.

## [0.42.0] - 2026-10-20

- No user-visible product changes in this release.

## [0.41.0] - 2026-10-13

- No user-visible product changes in this release.

## [0.40.0] - 2026-10-11

### Changed

- BREAKING: the multi-word values a metadata manifest authors are spelled in
  kebab-case (CFG-NAME-2): the ten multi-word `required_gates` words, the
  `allowed_outputs` word, `access_rights`, `update_frequency`, `status`, and
  the fulfillment modes. The old spelling is refused and the refusal names the
  new word. Migration: see [`release/notes/config-conventions/manifest.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/manifest.md).
- BREAKING: an entity that repeats a relationship `name`, or lists the same
  `identifiers` item twice, is refused with `config.duplicate-id` at the
  repetition. Both were accepted before: the later relationship shadowed the
  earlier one in the rendered IRIs. Migration: rename or remove the duplicate.
- BREAKING: `registry-manifest` reads a metadata manifest and a profile
  descriptor through the shared Registry Stack YAML reader, and reports every
  finding in the shared shape: `error[code] file:line:col /pointer`, the
  message, `next:` with the fix, and a summary line. It printed the first
  failure as one line. A finding names its member by JSON Pointer, line, and
  column, and never repeats a configured value. Migration: a script that
  matched the previous line should match the diagnostic code instead.
- BREAKING: the finding codes are renamed. A manifest refused by
  `registry_manifest_core::validate_manifest` reports one code per condition
  instead of `metadata.manifest.validation_failed`, from
  `manifest.metadata.duplicate-value`, `unknown-reference`, `missing-member`,
  `empty-value`, `invalid-id`, `invalid-url`, `invalid-iri`,
  `invalid-vocabulary-prefix`, `invalid-digest`, `policy-hash-mismatch`,
  `policy-not-canonicalizable`, `too-many-items`, `unsupported`, and
  `invalid-value`. A repeated id in `profiles`, `evaluation_profiles`,
  `requirements`, `evidence_types`, `authorities`, `public_services`,
  `data_services`, `distributions`, `forms`, `datasets`, or `codelists` is
  refused while the manifest is read, with `config.duplicate-id` at the
  copy's `id`. A repeated id the reader does not catch (an ecosystem binding's
  id and version, and the ids and names nested inside a dataset, form,
  requirement, or public service) answers `config.duplicate-id` too, at the
  copy's `id` or `name`; `duplicate-value` remains for every other repeated
  value. `registry_manifest_core::ValidationCondition::DuplicateId` is the new
  condition. Migration: a script that matched `manifest.metadata.duplicate-value`
  for a repeated id matches `config.duplicate-id`. The others:

  | Before | Now |
  |---|---|
  | `metadata.manifest.version_unsupported` | `manifest.metadata.unsupported-version` |
  | `metadata.profile.runtime_key_present`, or `metadata.manifest.parse_failed` naming runtime-only keys | `manifest.metadata.runtime-only-key` |
  | `metadata.manifest.parse_failed` naming secret-bearing keys | `manifest.metadata.secret-bearing-key` |
  | `metadata.manifest.file_not_found` | `manifest.metadata.missing-file` (exit 3) |
  | `metadata.manifest.parse_failed`, `metadata.profile.parse_failed`, `metadata.profile.fixture_parse_failed` | `yaml.syntax`, `config.unknown-key`, `yaml.duplicate-key`, or another reader code |
  | `metadata.manifest.too_large`, `metadata.profile.too_large` | `yaml.too-large` |
  | `metadata.manifest.aliases_unsupported`, `metadata.profile.aliases_unsupported` | `yaml.anchor`, `yaml.alias` |
  | `metadata.profile.version_unsupported` | `config.unknown-variant` at `/schema_version` |
  | `metadata.profile.id_missing` | `config.missing-key` or `config.invalid-value` at `/profile/id` |
  | `metadata.profile.version_missing` | `config.missing-key` or `manifest.profile.empty-value` at `/profile/version` |
  | `metadata.profile.supported_input_artifacts_missing`, `conformance_checks_missing`, `fixtures_missing` | `manifest.profile.empty-list` |
  | `metadata.profile.id_mismatch` | `manifest.profile.id-mismatch` |
  | `metadata.profile.descriptor_missing` | `manifest.profile.no-descriptors` |
  | `metadata.profile.directory_read_failed` | `manifest.profile.missing-directory`, `not-a-directory`, or `unreadable` (exit 3) |
  | `metadata.profile.fixture_missing` | `manifest.profile.missing-fixture`, or `manifest.profile.unreadable` (exit 3) |
  | `metadata.profile.file_not_found` | `manifest.profile.unreadable` (exit 3) |
  | `metadata.profile.claim_missing`, `required_concept_missing`, `identifier_missing`, `cardinality_mismatch`, `codelist_mismatch` | `manifest.profile.claim-missing`, `required-concept-missing`, `identifier-missing`, `cardinality-mismatch`, `codelist-mismatch` |

  `manifest.profile.fixture-path-escapes` and `manifest.profile.invalid-range`
  are new refusals of a fixture path outside the profile directory (written
  with `..` segments, or reached through a link that resolves outside it) and
  a cardinality whose minimum exceeds its maximum. Migration: match the codes
  in the right-hand column.
- BREAKING: exit codes follow the shared check contract. `validate` and
  `validate-profiles` exit 0 when nothing is refused, 1 when something is (or
  a warning is reported under `--deny-warnings`), 2 on a usage error, and 3
  when an input cannot be read; `render` and `publish` exit 1, 2, or 3 the
  same way. Every failure exited 1. Migration: treat exit 2 as a wrong
  command line and exit 3 as a missing or unreadable file.
- BREAKING: a manifest or descriptor refuses an explicit `null`
  (`config.null-value`) and `${...}` in text
  (`config.substitution-not-allowed`). Migration: delete a member written as
  `null`, and write text without `${`.
- BREAKING: a profile descriptor is read as a closed model, as a metadata
  manifest already was. It refuses a key it does not model
  (`config.unknown-key`), where it ignored one; it needs `schema_version`,
  `profile.id`, `profile.version`, `supported_input_artifacts`,
  `conformance_checks`, and `fixtures` (`config.missing-key`), where each
  defaulted to empty; `profile.id` is a local identifier, `upstream_url` a
  URL, each cardinality bound 0 or 1, a conformance check's `severity`
  `error` or `warning`, and a fixture's `expect` `valid`. Migration: delete
  `generator_command: null` from each `profile.yaml`, and correct each
  member a diagnostic names.
- A manifest or descriptor may hold up to 1 MiB; the bound was 64 KiB.
- `validate` and `validate-profiles` take `--format json`, which writes one
  `ManifestCtlReport` document on standard output
  (`products/manifest/examples/ctl-report/validate.json`), and
  `--deny-warnings`. `validate-profiles` warns with
  `manifest.profile.unlisted-file` about a YAML file under the profiles
  directory that is neither a descriptor nor a listed fixture.
- JSON Schemas for the metadata manifest and the profile descriptor are
  generated from the types the command line reads and published under
  `products/manifest/schemas`. `editors/configure.py manifest` maps them to
  the selected document and every `profile.yaml` below the project.
- BREAKING: `registry-manifest-core` no longer exports `render_entity_shacl`.
  Its only consumer was Registry Relay. Render the whole manifest with
  `render_shacl` instead.

## [0.39.0] - 2026-10-06

- `registry-manifest --version` prints the build version. Registry Manifest
  has no other user-visible change in this release.

## [0.38.0] - 2026-10-01

- Registry Manifest has no user-visible changes in this release.

## [0.37.0] - 2026-09-29

- Registry Manifest has no user-visible changes in this release.

## [0.36.0] - 2026-09-29

- Registry Manifest has no user-visible changes in this release.

## [0.35.0] - 2026-09-28

- Registry Manifest has no user-visible changes in this release.

## [0.34.0] - 2026-09-25

- Registry Manifest has no user-visible changes in this release.

## [0.33.0] - 2026-09-22

- Registry Manifest has no user-visible changes in this release.

## [0.32.0] - 2026-09-15

- Registry Manifest has no user-visible changes in this release.

## [0.31.0] - 2026-09-13

- Registry Manifest has no user-visible changes in this release.

## [0.30.0] - 2026-09-12

- Registry Manifest has no user-visible changes in this release.

## [0.29.0] - 2026-09-10

- Registry Manifest has no user-visible changes in this release.

## [0.28.0] - 2026-09-09

### Changed

- `datasets[].entities[].fields[].concepts` now refuses a term listed twice.
  Entries are compared after prefix expansion, so a CURIE and the absolute IRI
  it expands to are one entry, as are two prefixes bound to one namespace. Per
  RFC 3987 the comparison also folds the scheme and host, so two spellings that
  differ only there name one term, while path, query, and fragment case still
  separates two terms. The diagnostic names the expanded IRI and the position of
  the first occurrence.

### Compatibility

- Concept comparison folds case inside the comparison key only. Renderers
  publish the spelling the manifest was authored with, so a manifest that still
  validates keeps its exact typed canonical bytes and `source_manifest_digest`.
  A manifest that named one concept twice on a field now fails validation;
  remove the repeated entry before validating or republishing.

## [0.27.0] - 2026-09-07

### Added

- Documented the ordering and authority semantics of `fields[].concepts` in the
  Registry Manifest reference: the first entry is the generated property
  identifier rendered as SHACL `sh:path` and JSON Schema `x-concept-uri`, every
  entry is preserved in author order in catalog JSON, and an empty list falls
  back to a deterministic manifest URI. The reference also records what a
  concept reference does not do: it asserts no mapping between concepts, grants
  no access and triggers no safeguard, is not validated against the vocabulary
  it names, and is never resolved.
- Added `fixtures/semantic-concepts/aligned-person-concepts.metadata.yaml`, a
  non-normative example that binds one field to a PublicSchema term and to an EU
  SEMIC Core Person Vocabulary term without asserting equivalence, alongside a
  field with no concept and a field with one concept.

Generated output is unchanged. The tests added with this entry pin the existing
behavior.

## [0.26.1] - 2026-09-04

### Changed

- Registry Manifest has no user-visible format or rendering changes in this
  release.

## [0.26.0] - 2026-09-03

### Added

- Added optional canonical dataset IRIs and deliberate dataset release versions,
  plus first-class distributions linked to exactly one dataset and optionally
  to a serving data service, access URL, download URL, media type, format,
  title, description, and canonical IRI.
- DCAT output now renders declared `dcat:Distribution` resources,
  `dcat:distribution`, `dcat:accessService`, access and download URLs, media
  type, format, and `dcat:version` relationships.

### Compatibility

- Existing manifests that omit the new fields keep their exact typed canonical
  bytes and `source_manifest_digest`. An absent or empty top-level
  `distributions` collection is omitted before canonicalization.

### Changed

- BREAKING: every authored `data_services[]` entry must now list at least one
  existing dataset in `serves_datasets`. Add the datasets exposed by each
  service before validating or republishing an older manifest whose data
  service omitted this relationship.

## [0.25.0] - 2026-08-22

- No user-visible Registry Manifest format changes.

## [0.24.0] - 2026-08-21

- No user-visible Registry Manifest format changes.

## [0.23.0] - 2026-08-20

- No user-visible Registry Manifest format changes.

## [0.22.0] - 2026-08-14

- No user-visible Registry Manifest format changes.

## [0.21.0] - 2026-08-13

- No user-visible Registry Manifest format changes.

## [0.20.1] - 2026-08-12

- No user-visible Registry Manifest format changes.

## [0.20.0] - 2026-08-12

- BREAKING: `registry-manifest/v1` no longer reserves the `registry_relay`
  vocabulary prefix or expands it to the retired Registry Relay V1 namespace.
  Replace those compact identifiers with absolute IRIs, or declare
  `vocabularies.registry_relay` with an institution-owned active HTTP(S)
  namespace, then validate and republish the rendered metadata.

## [0.19.0] - 2026-08-11

- No user-visible Registry Manifest format changes.

## [0.18.0] - 2026-08-09

- No user-visible Registry Manifest changes.

## [0.17.0] - 2026-08-07

- BREAKING: `registry-manifest/v1` no longer accepts the top-level
  `federation` block after Registry Notary's retirement. Remove that block
  before validating with v0.17.0 or later. `access.kind` is now an open
  vocabulary, and the retired `registry-notary` kind no longer receives
  product-specific validation.

## [0.16.3] - 2026-08-01

- No user-visible Registry Manifest changes. The v0.16.2 workflow stopped at
  an unpublished draft before public image promotion. Install v0.16.3.

## [0.16.2] - 2026-08-01

- No user-visible Registry Manifest changes. This release fixes forward from
  the v0.16.1 tag workflow, which stopped after creating an unpublished empty
  draft. Install v0.16.2; no final v0.16.1 images, assets, or documentation
  were published.

## [0.16.1] - 2026-08-01

- No user-visible Registry Manifest changes. This release fixes forward from
  the v0.16.0 tag workflow, which failed before any job or public write.
  Install v0.16.1; no final v0.16.0 images, assets, or documentation were
  published.

## [0.16.0] - 2026-08-01

- No user-visible Registry Manifest changes.

## [0.15.2] - 2026-07-28

- No user-visible Registry Manifest changes. This release fixes forward from
  the incomplete v0.15.1 publication.

## [0.15.1] - 2026-07-28

- No user-visible Registry Manifest changes. This release fixes forward from
  the failed v0.15.0 publication workflow.

## [0.15.0] - 2026-07-28

- No user-visible Registry Manifest changes.

## [0.13.0] - 2026-07-25

- No user-visible Registry Manifest changes.

## [0.12.2] - 2026-07-20

- No user-visible Registry Manifest changes. This release fixes forward from
  the incomplete v0.12.1 publication.

## [0.12.1] - 2026-07-20

- No user-visible Registry Manifest changes. This release fixes forward from
  the incomplete v0.12.0 publication.

## [0.12.0] - 2026-07-19

- No user-visible Registry Manifest changes.

## [0.11.0] - 2026-07-18

- No user-visible Registry Manifest changes.

## [0.10.0] - 2026-07-17

### Changed

- BREAKING: source-manifest and policy digests now use the shared RFC 8785
  canonical JSON implementation. Object names are ordered by UTF-16 code units
  and numbers use ECMAScript finite binary64 serialization; integer values that
  cannot be represented exactly are rejected. Digests can therefore change for
  manifests containing numeric values or non-ASCII object names even when the
  semantic manifest is unchanged.

### Release Notes

- Regenerate and republish rendered metadata and every digest-bound artifact
  with the v0.10.0 toolchain. Do not carry a v0.9.0 manifest or policy digest
  into a v0.10.0 project. Encode exact identifiers outside the safe binary64
  integer range as strings.
- Registry Manifest remains unpublished on crates.io. Consumers of the v0.10.0
  stack must pin the v0.10.0 Registry Stack source ref.

## [0.9.0] - 2026-07-10

### Added

- Added standalone fuzz workspaces for metadata-manifest YAML and rendered
  artifact JSON, with seed corpora and nightly smoke execution.

### Changed

- BREAKING: metadata manifests now reject unknown keys at every supported
  object boundary. Extensions must use the documented extension points instead
  of relying on silently ignored fields.
- A present but unsupported core `schema_version` now fails validation rather
  than being accepted as though it were the current schema.

### Fixed

- Exposed the Manifest CLI implementation through its library entry point so
  the CLI binary and fuzz targets exercise the same parsing and validation
  path.

### Release Notes

- Registry Manifest remains unpublished on crates.io. Consumers of the v0.9.0
  stack must pin the v0.9.0 source ref and migrate any ad hoc unknown keys to
  documented extension fields before validation.

## [0.2.1] - 2026-06-21

### Added

- Governed Evidence Gateway metadata validation, including evidence-pack binding
  metadata, policy metadata, shared ODRL/PDP terms, and optional
  evidence-offering `attestation_id`.
- ITB SEMIC smoke validation hardening for standards profile checks.

### Changed

- Documentation now reflects the beta-3 manifest surface and uses release-pinned
  owner-source links.

### Release Notes

- The workspace crates remain `publish = false`; beta-3 consumers pin the exact
  source SHA rather than a crates.io artifact.

## [0.2.0] - 2026-06-12

### Added

- **Manifest format version markers** (`manifest_format` and `manifest_format_version` fields) written into validated manifests, making the format contract machine-readable (PR #14, issue #12).
- **Runtime-only key rejection**: unknown keys in manifests are now rejected at parse time without requiring `deny_unknown_fields` in serde; keys that would only be meaningful at runtime are flagged explicitly (PR #18, issue #16).
- **Federation JWKS URI** field permitted in metadata manifests, enabling cross-registry identity federation (commit `2d3b605`).
- **Metadata package digests** recorded in validated output manifests (commit `d2fe36a`).
- **Federated evaluation manifest schema** (commit `450b7e3`).
- **CPSV-AP manifest contract** for CPSV-AP service catalog interoperability (commit `3b33657`).
- **API catalog discovery** published via `publish` subcommand (commit `9be4f82`).
- **Contract kernel check** script (`scripts/check-contract-kernel.sh`) for CI gate use (PR #5).
- **Manifest extension policy** documented in `docs/reference.md`; rules for permitted vs. prohibited manifest extensions codified (PR #18, issue #16).

### Changed

- **Manifest markers kept out of standards profiles**: format version markers are injected only into the registry manifest output, never into standards-body profile documents (PR #14, issue #12).
- **Manifest paths resolved before repo checkout** in the publish flow to prevent path confusion on clone (PR #5, commit `29c019b`).
- **Registry Notary rename propagated** throughout manifest field names and documentation (PR #3).
- **CLI `publish` now scopes output to `--out` by default**; `--site-root` added for multi-tenant deployments (commit `8c8e45b`).
- **Hardened manifest validation and publishing**: stricter field validation, tighter type constraints, and additional security-audit-driven checks introduced across core and CLI (PR #4).
- **OGC Records helpers narrowed**: previously public but unused helpers in the core crate are now crate-private (commit `a998689`).
- **`serde_yml` replaced by `serde_yaml_ng`** to track the maintained fork (commit `7dc0b90`).

### Fixed

- **Filtered metadata codelists pruned correctly**: codelists excluded by a filter profile were still appearing in rendered output; they are now removed (PR #10, commit `a893511`).
- **Standards profile documents no longer receive manifest markers** injected during the validation pass (PR #14, issue #12).
- **JWKS URI documentation corrected** in `docs/reference.md` (PR #14, issue #13).
- **CLI reference and validate/render examples corrected** in documentation (commit `a2e648a`, issue #9).
- **Registry witness validation and audit CI** repaired after the 0.1.2 audit batch (PR #2, commit `016489e`).

## [0.1.2]

See release tag `v0.1.2`.
