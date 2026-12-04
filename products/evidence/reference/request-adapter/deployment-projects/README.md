# Closed Evidence bundle references

The DHIS2 Tracker, OpenCRVS family, and protected-read bundles are closed
conformance snapshots. Each pairs a sealed bundle and its checksum inventory
with the current runtime configuration format. Keep each snapshot and its
checksum inventory in sync when updating the reference formats. The
[v0.52.0 upgrade fixture](../../../fixtures/upgrades/v0.52.0/protected-read-evidence/)
retains the original protected-read manifest and codelist.

## Start an editable project

Use the [standalone Evidence example](../../../examples/standalone/README.md)
for a complete editable project, including a residence-region assertion.
For provider-specific source integration, start with the
[DHIS2 Tracker recipe](../../../source-recipes/dhis2-tracker/README.md) or the
[OpenCRVS event search recipe](../../../source-recipes/opencrvs-event-search/README.md).
Recipes supply source integration assets. Define and review your own assertions,
target authority, and fixtures in the editable project. Follow the
[authoring configuration guide](../../authoring-projects/CONFIG.md) and
[production build workflow](CONFIG.md#authoring-and-production-build-workflow)
to check, test, and package your project.

## Conformance snapshots

- [`dhis2-tracker-evidence/`](dhis2-tracker-evidence/) resolves one tracked
  entity by an exact reference and supports adult status from the configured
  date-of-birth attribute and professional licence status as an active-licence
  boolean plus a bounded expiry category.
- [`opencrvs-family-evidence/`](opencrvs-family-evidence/) resolves one
  registered birth event and supports adult status, exact registered-parent
  confirmation, and bounded registered-parent identification.
- [`protected-read-evidence/`](protected-read-evidence/) resolves
  one record through a protected, scoped, read-only registry API of the shape
  historical Registry Relay V2 releases used, and supports residence region as
  a coarse controlled code mapped from the register's own code.

## Other packaged references

- [`sqlite-extract-evidence/`](sqlite-extract-evidence/) answers professional
  licence status from one reviewed statement over a published, read-only
  SQLite extract, without an outbound source credential or network request.
- [`public-check-evidence/`](public-check-evidence/) is the packaged form of the
  public certificate check example: it answers the unauthenticated
  `POST /v1/public-check` route for one certificate from its number and check
  code, and activates the check through a committed target authority. Unlike
  the others, it is packaged under the `local` assurance profile with loopback
  endpoints, because it is the example's own package and tests serve the
  example on one machine; a deployment packages its own target with a
  deployable profile and HTTPS hosts.

Every hostname, issuer, identifier, and fixture value is synthetic. `.example`
hosts must be replaced during deployment. Secret files are referenced only by
logical names and must be independent, owner-only files beneath the configured
secret root. No credential value belongs in a bundle, command argument, test
fixture, snapshot, or diagnostic.

## Security boundary

Rust still owns authentication, authorization, durable per-stage access audit,
the closed single or search-then-fetch acquisition, fixed transport authority,
credentials, call ceilings, limits, output validation, audience-scoped entity
references, signing, and disclosure audit.
Scripts are reviewed and trusted but remain deterministic and unable to
perform I/O.

Every project declares `responseFormats: [signed-jws]` at the bundle level and
on every grant, so they release only signed flattened JWS. That is the
production-shaped default: unsigned output is a development convenience that a
deployment must enable deliberately in both places.

Relationship derivation may compare one authorized candidate with a complete
relationship set from one uniquely resolved authoritative record. It may not
retrieve a broad candidate set, score candidates, choose a best match, or turn
an unresolved or partial result into `false`.

The family project's `reference_namespace` and
`relationship_set_contract` facts come from closed source adapter parameters.
Comparing them with closed requirement parameters proves startup agreement
between two reviewed bundle sections. It does not prove that the provider
returned either value. Governance must separately establish that returned
references belong to the declared namespace and that the configured fields are
complete for the declared relationship contract. If a provider's namespace or
contract varies by record, extraction must derive and validate that value from
projected provider data instead of copying a bundle constant.

When reviewing a source for your editable project, apply the
[provider prerequisites](CONFIG.md#provider-prerequisites). A source that cannot
distinguish zero, one, and multiple matches in one bounded request is not a
Version 1 integration even if its JSON can otherwise be mapped by Rhai.

[`CONFIG.md`](CONFIG.md) defines the Version 1 configuration vocabulary,
ownership split, enumerations, and optionality. [The fixture contract](https://docs.registrystack.org/reference/evidence-fixtures/)
defines the executable fixture vocabulary and exact comparison rules. Those
two references are normative for these projects; the project READMEs explain
only deployment-specific choices.
