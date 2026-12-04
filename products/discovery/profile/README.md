# Provider-publication profile

The published resource is a JSON-LD document whose `@context` is exactly
`https://registrystack.org/discovery/context/v1`. Implementations must
package and serve the bytes produced by `registry-discovery-profile`; they must
not assemble a live response or dereference the context.

The document is one `dcat:Catalog` JSON object holding `dcat:DataService`
entries, served as
`application/ld+json;profile="https://registrystack.org/discovery/profile/v1"`.
The closed `registry-discovery-v1` shape covers Evidence advertisements.
The context defines Registry extension terms under
`https://registrystack.org/discovery/vocab/v1#`.
Parsing is closed: it refuses an alternative or remote context, an unknown
field, a graph form, an import, a link, a schema, or a shape. The runtime uses
strict Rust types and performs no RDF expansion, graph merging, SPARQL, or
network I/O. The selected DCAT and Registry extension terms are pinned in
`../contracts/standards-profile.yaml`.

Duplicate JSON members are rejected before deserialization, identifier arrays
must be sorted and unique, and identifiers compare as exact Unicode code points
after JSON unescaping. Labels, URLs, and role values never gain trust or
routing meaning through normalization. Canonical output is RFC 8785 JSON with
one trailing newline.

`publisherId`, `operatorId`, `registryAuthorityId`, `legalIssuerId`, and
`technicalProviderId` are optional public identifiers. They stay distinct,
describe neither trust nor authorization, and are derived by each product from
roles it already owns; the profile does not require a role a product lacks.
This profile describes provider publication only. It does not own origins,
fetched-byte digests, index records, mappings, revisions, HTTP routes, query
filters, native clients, or provider routing.

In an index service record, `semanticClassIds` and `operationFamilyIds` must be
empty arrays and `evidenceTypeIds` must be non-empty.

The immutable v1alpha1 context, schema, and SHACL resources cover historical
Evidence and Relay advertisements. Their offline oracles use the top-level
description and RDF fixtures through `validate_profile_rdf.py` and
`test_standards_oracle.py`. The v1 fixtures are in the `v1/` subdirectories.
The stable schema, Rust parser, and `test_standards_v1.py` check those fixtures.
Live inputs require the stable context and profile identifiers.

The v1 schema describes the closed Evidence-only shape. The Rust profile crate
also applies the shared `DisplayText` rule to `title` and `description`. It
refuses bidirectional embedding, override, and isolate controls, line and
paragraph separators, U+FEFF, and Unicode noncharacters while accepting the
multilingual shaping and direction characters U+00AD, U+061C, U+200B to
U+200F, and U+2060. The parser also enforces URI shape, HTTPS endpoints
(loopback only for local tests), fixed upper bounds, and capability closure.
