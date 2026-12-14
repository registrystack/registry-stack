# Discovery guidance

This guide covers `registry-discovery`, `registry-discoveryctl`,
`registry-discovery-profile`, and Discovery product material. Client work also
follows [client guidance](../../crates/CLIENTS.md).

Discovery is a curated index of public provider advertisements. Origin
provenance, a valid profile, and a resolved selection establish no provider
trust or caller authority. The relying application accepts the endpoint under
its own trust configuration. Evidence consumers invoke the native Evidence
client. Other applications use the selected provider's own API. Discovery
carries no credentials and proxies no native operation.

Public DCAT 3 (`dcat-jsonld`) and Eclipse DSP 2025-1 (`dsp-2025-1`) origins
supply public data service, connector, and dataset metadata through the same
offline packaging path. Only the catalogue routes include ordinary data
services and DSP connectors; Evidence routes stay Evidence-only. OpenAPI
contracts are extracted only when explicitly approved in `origins.yaml`
`contracts`. DSP responses are validated offline against pinned Draft 2019-09
schemas and pinned JSON-LD 1.1 contexts under `dsp/2025-1-err2/`. The DCAT 3
JSON-LD 1.1 named-graph export isolates claims by origin while preserving IRIs
and never emits ODRL offers, policies, or continuation URLs. A listing supplies
no offer or permission.

`registry-discovery-profile` owns the closed v1 provider publication model
used by Evidence. The immutable published v1alpha1 resources validate
historical Evidence and Relay fixtures offline. Live publication and index
readers require v1. Origins, mappings, index records, revisions,
queries, and client handoff belong outside that crate. The profile's pinned
JSON-LD context is a local contract resource; parsing does not fetch contexts,
expand RDF, resolve remote references, or merge graphs.

`discoveryctl package` builds index packages outside the serving runtime,
fetching only exact operator-approved origins within fixed bounds. A failure
leaves an existing output untouched. The runtime verifies the shared package
envelope and consumes only index bytes bound to its recorded file digest.
The runtime serves one immutable index until restart. Keep records scoped to
their origin, preserve exact capability pairs and mapping provenance, and
reject ambiguous selection. Evidence matching retains the complete AND-list.
Persisted selections remain inert and require current local acceptance;
provenance renewal must not silently accept changed service semantics.

Use [profile/README.md](profile/README.md) for the publication profile and
its ownership and identity rules,
`contracts/standards-profile.yaml` for precise alignment claims, and relevant
rows of `contracts/security-invariant-matrix.yaml` and
`contracts/security-test-traceability.yaml` for refusal tests. Standards
alignment is a selected subset, not a full DCAT-AP conformance claim.
`catalogRevision` binds the normalized semantic projection, not timestamps or
every byte of a rebuilt index.

Select focused tests in the changed crate, then the applicable product gate
from the monorepo root:

```sh
products/discovery/scripts/check-contracts.sh
products/discovery/scripts/test-http.sh
(cd docs/site && npm run check:tutorial:discovery)
```

The contract gate checks publication artifacts and traceability. HTTP tests
exercise runtime queries, and their native journey proves selection, explicit
local acceptance, and native-client handoff. The tutorial gate replays the
published adopter tutorial from a copy of the checkout. Keep that composition straightforward:
one metadata selection, an explicit application trust decision, then the
existing native client, without a new proxy or trust service.
Profile changes affect Evidence publication, so verify its projection. Keep
query values, full descriptions, origin documents,
credentials, and subject data out of problems, logs, and traces.
