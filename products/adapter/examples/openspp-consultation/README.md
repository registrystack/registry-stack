# Read an OpenSPP individual’s registration status

This example exposes two read-only GovStack Consultation operations. Each uses
the same exact OpenSPP API v2 read. The response contains the supplied external
ID and one Boolean, `active`. This is registration status. Eligibility for a
programme requires a separate decision.

## Try it offline

From the Registry Stack root with `rstack` 0.60.0 and Adapter installed, run

```sh
example=products/adapter/examples/openspp-consultation
pack=products/adapter/packs/openspp-api-v2/pack.yaml
rstack adapter check "$example/project.yaml" --pack "$pack" --runtime-config "$example/runtime.example.yaml" --fixtures "$example/fixtures/exact-reads.yaml"
rstack adapter compile "$example/project.yaml" --pack "$pack" --check
rstack adapter fixtures replay "$example/project.yaml" --pack "$pack" --fixtures "$example/fixtures/exact-reads.yaml"
```

The six cases intercept twelve upstream exchanges. Replay checks that source
403, 404, 409 and a mismatched identifier all map to the same 502 problem code.
The [HTTP test](../../../../crates/registry-adapter/tests/consultation_builtin_served.rs)
also compares the response bodies apart from the trace ID and checks that
private upstream details stay out of the response, journal and error log.

The [generated OpenAPI](generated/openapi.json)
describes Retrieve and Lookup under `/govstack/registries`. An approved caller can use
`POST /v1/collections/individuals/lookup` with this synthetic request.

```json
{"selector":"by-external-id","values":{"recordId":"SPP-001"}}
```

The corresponding successful response has this shape.

```json
{"recordId":"SPP-001","data":{"active":true}}
```

## Configure a deployment

1. In [project.yaml](project.yaml) replace `test_national_id` with your single approved
   OpenSPP ID type code. Check that the identifier system is exactly
   `urn:openspp:vocab:id-type#<code>` and values are unique. Other vocabularies, internal
   database IDs and scalar-only identifiers require another mapping. Replace the example
   registry identifier. Recheck the project and regenerate its contract and fixtures.
2. In [runtime.example.yaml](runtime.example.yaml) replace the placeholder origins, issuer,
   dedicated audience, authorized clients, private host range and secret references.
   Configure the PostgreSQL journal. Grant the OpenSPP OAuth application `individual:read`.
   The Adapter posts client credentials in the form body and relies on granted scopes.
   Keep the application specific to the deployment and approved purpose. OpenSPP evaluates
   consent for this application. Individual Adapter caller identity and purpose do not
   propagate to OpenSPP. Use this pattern only where that delegation is appropriate.
3. Authorize Adapter readers separately. The example profile requires `records.read`.
   Inspect `GET /v1/capabilities` with the intended caller before a synthetic read.
   An advertised operation does not guarantee access to any individual.
   Keep identifiers out of access logs at every hop, including the upstream URL path.

The [pack](../../packs/openspp-api-v2/pack.yaml) calls the exact
`GET /api/v2/spp/Individual/{system|value}?_elements=active` route with escaped
components. OpenSPP can also return identifiers. The mapping checks exactly one
matching system and value pair and discards all other fields. It neither searches
nor lists people. This shape was exercised locally with OpenSPP on Odoo 19 and
synthetic records. No OpenSPP release is certified.

Lookup accepts 1 to 128 characters and Retrieve permits up to 256. Both require
a key representable by the Adapter's record path. A Lookup such as `REG:100`
returns a local 404 without contacting OpenSPP. Source 403, 404, 409, withheld
status and mismatched records yield the same generic 502 problem apart from the
trace ID. Treat these results as **unknown**. Do not infer absence or inactivity,
or retry blindly. A repeated OAuth 401 after renewal requires an operator to
check the application credentials. Only a successful Boolean `false` means inactive.

## Publish one operation for discovery

Project the public OpenAPI contract for Lookup alone and render the standard
DCAT 3 catalog. The released Adapter checks above can run independently.
Replace the example publisher and public HTTPS endpoint in
[manifest.json](manifest.json) before publication. From the same root run

```sh
registry-manifest select-openapi "$example/generated/openapi.json" \
  --operation lookupIndividuals > status.openapi.json
registry-manifest render "$example/manifest.json" --artifact-format dcat > dcat.jsonld
registry-manifest validate-dcat dcat.jsonld \
  --document-url https://social.example.org/metadata/dcat.jsonld
```

The checked-in [public status contract](generated/status.openapi.json) matches
the `select-openapi` output for `lookupIndividuals` and omits Retrieve,
caller capabilities, and unrelated schemas. Publish both the reviewed DCAT
catalog and the projected OpenAPI document at operator-approved origins and
rebuild Discovery. Because [manifest.json](manifest.json) authors no dataset
policy, the rendered DCAT catalog omits `odrl:hasPolicy`. Retrieve remains
available under the local Adapter policy. The directory contains no individual,
token, or access decision. Review the local contract and confirm the provider
endpoint independently before using it.
