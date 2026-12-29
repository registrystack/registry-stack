# Find the signed Evidence operation in a DCAT catalogue

A catalogue editor can publish [catalog.jsonld](public/catalog.jsonld) and
[create-evidence.openapi.json](public/create-evidence.openapi.json) as two
static files. This example is opt-in. The addresses use a fictional provider.
Nothing here calls Evidence, connects to a source, starts a connector or
requires Discovery to be running. A listing grants no permission.

## Read the files offline

Copy this directory with its `public/` subdirectory. With [uv](https://docs.astral.sh/uv/)
and Python 3.11 to 3.14, run the following from that copy. The first run may
download Python packages. The second uses the cache.

```sh
uv run --script read.py
uv run --offline --script read.py
```

The reader checks the exact bytes of both reviewed files. RDFLib follows
`dcat:service` to `urn:example:service:evidence` and reads its title,
`dcat:endpointURL` and `dcat:endpointDescription`. The latter identifies the
local OpenAPI copy by its public IRI. No links are fetched.
`openapi-pydantic` reads the service's sole operation. The server URL must match
the advertised base. Append the path once, as specified by
[OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0.html#paths-object).

```text
POST https://evidence.example.org/v1/evidence (createEvidence) -> 200 application/jose+json
```

This OpenAPI excerpt covers only the default signed response, a flattened JWS.
It names the required JSON request and bearer authentication scheme. It
includes no other operations. Use the
[full Evidence API](../../../evidence/generated/registry-evidence.openapi.json)
for request and response schemas, alternative formats and errors. The caller
must independently accept the provider, obtain authorization and verify the
response.

## Prepare a publication

The files under `public/` are the editable, reviewed example. Copy them
verbatim to reproduce it. The title, service IRI, description and base match
the [public Evidence fixture](../../fixtures/descriptions/v1/evidence.jsonld).
The contract excerpt uses the operation ID, path, method, media types and
authentication scheme from the full API. Its version identifies this excerpt.

For your own publication, keep a stable service IRI and set both base URLs to
your approved public Evidence base. Update the catalogue IRI and contract
link to the addresses where the files will be served. Review the complete
diff, including descriptions, addresses and the OpenAPI security scheme.
Keep real subject examples, internal addresses, access rules and credentials
out of both files. After review, run `shasum -a 256 public/*`, update the
expected public values and digests in `read.py`, and rerun the reader.
Serve just the catalogue as `application/ld+json` and the contract as
`application/json`.

The native [Evidence v1 description](../../profile/README.md) stays at
`/catalog.jsonld`. The separate catalogue uses an inline context and
[DCAT 3 data service terms](https://www.w3.org/TR/vocab-dcat-3/) from
section 6.9. It describes an operation without
advertising any underlying dataset. It makes no DCAT-AP or BRegDCAT-AP claim.

## Optional Discovery import

Create a project with `origins.yaml` and an empty `mappings/` directory.
First omit the `contracts` block below. Discovery indexes the data service
without requesting the linked OpenAPI file. Its operations query is empty.
To approve the operation, place a reviewed copy of the excerpt beside
`origins.yaml`, add the block and build a new package.

```yaml
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  public:
    catalogUrl: https://evidence.example.org/public/catalog.jsonld
    profile: dcat-jsonld
    contracts:
      - url: https://evidence.example.org/public/create-evidence.openapi.json
        contractFile: create-evidence.openapi.json
```

Use the [Discovery packaging procedure](../../README.md#publish-refresh-withdraw-and-rollback).
Compare `openapiDigest` and `catalogRevision` in the candidate index with the
reviewed package before activation. Changing a single byte of the local
contract changes both, even when the URL and operations stay the same.
A remote edit leaves the local copy unchanged. Review any replacement
before rebuilding. Once deployed, find the `public` record in `GET /v1/catalog`
and use its `recordId` in `GET /v1/operations?recordId=...`. Only the approved
package lists `createEvidence`. The DCAT export omits operations in both cases.

From the repository root, run the source comparison and loopback tests with
`cargo test --locked -p registry-discoveryctl --test dcat_and_dsp evidence_dcat`.
They check the excerpt against Manifest's selection of `createEvidence`,
package the static bytes alongside the closed native origin, and verify that
only the native record can answer an Evidence type search.
