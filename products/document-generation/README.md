# Registry Document Generation

Document Generation turns validated registry data and a verified Typst template
package into a PDF. The same package, request, assets, issuance time and build
produce the same unsigned PDF. The issuer can add an institutional seal.
Document Store handles custody, access grants and downloads.

One binary, `registry-document-generation`, handles both authoring and serving.
The CLI and Rust library work offline. The service validates resource-bound
OIDC tokens, supervises rendering and writes audit events before rendering and
before responding. A shared API key is available for loopback development.

- `POST /v1/render/{documentType}` returns the plain PDF.
- `POST /v1/seal/{documentType}` returns a PAdES-signed PDF when the runtime
  declares seals. See [Seal documents](https://docs.registrystack.org/operate/registry-document-generation/#seal-documents).
- Rust applications can call `registry_document_generation::render` directly.

## Generate a letter

Install with `rstack install document-generation`. For a source build, put the
binary on your path and set `RSTACK_DOCUMENT_GENERATION_BIN` to its absolute
path. See [Build from source](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#build-from-source).

```sh
rstack document-generation init letters
rstack document-generation check --bundle letters --deny-warnings
rstack document-generation compile --bundle letters --type letter \
  --data letters/fixtures/data.json --issued-at 2026-01-01T00:00:00Z --output letter.pdf
```

To use the binary directly, replace `rstack document-generation` with
`registry-document-generation` in each command.
The starter includes the template, schema, labels, fonts and synthetic data.
Open `letter.pdf` and check the reference and issuance time.

## Start a development run

```sh
rstack dev start letters
```

Copy the run ID and loopback URL from the report. Ask for the starter reader’s token
and use the header file the command prints.
Set `RUN` and `ORIGIN` to those reported values before running the commands.
Set `HEADERS` to the header file path before calling curl.

```sh
rstack dev token "$RUN" --as reader
curl --fail --header @"$HEADERS" "$ORIGIN/v1/document-types"
rstack dev stop "$RUN"
```

## Check the values that another tool sends

```bash
registry-document-generation generate templates receipts --output receipts-templates.json
```

The file holds the version, the locales and the data schema of each
document type. `flow check --template-contracts` compares it with the values
that a process sends. The command reads an authored bundle or a package, and
it refuses an output file that exists.

## Package a bundle for a deployment you operate

Run this in the Git checkout containing the editable project.

```sh
rstack document-generation package --bundle letters \
  --output letter-package --revision "$(git rev-parse HEAD)"
rstack document-generation check --bundle letter-package --deny-warnings
```

Set `package.root` to the absolute package directory in your runtime file.
Check the file with `rstack document-generation check --runtime-config runtime.yaml --environment`
before starting `rstack document-generation serve --runtime-config runtime.yaml`.

The scaffold compiles offline out of the box: the binary embeds a baseline
Latin font set. Scripts beyond Latin (Arabic, Hebrew, …) need a bundle font
(see `registry-document-generation init`'s note) and `registry-document-generation check` names the gap.

## Qualify signed delivery

Check development B-B and B-T delivery from the repository root with
`uv run --script products/document-generation/scripts/test_signed_delivery.py`.
Pass `--document-generation <verified-binary>` and `--scratch <private-directory>`.
Use the same arguments with `products/document-generation/scripts/test_transit_delivery.py`
to check production-posture B-T through OpenBao Transit and an HTTPS timestamp
authority. The Transit check needs a local Linux Docker engine and the
OpenBao image pinned in the script.

## Where to read next

- [Deploy Registry Document Generation](https://docs.registrystack.org/operate/registry-document-generation/): install,
  runtime file, authentication, the seal route, and the audit file.
- [What a Document Generation template receives](https://docs.registrystack.org/reference/document-generation-payload/): the
  envelope every template author needs.
- [Registry Document Generation configuration reference](https://docs.registrystack.org/reference/document-generation-configuration/):
  every project, label and runtime key, and the
  [exit codes](https://docs.registrystack.org/reference/document-generation-configuration/#exit-codes).
- [Registry Document Generation overview](https://docs.registrystack.org/start/registry-document-generation/): the
  byte-stability, path-safety, resource-bound and audit guarantees.
- [Registry Document Generation security](https://docs.registrystack.org/security/document-generation/): the trust
  boundaries, operator obligations and accepted residuals.
- `bundles/`: three immutable packaged examples: a bilingual RTL receipt, a PDF/A-4 certificate, and
  an ID-1 duplex card with a photo. Formal PDF/A conformance validation (for example veraPDF) is not
  run on these bundles. Use them with `check`, `compile`,
  or `serve`; start editable source with `registry-document-generation init`.
- `integrations/`: the OpenFn job wiring.
- `schemas/`: JSON Schemas for `document-generation.yaml`, `labels/<locale>.yaml`, and the `serve` runtime file,
  generated from the types Document Generation reads. Regenerate them with
  `cargo run -p registry-document-generation --features schema --example document-generation-schema -- --output products/document-generation/schemas`;
  `examples/runtime.yaml` is a minimal runtime file they accept.
