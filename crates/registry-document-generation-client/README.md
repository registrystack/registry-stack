# Registry Document Generation client

A bounded client for the optional Document Generation HTTP adapter. It shares no runtime
code with the rendering library. Configure a resource-specific bearer token,
then call `DocumentGenerationClient::render` once with a document type and the HTTP request
object. It requests the JSON PDF representation, validates its checksum,
requires matching response trace context, and checks the bounded product
problem envelope. It follows no redirects or ambient proxies. Every digest is
labelled, `sha256:<hex>`: a `RenderedDocument` carries `pdf_digest`, checked
against the bytes, and `data_digest`.

Known RFC3339, asset name, base64, JPEG/PNG prefix and size errors are refused
before a language facade asks its provider for a token. The client permits a
body up to 8 MiB, with 2 MiB per asset; the serving adapter's default request
ceiling remains 1 MiB and can be configured up to 8 MiB. The server owns document
schema and locale selection. Successful `documentVersion` must name the
requested type and its unsigned version.

Use `DocumentGenerationClient::render_pinned` for an installation bound to one package
digest and document version. It also checks `requestDigest` against the
exact JSON bytes sent. A missing or mismatched digest returns a protocol
error. Use `render` when the caller does not require a package pin. Match the client
and service versions when changing default scopes and problem codes.

`DocumentGenerationClientError` exposes the shared `TransportKind` and `is_outcome_unknown()`.
A refused connection establishes no exchange; a timeout, broken response or
invalid protocol response may follow a completed render. Rendering remains a
pure calculation and establishes no issuance authority. Retain the exact
inputs when deciding whether to repeat it.

A `protocol` error keeps the HTTP status of the answer, and has no `code`.
Without a `traceId` the answer did not come from the service. A proxy in front
of it answers this way while the service restarts, for example with `502`.

The method performs one exchange and adds no mutation retry. Pure CLI and
library rendering require neither this client nor an issuer.

## Sealing

`DocumentGenerationClient::seal` calls `POST /v1/seal/{type}` with the render request body
and a credential carrying the `document-generation:seal` scope. The route exists only when
the server configures seals; otherwise the answer is the `document-generation.not-found`
problem. It returns a `SealedDocument`: the signed PDF bytes, `document_digest`
(the first revision), `signed_file_digest` (the whole file), `data_digest`,
`document_version`, `package_digest` (the package, in the form
`package.expectedDigest` takes, so a sealing client needs no `document-generation:render`
to pin it), warnings, and `seal` facts (`id`, a `SealLevel` of `BaselineB` for
`B-B` or `BaselineT` for `B-T`, `certificate_digest`, `timestamped_at`, the
timestamp authority's time, at `B-T` only, and `test_only` for a seal the
server declares `assuranceProfile: local`). There is no `pdfDigest`.

A success body may carry members this client does not know; it ignores them
and still checks every member above. `SealedDocument`, `SealFacts` and
`SealLevel` are `#[non_exhaustive]`, so a later member or level is not a
breaking change; a level this client does not know is refused as `protocol`.

Before returning, the client checks that every digest is labelled, that the
bytes hash to `signedFileDigest`,
that `documentDigest` is the hash of a prefix ending at one of the file's
`%%EOF` markers (found by byte search, not PDF parsing), and that the facts fit
the level. It does not validate the signature, the certificate chain or the
timestamp token; that stays with the relying party.

Sealing is never resent. A second seal is a second valid file with another
signing time, so after an uncertain exchange (`is_outcome_unknown()`) the
caller decides. The seal route's problem codes are `document-generation.signing-unavailable`
and `document-generation.seal-certificate-invalid` (503), `document-generation.timestamp-failed` (502),
`document-generation.document-not-sealable` (400) and `document-generation.seal-client-not-allowed` (403).

The Node and Python bindings call `seal` too. They return the sealed document
as JSON with the server's member names (the PDF as `pdfBase64`), which is how
`SealedDocument` serializes.

Run `cargo test --locked -p registry-document-generation-client` for the HTTP boundary tests.
