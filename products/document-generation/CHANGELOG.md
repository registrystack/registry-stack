# Changelog

## Unreleased

## 0.63.0

- BREAKING: `check` and `compile` report one digest for a source bundle and the
  package built from it.
  For source, `bundleHash`, and `packageDigest` in `compile --format json`,
  cover every file of the bundle.
  This affects anyone who recorded the hash of a source bundle. Read it again
  with `registry-document-generation check --bundle BUNDLE --format json`. For
  source it is the digest of a package built without `--revision`. A package
  built with `--revision` has its own digest, which `package` prints. Digests
  of existing packages stay the same.

  Commands that read source now also refuse a bundle that `package` refuses,
  such as one with two file names that differ only in letter case, or with a
  file above 64 MiB. Move such files out of the bundle, then run
  `registry-document-generation check --bundle BUNDLE`.
- `registry-document-generation generate templates BUNDLE --output FILE` writes
  the version, locales and data schema of each document type. Another tool can
  compare them with what it sends. The members match the export of
  `notificationsctl generate templates`. With `--format json` the command
  reports in the same format as `check`.
- A `protocol` error of the client keeps the HTTP status of the answer, and the
  trace when the service itself answered. Before, the page of a proxy, such as a
  `502` while the service restarts, looked the same as a document that cannot
  be used.
- BREAKING: Registry Render is now Registry Document Generation. Install
  `document-generation` with rstack. The single `registry-document-generation`
  binary replaces `registry-render` for both authoring and serving.
  A managed install exposes it through `rstack document-generation`.
  Set `RSTACK_DOCUMENT_GENERATION_BIN` for source builds. The Rust crates are
  `registry-document-generation` and `registry-document-generation-client`.
  Import `registry_document_generation_client::DocumentGenerationClient`.
  The native Node and Python bindings remain outside default package assembly.

  Use a fresh installation for v0.63.0. There is no supported upgrade from
  v0.62. Leave the original package, digest, signed documents and audit
  history intact. Verified Render packages retain their original warning
  codes, scopes and approvals. Use separate directories, secrets and audit paths.
  Work on a copy of the authored source.
  Use `init` only for new projects. It refuses an existing manifest of either
  name, `SHA256SUMS` or `REVISION` before creating any files or directories.
  Stop if both manifest names or both service keys already exist. Reconcile
  them before writing. Preserve authored IDs, templates, data, label text,
  assets and grant restrictions. Review issuer URLs, audiences and seal
  settings for the new installation.

  1. Rename `render.yaml` to `document-generation.yaml`. Change the
     envelope and editor schema reference in each project, label and runtime
     file. In the example below the remaining members stay unchanged.

     ```yaml
     # Before, in render.yaml
     apiVersion: id.registrystack.org/formats/render/project/v1alpha1
     kind: RenderProject
     ---
     # After, in document-generation.yaml
     apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1
     kind: DocumentGenerationProject
     ```

     In `labels/<locale>.yaml`, change `RenderLabels` to `DocumentGenerationLabels`.
     In `runtime.yaml`, change `RenderRuntimeConfig` to `DocumentGenerationRuntimeConfig`.
     Use the same product segment change in their `apiVersion` values
     (`formats/document-generation/labels/v1alpha1` and
     `formats/document-generation/runtime/v1alpha1`) and schema URLs.
     Change the fixed `render` key to `documentGeneration` under `products`.
     Under `accessProfiles` and `audiences`, use the product ID `document-generation`.
     For example, `render: [render]` becomes `document-generation: [render]`.
     Use `product: document-generation` in journeys.

     In the source copy only, review `check-acceptances.yaml` against
     `registry-document-generation check --bundle letters --format json`.
     For each warning you still approve, copy its exact `code`, `scope.file`
     and `scope.path` from the report. Keep the reason and the
     `PlatformCheckAcceptances` envelope. These examples show the codes for
     two files whose locations stay the same.

     | Previous code | Source copy code | Example scope |
     | --- | --- | --- |
     | `render.bundle.unread-file` | `document-generation.bundle.unread-file` | `{ file: notes.yaml, path: "" }` |
     | `render.bundle.unused-labels` | `document-generation.bundle.unused-labels` | `{ file: labels/de.yaml, path: /kind }` |

     Change a scope from `file: render.yaml` to `file: document-generation.yaml`
     only if the same warning points to the renamed manifest. Approvals are
     specific to the file and pointer, including the empty root pointer.
  2. Configure clients for the new service. Keep the same HTTP requests
     to `/v1/render/{documentType}` and `/v1/seal/{documentType}`. Replace the
     default grants `render:render` and `render:seal` with
     `document-generation:render` and `document-generation:seal` respectively.
     Issue fresh tokens for the configured audience and test each route separately.
     Keep operator-defined `renderScope` and `sealScope` values distinct.
     Update OpenFn configuration to `documentGenerationUrl` and
     `documentGenerationAccessToken`. Match `document-generation.*` problem
     codes and `document_generation_*` metrics. Released problem type URIs,
     audit schema, PDF creator metadata and signed documents remain unchanged.
  3. Check the source and build a package in a fresh directory.

     ```sh
     registry-document-generation check --bundle letters --deny-warnings
     registry-document-generation package --bundle letters --output letter-package
     registry-document-generation check --bundle letter-package --deny-warnings
     ```

     Compare unsigned PDFs with identical inputs and a fixed `--issued-at`.
     The manifest and label changes give the package a different digest.
     Verify the digest independently. Set `package.root` to the absolute
     package directory and use the verified digest for
     `package.expectedDigest` and client pins. Never edit a packaged file or
     its checksums to resolve a mismatch.
  4. Run `registry-document-generation check --bundle letter-package --runtime-config runtime.yaml --environment`.
     Stop on a refusal and check the package, pins and runtime settings.
     After starting the service, verify readiness, audit and the optional seal.
     Reconcile any issued documents before retrying a request.

- Fixed: the local Node.js binding `registry-document-generation-client-node` has the version
  of the workspace again. It said 0.49.0.
- Fixed: when another process holds the audit file, or the file cannot be opened, the
  refusal says what to do and no longer prints the configured path.
- Refusals of the `audit` block of the runtime file use the same text as the other products:
  the rule, and what to write instead.
  A missing `path` or `retentionDays` is reported at `/audit`, with its line. A
  `rotateBytes` out of range, or a file name that cannot be used, is reported at
  that member instead of `/audit`. The codes stay the same.
- `registry-document-generation init` writes an `AGENTS.md` that leads an AI
  coding tool to the documentation of the installed version. You can edit or
  delete it. When a `service.yaml` already exists in the parent directory or in
  the directory given, `init` links to the steps that add the new project to
  that service. Before, `init` in a directory with a `service.yaml` wrote most
  of its files and then refused.

## 0.61.0

- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted).

- BREAKING: Removed correlation-only `Idempotency-Key` handling from Render
  (`server`, OpenAPI, Rust/Node/Python clients, and OpenFn receipt example).
  Deterministic rendering remains the retry guarantee. Audit records no longer
  carry `correlationId`. Match them with the caller by `traceId`.

- BREAKING: Omitting `authentication.oidc.issuers.<id>.assertionIssuers` now
  refuses exchanged access tokens carrying `registry_assertion_issuer` instead
  of accepting any authority. List each exchange client and its permitted
  assertion authorities under `assertionIssuers`.

- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix, never the address. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).

## 0.60.0

- Render can verify Session's `Txn-Token` with optional `authentication.callContext` beside
  `authentication.oidc`. The loopback development key cannot use the verifier.
  Without a verifier, Render ignores `Txn-Token`.
- BREAKING: After bearer admission, an invalid or repeated context token with verification enabled
  returns `400 call-context.invalid` before the party check.
  Either `Registry-Acting-For` or `Registry-Acting-For-Actor` returns `403 acting-for.unsupported`
  even without verification. A verified party without either header returns `400 call-context.invalid`.
- Update strict `render.registrystack.org/audit/v1` readers to accept optional `record.callContext`
  on render and seal requests. Both audit phases carry the response trace in `record.traceId`,
  including when Render generates the trace. Successful document inventory reads remain unaudited.

## 0.59.0

- BREAKING: Registry Render refuses an access token that carries `act`,
  `may_act`, or `cnf` with HTTP 401 under the `delegation` or
  `sender-constraint` check, because it declares no delegation and checks no
  proof of possession.

## 0.50.0 to 0.58.0

- BREAKING: Production `check`, `serve`, `healthcheck`, and `generate identity-facts` refuse
  `authentication.apiKeyRef` with `render.posture.shared-api-key`. Shared keys require explicit
  development posture and a loopback API listener. An otherwise permitted non-loopback
  address fails with `render.runtime.shared-key-requires-loopback`. Migration: Configure `authentication.oidc`,
  list the permitted clients, and supply OIDC access tokens for the Render audience with
  `render:render`. For local key-based runs, declare development for every command that reads
  the runtime file. The OpenFn example now expects `renderAccessToken` in place of
  `renderApiKey`.

- BREAKING: Render reaches a seal's timestamp authority only at the
  destination the shared outbound selector chooses for its URL. Render
  resolves only the authority's host and refuses an answer that is
  loopback for a host name, link-local, multicast, unspecified or a
  cloud metadata address. A private address, the name `localhost` and a
  loopback address literal stay accepted. An address literal Render
  refuses fails `registry-render check` and stops `serve` at startup
  with `render.runtime.timestamp-address-refused`. A refused answer for
  a host name fails each seal as `timestamp-failed` with reason
  `destination-refused`. A `caBundleRef` on an `http` URL is reported as
  `render.runtime.seal-timestamp-ca-bundle-requires-https`. Migration:
  point `timestampAuthority.url` at a name that does not resolve to
  loopback, or use `localhost`, `127.0.0.1` or `[::1]` for a test
  authority on the same machine, and use https with `caBundleRef`.
- BREAKING: Generated Render clients use `documentType` in `path` arguments
  for rendering and sealing. Replace `type` when calling those operations.
  Operation names and concrete HTTP URLs stay the same.
- Render calls `authentication.apiKeyRef` the shared API key instead of the legacy API key.
  The seal refusal detail, `render.runtime.signing-requires-oidc` message and
  `render.runtime.authentication` action text use the same terminology.

## 0.49.0 - 2026-12-01

- BREAKING: A valid token whose caller is not admitted (its actor kind or its client) answers HTTP 403 `render.forbidden` with a caller-admission detail and audited credential fingerprint instead of HTTP 401 `render.unauthorized`, and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 `render.authentication-unavailable` alongside live key-source outages. `/openapi.json` documents `401`, `403`, and `503` on `GET /v1/document-types` and caller-admission `403` refusals on render and seal routes. Migration: Treat HTTP 403 on valid tokens as caller admission failure rather than retrying token acquisition, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.

- BREAKING: Production runtimes refuse bearer tokens carrying `registry_posture: development` on every route with HTTP 401 `render.unauthorized`. Development runtimes accept them. Migration: Point production Render deployments at production token issuers. Run local Render in development posture when using `rstack dev` tokens.

- Add a TypeScript client for the Render HTTP API and a shared OpenAPI document.

- BREAKING: Render reads a `RenderProject` and lists document types at `GET /v1/document-types`. Migration: Rename `manifest.yaml` to `render.yaml`, set `kind: RenderProject` and `apiVersion: id.registrystack.org/formats/render/project/v1alpha1`, give `project.id` a stable identifier, move `bundleVersion` to `project.version` as a string, rename `documents` to `documentTypes`, and rebuild the deployment package. Move HTTP callers to `/v1/document-types` and read `documentTypes` from its response. Read `projectVersion` as a string where health, document discovery, and render or seal audit records previously exposed `bundleVersion`.
- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- BREAKING: Rust client configurations take a peer policy in `RenderClient::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.

- The library checks verify a configured package. Use `check_runtime_only` to check a runtime file without inspecting its package.

- Start a local development run from the starter with `rstack dev start`.

- BREAKING: An undeclared posture is production. Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs. `rstack dev` sets it for you.
- BREAKING: `check` without a declared posture reports development settings as errors. Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.
- BREAKING: Render accepts `assuranceProfile: local` in development and `assuranceProfile: production` in production. Migration: Use assuranceProfile: local under development, and package a Render project for production.
- Render local seals carry a signed `/Reason`.
- BREAKING: `/ready` gains `posture` and `developmentSettings`. Migration: No change for probes that read the status code.
- BREAKING: Render audit lines gain `posture`. Migration: Audit readers with a closed line parser accept the posture member.
- BREAKING: Development responses carry `Registry-Posture: development` and production refuses development peers. Migration: Point production runtimes at production peers.
- BREAKING: `authentication.oidc` declares its issuers under `issuers`, one entry per issuer id, and the members `issuer`, `audience`, `jwksSource`, `allowInsecureHttp`, `allowedClients` and `assertionIssuers` move into the entry. `assertionIssuers` keeps its rules. The old keys are refused as `config.removed-key`, each naming its replacement. Migration: Declare each of them under `authentication.oidc.issuers.ISSUER_ID`.
- BREAKING: Render refuses an ID token under `accessTokenType: JWT`, and an access token that carries no scope beyond openid, profile, email, address, phone and offline_access and no declared actor kind. Migration: Name the issuer's access-token type on its entry, and declare the client's kind in `clientActorKinds`, or the issuer's in `actorKind`, where the provider grants no scope.
- BREAKING: An issuer entry that lists `allowedClients: unrestricted` is an explicit production setting, reported as `platform.posture.unrestricted-clients` at the entry's `allowedClients`. It replaces `render.posture.unrestricted-oidc-clients`. Migration: Match `platform.posture.unrestricted-clients` where an operator or script matched the old code.

- A secret file Render refuses names the failed check and its fix.
- `authentication.oidc.renderScope` and `authentication.oidc.sealScope` name the scope the render and document routes and the seal route require. They default to `render:render` and `render:seal`, and a runtime whose two names are equal is refused as `render.runtime.seal-scope-is-render-scope`.
- Each issuer entry may state `accessTokenType`, `scopeClaim`, `actorKind` and `clientActorKinds`, and several issuers may be declared at once. With more than one issuer, every client a seal allows is listed by exactly one issuer, as `render.runtime.seal-client-not-admitted` reports, and a token another issuer signs never carries that client. A refusal under `development` posture carries `failedCheck` in its body, naming the check that refused the caller. A production body is unchanged.
- `registry-render generate identity-facts PACKAGE --runtime-config FILE --output FILE` writes the identity facts a deployment states about one issuer: the issuer, the audience, the admitted clients, the scope of each route, and the requester clients of its seals. `--issuer` names the issuer when the runtime declares more than one, and an issuer that carries no seal client states only the render profile. `--posture` reads the runtime under that posture, as `serve` does. It never replaces an existing file.

- `check --runtime-config` verifies the configured package when its path is resolved and the runtime file passes its structural checks. A structural runtime error stops package inspection even when the package exists. An invalid package or digest mismatch returns exit 1 with `render.runtime.package-refused`. An unreadable package returns exit 3.
- Production check and startup report `render.posture.local-assurance` for a local assurance profile and `render.posture.seals-not-served` for a sealed package without `signing`. When both apply, they appear in one refusal.
- `test-seal` refuses an undeclared or production posture with the diagnostic `render.posture.test-signing`.
- `serve` logs the posture block and refuses a sealed project served without `signing` before authentication starts. `healthcheck` refuses a listener bound to a scoped IPv6 address, which a URL cannot name.

- A scope refusal writes the scope claim name and the scope the route
  requires on its `request refused` log line. Both values come from the
  runtime file and never from the caller's token. Production responses are
  unchanged.
- Render counts every refusal of a caller in `render_request_refusals_total{check}`
  (served when `metricsListener` is set) and writes one `request refused` log line with
  `failed_check` and the trace id, at most five per check per minute. The
  counter and the line carry a fixed check name only. Production responses are
  unchanged.
  A refusal whose audit entry cannot be written is answered as an audit
  failure and is not counted.
- A static key set that Render refuses at startup now names the reason in the
  `render.runtime-invalid` detail, such as a private key member or an OKP key.
- A test timestamp authority may use an IPv4-mapped loopback literal in plain
  `http`, such as `http://[::ffff:127.0.0.1]/tsr`, the same as `127.0.0.1`.
  An IPv4-mapped address off the host, such as `[::ffff:10.0.0.5]`, stays
  refused.
- `registry-render test-seal` creates a test-signed PDF and its public test CA
  certificate from a Render project and an example record. Each run uses a fresh local
  development signer.

## 0.47.0 - 2026-11-21

- BREAKING: the render route and `compile --format json` send only the
  labelled digests, as a pre-1.0 cleanup. The deprecated bare hex members and
  headers are removed: `pdfSha256` -> `pdfDigest`, `dataSha256` ->
  `dataDigest`, `X-Registry-Pdf-Sha256` -> `X-Registry-Pdf-Digest` and
  `X-Registry-Data-Sha256` -> `X-Registry-Data-Digest`. The OpenAPI document
  no longer declares them. Audit entries rename `pdfSha256` -> `pdfDigest` and
  `dataSha256` -> `dataDigest`, and their values are now labelled
  `sha256:<hex>` like the seal digests beside them. `registry-render-client`'s
  `RenderedDocument` drops `pdf_sha256` and `data_sha256`, and the Node and
  Python bindings drop `pdfSha256` and `dataSha256`; the client checks
  `pdf_digest` against the bytes and that `data_digest` is labelled. Read
  `pdfDigest` and `dataDigest`, which every server since 0.46.0 sends. A
  0.46 client still requires `pdfSha256` and `dataSha256` and fails every
  render with a `protocol` error when they are missing, so upgrade the
  products and bindings that call Render with or before the Render server. The
  OpenFn example `integrations/openfn/receipt-job.js` posts `pdfDigest`
  (labelled `sha256:<hex>`) to the delivery endpoint in place of `pdfSha256`,
  and returns `receipt.pdfDigest` in place of `receipt.sha256`.

- Serve Prometheus metrics on an optional operator-private listener. Set
  `metricsListener.bind` to a loopback or private address, distinct from the
  serving listener. It is off by default, and a link-local address is refused.
  The series report documents by operation and result, audit write failures,
  and the seconds until each configured seal certificate expires.
- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.

## 0.46.0 - 2026-11-08

- The serving adapter installs its SIGTERM and Ctrl-C handlers together before
  it accepts requests. The startup error for a handler that cannot be installed
  now reads "cannot install the stop signal handlers", and a Ctrl-C handler that
  cannot be installed now refuses startup instead of stopping the server after
  it has started. The drain sequence and the signals that stop the process are
  unchanged.

- BREAKING: the runtime file's `auth` block is now `authentication`, the
  name other Registry Stack runtime files use; its `oidc` and `apiKeyRef`
  members are unchanged. A file that still says `auth` is refused with
  `config.removed-key` at `/auth`, naming the new key. Rename the key in
  each runtime file before upgrading.
- BREAKING: a package without its `SHA256SUMS` is refused as
  `package-checksums-missing` (HTTP code `render.package-checksums-missing`) in
  place of `bundle-unsealed`, so the refusal no longer reads as a document
  without a seal. The exit code stays 5. The retired `seal` command and
  `check --seal` flag now say that `seal` was the old name for `package`,
  name the `registry-render package` command, and point to `signing.seals`
  and `POST /v1/seal/{type}` for document seals.
- Add optional PAdES document sealing. A document type names a `seal` in its
  manifest, and a `signing.seals` block in the runtime file binds each seal to
  a signer (`type: transit`, an ECDSA
  P-256 key in Vault or OpenBao Transit reached through a signing proxy on a
  Unix socket and pinned by `mount`, `keyName` and `keyVersion`; or, under
  the `local` profile, `type: local-jwk`, whose `privateKeyRef` names a private JWK
  through the file secret provider; an environment reference is refused as
  `render.runtime.seal-key-requires-file-provider`), a certificate chain file, a timestamp policy
  (`timestampAuthority` for baseline B-T, or the named `withoutTimestamp`
  choice for B-B) and the OIDC clients allowed to use it. A runtime that
  declares a seal also declares `assuranceProfile`, Evidence's member and
  values (a runtime with a seal and no profile is refused with
  `config.missing-key`): `production` seals sign only through Transit and
  `local` seals only with a `local-jwk` key file and are test seals. The
  other signer is refused as `render.runtime.signer-assurance-mismatch`. A timestamp
  authority under a private root is trusted through an optional
  `timestampAuthority.caBundleRef`, a PEM CA bundle that replaces the
  platform's trusted roots for that authority. With seals, `serve`
  adds `POST /v1/seal/{type}`, which needs the new `render:seal` scope (not
  implied by `render:render`; the legacy API key never seals) and returns the
  sealed PDF with `documentDigest` over the first revision,
  `signedFileDigest` over the whole file, `dataDigest`, the package's
  `packageDigest` in the form `package.expectedDigest` takes, and
  `seal.certificateDigest`, each labelled `sha256:<hex>` (on the PDF answer,
  `X-Registry-Document-Digest`, `X-Registry-Signed-File-Digest`,
  `X-Registry-Data-Digest`, `X-Registry-Package-Digest` and
  `X-Registry-Certificate-Digest`). The render worker answers
  with the first revision only, and `serve` writes the signature field after
  it, so `documentDigest` covers every byte the worker wrote; an answer that
  is not a single-revision PDF is refused. A failing timestamp fails the request
  and never falls back to B-B. Seals in flight, which hold no render slot
  while they sign and wait on the authority, are bounded by
  `limits.maximumConcurrentRenders`; one more is refused with `rate-limited`
  (429). On SIGTERM the drain waits for seals in flight as it does for
  renders, within `listener.shutdownGraceMilliseconds`. `/v1/documents` names each document type's served seal as
  `seal`. `/ready` adds a `signing` member per seal and
  stays ready while a seal is unavailable; `serve` logs a warning at startup
  for a seal that cannot sign or expires within 30 days. Audit entries add the value-free
  `sealId`, `documentDigest`, `signedFileDigest`, `certificateDigest` and
  `timestampTokenDigest`, labelled as in the answer; a `timestamp-failed` response entry adds `reason`,
  the value-free name of the failing check, which a `seal refused` log warning
  repeats. The payload gains a `signing` member on the seal route
  only. A seal under `assuranceProfile: local` says so in the JSON `seal`
  member, an `X-Registry-Seal-Test-Only` header, `/ready`, the audit and
  one startup warning, and the `init` scaffold prints the seal block with
  its test line. `registry-render-client` gains `RenderClient::seal`, whose
  `SealedDocument` carries `package_digest` and `seal.test_only`; its success
  bodies now tolerate members it does not know, on both routes, and its seal
  types are `#[non_exhaustive]`. Its `render` takes the same optional
  `correlation_key` as `seal`, sent as `Idempotency-Key` and checked when
  echoed, and `RenderClientError` reports an uncertain exchange through
  `is_outcome_unknown()` in place of a public field. The Node and Python
  bindings gain `seal`, and both methods there take the optional correlation
  key. `check --environment` reads each seal's certificate chain, and it and `serve` warn about a seal certificate whose extended key usage names no document-signing purpose, and refuse a chain file whose first
  certificate, taken as the seal certificate, is a CA certificate, saying
  why validators refuse it and that a leaf issued with `CA:FALSE` seals. veraPDF
  has passed a test template at every accepted PDF/A level and at PDF/UA-1,
  rendered and sealed (`EVIDENCE.md`). A seal key `serve` cannot read is refused with the secret provider's reason, and its text is erased once parsed. For a
  Transit seal, `serve` reads the key version's public key, checks that the
  certificate certifies it, and signs once at startup; a proxy that does not
  answer, or a key that is exportable, derived, not `ecdsa-p256` or outside
  its live versions, is refused as `render.runtime.seal-transit-unavailable`.
  A Transit seal whose proxy stops answering turns `signer-not-ready`, and
  `/ready` calls and seal requests then probe it, so it recovers without a
  restart: at most one probe in flight per seal, the next no sooner than a
  second after a failed one ended, and `/ready` never waits for a probe.
  New problem
  kinds with exit codes, for seal requests: `signing-unavailable` (26),
  `seal-certificate-invalid` (27), `timestamp-failed` (28),
  `document-not-sealable` (29) and `seal-client-not-allowed` (30). A seal that
  cannot load at startup stops `serve` as `runtime-invalid` (20), whichever
  piece failed, with the error at its member's line in the runtime file, or
  in the package's `manifest.yaml` for a document type whose PDF standard
  cannot hold the seal. Render writes PAdES baseline B-B and B-T
  signatures; `EVIDENCE.md` records the pyHanko, EU DSS and veraPDF runs on
  sealed files `serve` answered. Render makes no eIDAS qualification claim.
- `registry-render keygen --key <file> --csr <file> --common-name <name>`
  writes a seal key as the private JWK `signer.privateKeyRef` reads, owner-only,
  and a PKCS #10 certificate request for it signed with that key
  (`--organization`, `--country`, and `--algorithm` es256, es384, rs256 or
  rs384). `--from-pem` converts an unencrypted PKCS #8 key instead; an
  encrypted PKCS #8, SEC 1, PKCS #1 or PKCS #12 key is refused with the
  `openssl` command that converts it. With `--transit-unix-socket-path`,
  `--transit-mount`, `--transit-key-name` and `--transit-key-version` in
  place of `--key`, keygen has that Transit key sign the request and writes
  no key file. Keygen never overwrites a file and never
  prints a key. The operate guide's "Make a test seal in ten minutes" has a
  test root issue a seal certificate from the request.
- `compile --preview-seal <test-only|production>` renders a template's
  sealed variant offline: it adds the payload's `signing` member as the seal
  route does, with `--signer-name` as `signerName`, and signs nothing. The
  output is the first revision the seal route signs for the same inputs, so
  a golden can cover the sealed variant; `golden.json` pins one for the
  `sealed-notice` test bundle.
- Every supervised render worker (`serve` and `compile`) starts from an empty
  environment, keeping only the dynamic loader's library search paths, so a
  credential in the parent's environment is not passed to the process that runs
  template code. Worker tuning variables such as `RAYON_NUM_THREADS` or
  `MALLOC_ARENA_MAX` no longer reach the worker either.
- The render route's JSON answer adds `pdfDigest` and `dataDigest`, and its
  PDF answer `X-Registry-Pdf-Digest` and `X-Registry-Data-Digest`: the same
  hashes labelled `sha256:<hex>`, the form `package.expectedDigest` takes.
  `pdfSha256`, `dataSha256`, `X-Registry-Pdf-Sha256` and
  `X-Registry-Data-Sha256` are deprecated and still sent. The OpenAPI document
  marks them deprecated and now declares each route's response headers and
  JSON members. `compile --format json` adds `pdfDigest`, `dataDigest` and
  `packageDigest` beside `pdfSha256`, `dataSha256` and `bundleHash`.
  `registry-render-client`'s `RenderedDocument` gains `pdf_digest` and
  `data_digest`, which it requires and checks against the bare hex, so it
  needs a server from this release; the Node and Python bindings return
  them.
- `serve` reads a render worker's answer straight into its typed form,
  refusing a member it does not know at its name, so a malformed answer
  costs the serving process no more memory than the answer's own bytes.
- The default HTTP problem detail reads "The request was refused; ..." in
  place of "The render request was refused; ...", since the seal route
  answers it too. The problem codes are unchanged.
- The render timeout also bounds a worker's exit after it answers: a worker
  that does not exit, or leaves a process holding its standard error open, is
  killed at the deadline with a warning, and its answer is kept, so it no
  longer holds the request and its render slot.
- On Linux, `serve` marks itself non-dumpable at startup, before it reads any
  secret: it writes no core dump, and another process running as the same user
  cannot read its `/proc` environment or memory.

## 0.45.0 - 2026-11-03

- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.

## 0.44.0 - 2026-10-27

- `registry-render check --bundle` reads an optional
  `check-acceptances.yaml`. An exact, reasoned acceptance keeps its warning
  visible while allowing `--deny-warnings` to pass; errors remain refusals.
- Add shared OIDC resource-token authentication to the serving adapter, with
  `render:render` scope and cached signing-key readiness. Legacy API keys remain
  available. Audit callers fingerprint the exact verified credential.
- BREAKING: HTTP problem codes change from bare Render slugs to `render.*`
  codes in the shared six-member envelope. HTTP details use fixed safe guidance;
  local CLI diagnostics retain their detail and existing exit codes. Missing
  scope returns 403, unavailable verification returns 503, and unknown routes
  return a typed 404. Their new CLI categories use exits 23, 24 and 25.
- Add bounded Rust, Node and Python serving clients with validation before token
  acquisition, canonical token-provider errors, and explicit transport outcome
  uncertainty. Default unified packages retain the seven-product roster;
  `--include-render` adds Render to explicit local candidates while its
  release-client hold remains in place.
- Document the observed v0.43.0 native and emulated worker results, their differing
  inputs and environment, and the unresolved cause of the emulator failure.
- PDF responses expose `X-Registry-Warning-Count`, including zero, so callers
  can withhold a PDF with render warnings. The JSON response retains warning
  details; headers contain only the count.
- Add Linux arm64 and macOS arm64 release packaging and a transactional installer.
  The macOS archive retains the FIPS library beside the executable.
## 0.43.0 - 2026-10-21

- BREAKING: label values now use the shared display-text rules and refuse Unicode
  controls that can invisibly reorder human-readable text while retaining
  multilingual joiners and direction marks.
- BREAKING: a bundle now refuses document ids or label keys that differ only by `-`
  versus `_` in one namespace and reports both authored definitions.

## 0.42.0 - 2026-10-20

- `registry-render init` prints a first render command that runs as printed
  from any directory: its `--data` path names the scaffold's own fixture.

## 0.41.0 - 2026-10-13

- No user-visible product changes in this release.

## v0.40.0 - 2026-10-11

- Runtime file flags use the help text "Runtime configuration file" and
  show `ABSOLUTE_FILE` wherever an absolute input path is required.

- A label table with no envelope is told the whole shape: after the envelope
  lines, write the label keys as a mapping under `labels:`.
- BREAKING: `manifest.yaml` opens with
  `apiVersion: id.registrystack.org/formats/render/bundle/v1alpha1`, and each
  document names its files with `entryFile` and `schemaFile` in place of
  `entry` and `schema`. The previous apiVersion and keys are refused with a
  diagnostic naming the replacement.
- BREAKING: each `labels/<locale>.yaml` opens with
  `apiVersion: id.registrystack.org/formats/render/labels/v1alpha1` and
  `kind: RenderLabels` and holds its keys under `labels`. Label keys,
  document ids, and label locales are local identifiers: a lowercase letter,
  then up to 63 lowercase letters, digits, `-`, or `_`.
- BREAKING: the manifest and label tables are read by the shared
  configuration reader. They refuse `${...}`, unknown, duplicate, and null
  keys, and a repeated locale, at the line and column of each; every missing
  or refused file in a bundle is reported in one run, and a failure prints
  the reader's diagnostics after Render's own sentence (`--json` adds them
  to the problem document as `diagnostics`).
- BREAKING: `runtime.yaml` opens with
  `apiVersion: id.registrystack.org/formats/render/runtime/v1alpha1` and
  takes the shared member names: `listener.shutdownGraceMilliseconds` (the
  seconds value times 1000), `limits.maximumOutputBytes`,
  `limits.maximumRequestBytes`, `limits.maximumConcurrentRenders`, and
  `audit.retentionDays`. The previous apiVersion and keys are refused with a
  diagnostic naming the replacement.
- BREAKING: every runtime limit is bounded: `renderTimeoutSeconds` is 1 to
  3600, and `maximumOutputBytes` and `maximumRequestBytes` are at least 1.
- BREAKING: a refused runtime file prints every finding in the shared
  diagnostic shape on standard error, each at its line and column. A public
  `listener.bind` is refused wherever the file is read, not only when serve
  starts.
- BREAKING: `bundleVersion` and each document's `version` count from 1; 0 is
  refused with `config.out-of-range`.
- BREAKING: `registry-render check` is the offline check. It reports every
  finding in the shared diagnostic shape with a summary line, writes one
  `RenderCtlReport` document under `--format json`, takes
  `--deny-warnings`, and exits 0, 1 (refused), 2 (usage), or 3 (unreadable
  input) in place of the problem kind's code (3, 4, 7, 8, or 20).
  `--runtime-config` alone checks the runtime file without a package or
  secret, and `--environment` substitutes `${VAR}` from the current
  environment. `--require-audit-under` takes an absolute directory and
  needs `--runtime-config`. Every YAML file in a bundle is identified by its
  envelope: a file of another kind is refused by `check` and `package`, and
  an unused label table or a file without an envelope is a warning. A link
  on an `entryFile` or `schemaFile` path is refused at that member, before
  any finding about the package as a whole.
- JSON Schemas for the bundle manifest, label tables, and runtime file are
  generated from the reader types under `products/render/schemas`, and
  `editors/configure.py render` maps them.
- Rebuild every package with `registry-render package` and repin
  `package.expectedDigest`: the maintained example digests moved, and their
  PDF and data hashes did not.

Migration steps and the diagnostic code table:
[`release/notes/config-conventions/render.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/render.md).
