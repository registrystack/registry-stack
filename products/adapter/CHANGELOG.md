# Registry Adapter changelog

## Unreleased

## 0.63.0

- BREAKING: Connector operation descriptors use `Product::Booking` and the
  wire value `booking`. Update consumers of the descriptor before reading
  a new inventory. The set of available job destinations is unchanged.

- BREAKING: Ingestion jobs reject the `signed-coordinator-event` destination
  and its runtime binding. Keep jobs with outstanding deliveries on their
  original installation. Remove completed jobs from the deployment and
  remove their bindings. Do not redirect pending events to the register.
  Authenticated webhook ingress still wakes the source reader.

  Before retirement, an event job selected
  `destination.type: signed-coordinator-event`. After retirement,
  that job is absent. A separate job that should submit a BReg Proposal
  needs its own permission, receiver and pinned mapping. See the
  [ODK Central job](examples/odk-central-job/job.yaml) for a complete
  `destination` with `type: direct-breg` and `mode: proposal`.

  Check each retained job offline with its own pack and runtime. For example,
  run this from the repository root with the example credential references configured.

  ```sh
  job=products/adapter/examples/odk-central-job
  adapterctl job check products/adapter/packs/odk-central/pack.yaml "$job/job.yaml" \
    --runtime-config "$job/job-runtime.example.yaml" \
    --profile "$job/profile.yaml" --project-file "$job/project.yaml"
  ```

  Expect a successful compilation with no source read or send.

- BREAKING: `listener.tlsTermination` is now required in the Adapter runtime
  file, for the record service and the payment service. It states where TLS
  ends. `adapter serve` and `adapterctl check` refuse a `listener.bind` that it
  and the optional `listener.networkExposure` do not allow, with
  `adapter.runtime.public-bind`. Use a fresh installation for v0.63.0.
  Keep the runtime files separate. v0.62.0 refuses the new members.
  The listener requirement does not apply to the job runtime file.

  1. For a loopback `bind`, add `tlsTermination: loopback-plaintext`.
  2. For a private address behind your TLS proxy, add
     `tlsTermination: operator-controlled-upstream`.
  3. For `0.0.0.0` or `[::]` in a private container network, add
     `tlsTermination: operator-controlled-upstream` and
     `networkExposure: container-private`.
  4. Move a public address to one of these layouts.

  Confirm with `adapterctl check PROJECT --runtime-config FILE` of the new
  release. A payment service without a project has no offline check of this
  file. `adapter serve` checks it before it opens the database or the listener.

  On one host, before:

  ```yaml
  listener:
    bind: 127.0.0.1:8080
  ```

  After:

  ```yaml
  listener:
    bind: 127.0.0.1:8080
    tlsTermination: loopback-plaintext
  ```

  In a container, before:

  ```yaml
  listener:
    bind: 0.0.0.0:8080
  ```

  After:

  ```yaml
  listener:
    bind: 0.0.0.0:8080
    tlsTermination: operator-controlled-upstream
    networkExposure: container-private
  ```

- `adapterctl check --runtime-config` refuses a `database` secret reference that
  is malformed or names a provider that is not enabled. Before, only the start
  of the runtime refused it.
- The payment host refuses a provider pack whose `id` is longer than 64
  characters or starts with a digit, as its schema already did.
- Refusals of the `audit` block of the runtime file use the same text as the other products:
  the rule, and what to write instead.
  A missing `path` or `retentionDays` is reported at `/audit`, with its line. The
  codes stay the same.
- Fixed: a migration of `adapter-job` stops after 5 seconds when another session
  holds a lock on one of its tables. Before, it could wait without limit and
  block every query that came after it. End the other session and run
  `adapter-job init-store` again. Nothing is changed until then.
- Fixed: `adapter` logs the warnings of its audit writer, such as an audit file that
  cannot be written. `adapter` and `adapter-job` log when a development posture loads
  a secret file that production refuses. Before, the log filter hid these warnings.
- The receipt lookup of a disbursement answers
  `adapter.payment.receipt-unresolved` when the caller has no saved command
  under the key, as the lookup of a collection does. Before, it answered
  `adapter.payment.not-found`, which a connection that does not exist still
  answers.
- An ingestion job reports an SFTP server that stops answering as
  `adapter.job.read-timeout`. Before, it often gave up as much as one second
  early and reported a different code, such as `adapter.job.sftp-malformed`.
- Usage errors of `adapterctl` are consistent with those of the other operator
  CLIs. They name the declared argument that is wrong with its value name,
  list the accepted values or the range where these are declared, show the
  usage except when only a value was refused, and point to `--help`. They do
  not repeat what was typed as a value. An extra positional argument is now
  reported as `unexpected argument`, before as `unexpected positional
  argument`.
- The KoboToolbox BReg example keeps one household for each Kobo submission,
  through a unique constraint on `source-submission-id`.
- `adapterctl init` writes an `AGENTS.md` that leads an AI coding tool to the
  documentation of the installed version. You can edit or delete it. When a
  `service.yaml` already exists in the parent directory or in the directory
  given, `init` links to the steps that add the new project to that service.

## 0.62.0

- A disbursement request answers `adapter.payment.outcome-unknown` when the
  provider accepted it and the acceptance cannot be saved, or when a repeated
  request has found the recorded send and then cannot read or save its result.
  Coordinator holds the call as uncertain. A repeated request that cannot look
  up the attempt at all answers `adapter.payment.unavailable`. While the
  attempt is recorded as sent, a repeated request sends nothing and gets the
  same answer.
- When two requests for one disbursement instruction arrive at the same moment,
  the second one continues with the saved attempt. Before, it could answer
  `adapter.payment.conflict` although the first one had sent the payment. While
  the first one is still at work, the second one can answer
  `adapter.payment.outcome-unknown`.
- When two status reads or two confirmations of one disbursement overlap, the
  second one is answered from the saved attempt. Before, it could answer
  `adapter.payment.conflict` although the first one had succeeded.
- When two requests for one bill arrive at the same moment, the second one
  continues with the saved collection. Before, it could answer
  `adapter.payment.conflict` although the first one had asked for the payment.
  While the first one is still at work, the second one answers
  `adapter.payment.unavailable` and can be repeated.
- Before the first send of a disbursement, the payment service reads the
  instruction in the register and requires that it is bound to this attempt and
  not confirmed. A confirmed instruction answers
  `adapter.payment.recovery-held`, and a register that cannot be read answers
  `adapter.payment.unavailable`. Nothing is sent in either case.

## 0.61.0

- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted).
- BREAKING: Endpoint `attemptTimeoutMilliseconds` is now capped at `300000`
  (facade and job endpoints keep the tighter `10000` limit).

- BREAKING: Facade and payment `Idempotency-Key` headers (excluding the
  GovStack Write structured-field carve-out) now require one header of visible
  ASCII bytes (`0x21..=0x7e`), without spaces: 1 to 256 bytes for the facade
  and 1 to 128 for payments. Facade refusals return `400` instead of `422`.
  Settle work started under a key with spaces before upgrading: retrying it
  with a new key can repeat its effect.

- A simulator collection retry can report a verified payer cancellation or
  decline under a separate `registry.failureReport` credential. The original
  attempt stays reserved. Only the reference billing service can authorise
  one successor bill for that version.

- Evidence packs can use `handoff` between two fixed HTTP reads. It isolates
  the second request and checks the path, query or nested JSON value against
  the first verified fact before sending, including on a credential refresh.

- The original collection service can reopen a pending simulator checkout
  with `POST /v1/payments/{connection}/collections/{collectionId}/checkout`
  and the exact bill ID and version. The Rust client checks the destination
  against the configured simulator origin. Acceptance and status stay link-free.
  Hosted payments with a return URL expire after 30 minutes.

- The `breg-records` pack treats BReg's `409 mutation.proposal-required` as a
  final refusal, as it did the `400 request.invalid` that BReg returned before.
  A GovStack Create or Update of a Record type whose changes need a Proposal
  still answers `502`. Replace the pack and its digest in your project when
  you upgrade BReg. With the older pack, the caller is asked to retry a write
  that cannot succeed. The pack also treats `422 field.rule-failed` as invalid
  content and answers `422`, and treats `409 hierarchy.cycle`,
  `hierarchy.too-deep` and `hierarchy.move-too-large` as final refusals that
  answer `502`.

- The facade and payment host runtime pool now opens at most
  `database.pool.maximumConnections` PostgreSQL connections (`2` to `128`,
  default `10`, was a fixed `32`) and its sessions carry a 30-second `statement_timeout` and
  `idle_in_transaction_session_timeout`. To keep the earlier size set
  `database.pool.maximumConnections: 32`. The session settings are sent as
  startup options, and a value you set in the connection URL's options takes
  precedence. The payment module holds one connection per in-flight collection
  call (up to 8) and each call needs a second connection for its saves, so size
  the pool above that when collections run concurrently. The startup migration
  pool keeps socket bounds only, a pool of `2`, and idempotency, payment and
  G2P migrations set a 5-second transaction `lock_timeout`.
- `adapter-job` schema migration now runs inside one transaction under
  `pg_catalog.pg_advisory_xact_lock`, preventing a failed or cancelled
  migration from returning a pooled runtime connection with a dangling
  session-level advisory lock.

- Experimental mappings can look up an exact pack code, select fields
  from each child and join arrays in one supplied snapshot. Accepted
  preview samples can pin the complete result with `outputFile`.
  Upgrade the tools and host together before using these additions.
  Existing scalar models and handwritten scripts keep their current workflow.
- Project and direct ingestion bindings can pin a generated script to its
  mapping and schema. Review table changes even when script bytes stay the
  same. If a pending hand-off no longer matches, restore the original
  approved set or reconcile it with the receiver.
- The source-built `registry-transform` CLI runs the same mapping on local
  JSON files. See [the district example](examples/transform/README.md).

- BREAKING: The facade writes its audit journal through the platform audit
  writer, as the Base Registry Engine does, and no longer keeps it in
  PostgreSQL. The runtime `audit` block takes the shared members:
  `hashKeyRef` (required), `destination` (`file`, the default, or `stdout`),
  `path` (required with `file`), `rotateBytes` and `retentionDays`.
  Each exchange writes a request entry before any source I/O and a response
  entry when it answers. With `file` the request entry is synced to disk
  first. With `stdout` it is handed to the collector first, and its
  durability is the collector's. Callers appear as keyed `hmac-sha256:`
  references, never a subject. `adapterctl check --runtime-config` refuses an
  `audit` block that `adapter serve` would refuse, such as a file destination
  without `path`, with `adapter.runtime.invalid-audit`. `adapter serve`
  refuses with that code, the member and the fix an audit key it cannot
  resolve or shorter than 32 bytes, and an audit file it cannot open. It
  creates a missing audit directory owner-only.
  See [Audit and data minimisation](../../docs/site/src/content/docs/configure/adapter.mdx#audit-and-data-minimisation).
- The `exchangeCreated` entry's verified `callContext` names the person
  behind a Session call as a keyed `principalPseudonym`, or the service as a
  keyed `clientPseudonym`, under the `audit.hashKeyRef` key, as every other
  product on the shared audit writer does. These references match another
  product's only under the same key. No plain subject is written.
- An exchange whose events outgrow one audit entry writes them across
  several response entries in order, each with `part.index` and `part.count`
  and the exchange's outcome, so a long exchange stays within the writer's
  1 MiB entry cap. Fewer parts on disk than `count` means a later part was
  refused and the caller was answered `500`. An event `detail` over 16 KiB
  is recorded as an `omitted` marker with its size, and logged.
- An exact replay of a stored asynchronous `202` records `exchangeAccepted`,
  as a replayed completion records `exchangeCompleted`, so the replay's
  response entry reads `accepted` instead of `unfinished`.
- BREAKING: A write commits its stored response in PostgreSQL before its final
  audit entry, so the two are no longer one transaction. A crash or audit
  failure between them answers the caller with an error and leaves the
  exchange with no `completed` entry. A retry with the same key replays the
  committed response without a fresh send.
- PostgreSQL is required only for state. A facade that serves only reads runs
  without a `database` block, and `adapterctl provision` reports that it has
  nothing to provision. A facade that serves a write, or hosts payments,
  refuses to start without one and names why.
- `adapter serve`, `adapterctl check` and `adapterctl provision` decide
  whether a deployment needs its `database` block by one rule, with the same
  refusal text. `check` and `provision` count every write the project binds
  and `serve` counts the writes it serves, so they are never less strict than
  `serve` and never call a stateful deployment read-only.
  `adapterctl check --runtime-config` refuses a project that serves a write
  without a `database` block (`adapter.runtime.database-required`).
  `adapterctl check --payments-config FILE` reads and checks the payment file
  `adapter serve --payments-config` reads, and a payment host then needs the
  block too.
- A read-only facade that declares a `database` block no longer connects to
  it, migrates it or checks it for readiness. `adapterctl check` reports the
  block as unused in a `database` note, which fails no strict mode.
  `adapterctl provision [PROJECT]` (and `--payments-config FILE`) applies
  the same rule and reports nothing to provision for such a deployment.
  Without either, `provision` still provisions the declared block.
- BREAKING: The effective contract readback names its audit readiness
  `readiness.audit` instead of `readiness.journal`, and the metric
  `adapter_journal_write_failures_total` is now
  `adapter_audit_write_failures_total`, matching
  `render_audit_write_failures_total`. Clients that read the old field, and
  dashboards or alerts on the old metric, need the new names. MCP and the
  TypeScript client read the new field.
- BREAKING: Replace `audit: {retentionDays: 90}` in each runtime file, including
  payment-only deployments. For standard output, use
  `audit: {destination: stdout, hashKeyRef: secret:file/adapter-audit-key}`.
  Omit `path`, `rotateBytes` and `retentionDays`. For `file`, supply the
  key reference and an absolute `path`. Retention then applies to rotated
  files. `audit.hashKeyCustody` defaults to `operator-provisioned`.
  Reserve `development-generated` for development.
  Check a facade with `adapterctl check PROJECT --runtime-config FILE`,
  adding `--payments-config` with the payment file when applicable.
  Remove the `database` block from a read-only facade if you want it to
  run without PostgreSQL. The runtime role needs no journal grant.
  New databases no longer get the
  `adapter_journal_events` and `adapter_schema_migrations` tables. In an
  existing database the Adapter leaves them untouched: export
  `adapter_journal_events` if you must keep its history, then drop both
  tables yourself. The `adapter_retention_sweep_failures_total` metric no
  longer has a `journal` store.
- Migration for containers and replicas: with `file`, a container needs a
  writable, persistent, owner-only directory mounted at the directory of
  `audit.path`, or `audit.destination: stdout`. The release image carries no
  writable directory, so without the mount the facade refuses to start, and
  scratch storage loses the journal on every restart. Two replicas cannot
  share one `audit.path`: the file destination takes a single-writer lock.
  Give each replica its own path, or use `stdout`, and collect the journal
  from every replica. Caller references match across replicas only with the
  same `audit.hashKeyRef` key and runtime `id`.
- The runtime format requires the `audit` block, and a facade uses it only
  when it serves a project. A payment-only host
  (`adapter serve --payments-config` without `--project`) never opens it, and
  payment audit rows stay in PostgreSQL.
- A collection connection can bind and report receipts as separate BReg
  clients. Give `registry.bindCredential` or `registry.receiptCredential` its
  own `credentialRef` and `credentialIdentity`. The shared
  `registry.credentialRef` always reads bills and acts for an Action without
  its own block, so once both have their own, narrow it to bill reads.
  A retained attempt keeps the credential it started with. When that
  reference no longer resolves, the attempt answers unavailable and the log
  names the operation and the reference, never its value.
  `adapterctl payments check` lists the identity each operation uses (#3398).
- A simulator collection connection takes an optional `returnUrl`. The host
  sends it as `X-Return-URL`, and the simulator then holds each collection
  pending until the payer chooses Pay, Decline or Cancel at its hosted page
  or the checkout expires.
  A retry sends the URL the attempt started with. The outcome still comes
  only from the provider status (#3399). Use the separate checkout read
  to open the page from the typed payment API (#3400).
- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix, never the address. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).

## 0.60.0

- Remove `Registry-Acting-For` and `Registry-Acting-For-Actor` from direct
  facade and payment calls. After bearer and optional context checks pass,
  either header triggers HTTP 403 even without a verifier.
  Configure `authentication.callContext` to verify Session's optional `Txn-Token`.
  See [call context and refusal codes](../../docs/site/src/content/docs/configure/adapter.mdx#verify-call-context-from-session).
- The facade records verified context only on `exchangeCreated`. GovStack
  records the trace ID from the response `traceparent` as `detail.traceId`
  there even on exact replay.
- [Trace a payment request](../../docs/site/src/content/docs/configure/adapter.mdx#trace-a-payment-request)
  by matching the response `traceparent` trace ID to `trace_id` on every
  event the request writes, including status reads and receipt lookups.
  Payment responses continue a valid incoming trace or return a generated one.
  Both payment event tables also record verified context in `call_context`.
  Background events leave both columns `NULL`.
- BREAKING: `adapterctl check`, `adapterctl job check`, and
  `adapterctl payments check` now enforce runtime path and permission rules
  offline. Name the file by a path without `..` components or symbolic
  links. When you omit `--runtime-config`,
  the job check applies the same rules to `job-runtime.yaml` beside the pack.
  It exits `1` for a directory or dangling link and `3` for a missing or
  unreadable file. Job and payment diagnostics keep the supplied path. See
  [offline runtime file checks](../../docs/site/src/content/docs/reference/configuration-files.mdx#offline-runtime-file-checks).

- The `openspp-api-v2` pack and [OpenSPP Consultation example](examples/openspp-consultation/README.md)
  support Retrieve and Lookup by external identifier. The example exposes only
  `active` in the Record's data. Synthetic fixtures cover the source exchanges.

- BREAKING: Align `adapterctl` with platform CLI conventions (`CFG-CLI-1`,
  `CFG-CLI-4`, `CFG-DIAG-4`). Rename `--runtime` to `--runtime-config` on
  `check`, `job check`, and `verify --live`, and rename `--project` to
  `--project-file` (still paired with `--profile`, pass both or neither) on
  `job check`. Neither old flag keeps an alias, and passing `--runtime` or
  `--project` exits `2` without reading or writing files. Every
  `adapterctl --format json` report adds the top-level `version` member holding
  the displayed `adapterctl` CLI version, and `adapterctl payments check-pack`
  moves the provider pack version from `version` to `packVersion` (beside
  `packId`) so it does not collide with the top-level CLI `version` member.
  Update strict JSON parsers to accept the top-level `version` member, and
  update scripts or parsers reading `payments check-pack` output from `version`
  to `packVersion`. The server binaries `adapter` and `adapter-job` are
  unchanged. Updated commands:
  `adapterctl check <PROJECT> --runtime-config <RUNTIME_FILE>`,
  `adapterctl job check <PACK> <JOB> --runtime-config <RUNTIME_FILE> --profile <PROFILE_FILE> --project-file <PROJECT_FILE>`,
  and `adapterctl verify --live <PROJECT> --runtime-config <RUNTIME_FILE>`.

## 0.59.0

- BREAKING: The Registry Adapter facade refuses an access token that carries
  `act`, `may_act`, or `cnf` with HTTP 401 under the `delegation` or
  `sender-constraint` check, because it declares no delegation and checks no
  proof of possession.

## 0.50.0 to 0.58.0

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file and the `store` block of an ingestion job runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.
  This applies to both the facade and the job store, which uses `store.transport`.

- Adapter job check and startup identify signed Coordinator destination origin,
  private range and TLS transport refusals with a configuration path and a fix.
  The diagnostics omit configured URL, CIDR, trust profile and key values.

- BREAKING: Native `breg-records` v1 contracts publish `recordId` as the
  record path argument. Replace `record_id` in generated client and MCP path
  arguments. Refresh the Live Effective Contract and its pinned digest
  together. Operation names and concrete HTTP URLs stay the same.

- BREAKING: Payment problems emit canonical Adapter HTTPS type URIs. Upgrade
  strict payment clients before or together with the payment host. Updated
  clients still read the matching enumerated legacy Payment URNs.

## 0.49.0 - 2026-12-01

- BREAKING: The Rust payment protocol and client accept the optional `failedCheck` problem member while rejecting other unknown members. Migration: set `failed_check: None` in existing `PaymentProblem` struct literals that carry no failed check.

- BREAKING: The BReg Records profile uses `registryId` and `datasetId` parts, and normalized record wrappers use `revisionId`. Migration: update project bindings and wrappers, then relock and recompile each affected project.

- BREAKING: Adapter record wrappers and profiles use `recordId`. Migration: rename `recordIdentifier` to `recordId` in profile templates and pack scripts, then regenerate the profile and pack digests.

- Standalone payments and job hook listeners serve `GET` and `HEAD` on `/health` and `/ready`. Readiness checks the local store and serving lifecycle. The facade also checks configured payment grants. A job hook on a probe path still authenticates `POST`.

- Use `adapterctl job provision` to create the job store database and login roles. With a separate migration credential, `init-store` applies the schema and grants the runtime role access to the job tables.

- BREAKING: Adapter refuses a runtime configuration file that another account can change. Migration: make the file and its directories owned by root or the runtime account and not writable by others.
- BREAKING: Adapter job refuses a runtime configuration file that another account can change. Migration: make the file and its directories owned by root or the runtime account and not writable by others.

- Add a generated TypeScript client for the default Adapter example (`@registrystack/client/products/adapter-dhis2-tracker`) and Adapter project support in `registry-generate`, and align profile-compiled `generated/openapi.json` contracts with runtime behavior by declaring `application/problem+json` on profile problem responses (merging overlapping statuses such as 503 with `anyOf`), the required `Idempotency-Key` header on write operations, and `x-registry-adapter-readOnly: true` on read-only `POST` operations. Regenerate committed profile `generated/openapi.json` files with `adapterctl compile`.

- BREAKING: A valid token whose caller is not admitted (its actor kind or its client) answers HTTP 403 (`https://govstack.global/problems/digital-registries/forbidden` on the facade, including `GET /.well-known/registry-adapter/effective-contract`, and `adapter.payment.forbidden` on payment routes) instead of HTTP 401, and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 alongside live key-source outages. Migration: Treat HTTP 403 on valid tokens as caller admission failure rather than retrying token acquisition, regenerate compiled OpenAPI contracts for `effective-contract` 403 responses, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.
- BREAKING: Production runtimes refuse bearer tokens carrying `registry_posture: development` on every facade and payment route with HTTP 401. Development runtimes accept them. Migration: Point production Adapter deployments at production token issuers.
- Clean up managed project data through `rstack dev` after fixture runs.

- BREAKING: Rust client configurations take a peer policy in `PaymentClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.

- Adapter payment bridges and direct BReg job destinations accept development BReg responses when the runtime declares development.

- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the Adapter's database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- Under `store.transport: loopback-plaintext` or `private-network-plaintext`, the job store connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- Under `database.transport` or `store.transport` set to `loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. Write `host=::1`. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works.

- Start a local development run from the starter with `rstack dev start`.
- BREAKING: the facade and payment runtime read the issuer map under
  `oidc.issuers`. Each entry has its own signing keys and client list, and
  all entries share the audience published by the effective contract.
  Migration: Move the issuer settings and top-level `allowedClients` into a named issuer entry.
- BREAKING: ID tokens are refused under `accessTokenType: JWT`.
  Migration: Send an access token issued for the Adapter audience.
- BREAKING: identity-only tokens without a declared caller kind are refused.
  Migration: Request the access profile's scope or declare the caller kind for the issuer or client.
- Every 401 carries a Bearer challenge.
- `adapterctl generate identity-facts` writes the caller requirements for one issuer.
- Development refusal bodies include `failedCheck`.
- `adapterctl check` lists each explicit production setting with its file and position.
- BREAKING: Adapter sources are https or loopback only. An endpoint binding
  on plain `http://` to a host that is not loopback now fails `adapterctl
  check` with `adapter.runtime.insecure-origin` at its `baseUrl`, and the
  facade and the job host refuse to start, even when `allowedPrivateCidrs`
  covers its address. For job endpoints, omission of the range no longer
  permits private addresses. Before, such a binding passed `check` and loaded, and
  each request that carried its credential (Basic, a static authorization or
  API key, or an OAuth2 bearer) was refused at send time with
  `egress.refused`, so the refusal surfaced only on traffic. A credential-free
  binding was sent to in plain HTTP inside the range, and is now refused too.
  A binding has no `transport` member, so
  `transport: private-network-plaintext`, which other products accept, is
  refused as an unknown key. `allowedPrivateCidrs` still decides which
  private addresses an https source may reach. Migration: Serve the source
  over https, or run a sidecar on the Adapter's host that carries the
  connection over TLS, such as a service-mesh proxy or a TLS tunnel, and bind
  the endpoint to it on loopback, for example `http://127.0.0.1:8081`.

- BREAKING: an Adapter job sends each Coordinator event with Standard
  Webhooks. The POST carries `accept`, `content-type`, `webhook-id`,
  `webhook-timestamp` and `webhook-signature`. The signature covers the
  envelope id, the send time in Unix seconds and the exact body bytes. A retry
  keeps the envelope id as `webhook-id` and signs with the time of that send.
  The Version 1 headers are no longer sent. Migration: Update receivers to verify Standard Webhooks using these
  headers and the exact body bytes.
- BREAKING: in the job runtime file, `destinations.<binding>.signingKeyRef` is
  now `hmacSha256KeyRef`. A job that declares a revised receiver also sets
  `destinations.<binding>.revisedReceiver.hmacSha256KeyRef`, and a job that
  declares none omits `revisedReceiver`. Startup refuses `signingKeyRef` with
  the replacement, a missing or extra `revisedReceiver`, and a key that is
  unavailable, shorter than 32 bytes, longer than 64 bytes or starts with
  `whsec_`. It also refuses the same key bytes in two triggers, including
  previous keys. Each refusal names the path and never a key byte.
  Migration: Replace `signingKeyRef` and give each configured receiver its own
  correctly sized key without a `whsec_` prefix.
- To rotate a trigger key, set `previousHmacSha256KeyRef` beside its
  `hmacSha256KeyRef`. The job sends two `v1,<base64>` entries, current first.
  Remove the previous reference after Coordinator holds the new key.

- A job pass records the declared posture when it takes the store lease.
  A pass, preview, rescan or identity rebind refuses with
  `adapter.job.posture-mismatch` when the store records a different posture.
  Use the recorded posture or use a fresh store when you change posture.
- BREAKING: an undeclared posture is production.
  Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs; rstack dev sets it for you.
- BREAKING: `check` without a declared posture reports development settings as errors.
  Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.
- BREAKING: the payment simulator collection provider is development only.
  Migration: Collections run under development until a live collection provider is accepted.
- Use `tlsTermination: loopback-plaintext` for new loopback listener configurations.
  Both `development-loopback` and `loopback-plaintext` relax the hook-listener port rule in either posture for loopback placement.
- BREAKING: issuer `allowInsecureHttp: true` is development only.
  Migration: Delete allowInsecureHttp where the issuer is on loopback: no setting is needed in any posture.
- BREAKING: production refuses `oidc.issuers.<id>.jwksSource.type: test-issuer`.
  Migration: Configure a production issuer or declare development for test runs.
- Development deployments can reach a database container using `transport: private-network-plaintext`.
- A payment reservation whose integrity check fails leaves the idempotency key available.
- BREAKING: the pool refusal gains the code `platform.database.test-only-plaintext`.
  Migration: Update scripts that match the old codes.
- BREAKING: development responses carry `Registry-Posture: development` and production refuses marked payment peer responses.
  Migration: Point production runtimes at production peers.
- The facade and job store accept loopback PostgreSQL plaintext in either posture.
  PostgreSQL job sources accept `tls.type: loopback-plaintext` for loopback hosts.
- Adapter startup records each explicit `anonymousHttps: operator-approved` acknowledgement.

- `adapterctl verify` and `adapterctl job check` accept `--posture` and read
  `REGISTRY_STACK_POSTURE`. Their JSON reports include the declared posture and its source.
- `adapter-job check` reports `posture`, `developmentSettings` and
  `explicitProductionSettings`. The `posture` object includes its value and source.
- `adapter-job status` reports `adapter.job.posture-mismatch` in `findings` when the
  store records a different posture.
- BREAKING: `adapter-job init-store` upgrades the job store to schema 105.
  Earlier binaries refuse the upgraded store. Migration: Stop earlier job
  binaries and back up the store before running `init-store`.
- New payment access and disbursement audit rows carry the declared posture.
- A PostgreSQL job source using loopback plaintext with `localhost` requires
  every resolved address to be loopback.
- `adapterctl check` lists `anonymousHttps: operator-approved` in
  `explicitProductionSettings`. The acknowledgement passes `--deny-warnings`.

- BREAKING: the upgraded journal (schema 600) refuses journal writes from
  earlier Adapter releases. Each new journal row carries the declared posture.
  Migration: Stop every earlier Adapter process before upgrading the same
  database. Restore a backup before rolling back past this release.

- A secret file the Adapter or an Adapter job refuses names the failed
  check and its fix. A link below the secret root now loads, so the hint
  that a link reads as a missing file is gone.

- `adapterctl provision --runtime-config FILE` creates the migration and
  runtime roles and the database from the runtime file's two database URLs, as
  a non-superuser administrator over verified TLS or loopback plaintext. It can also print the script with
  `--print-sql`. Running it again creates only what is missing and refuses a
  role whose password differs from its URL. The runtime role gets only
  `CONNECT`, and `adapter serve` grants its table privileges at startup as
  before.
  It accepts `database.transport: loopback-plaintext` from the runtime file
  in both postures using the runtime loopback host rule.
  It refuses `private-network-plaintext` execution (`platform.provision.transport-unsupported`).
  It validates the runtime file under the declared posture before printing SQL
  or connecting to PostgreSQL.
- A scope refusal on the facade and the payment routes now writes the scope
  claim name, the scope the operation requires and the access profile or
  payment connection it applies to on its `request refused` line. The values
  come from the deployment's configuration and never from the caller's token.
  Production answers are unchanged.
- A static key set that the facade refuses at startup states the rule it
  broke, so the operator can correct the document without reading the source.
- The job host's hook ingress also counts
  and logs every refused credential and rate limit under
  `adapter_job_request_refusals_total{check}`, with no answer change, and the
  fixture destination and the plaintext test RabbitMQ and PostgreSQL sources
  use the Adapter's one loopback definition (the RabbitMQ and PostgreSQL test
  sources still take address literals only).
- The payment routes count and log every refused caller under the check that
  refused it, in the same `adapter_request_refusals_total{check}` counter and
  `request refused` line as the facade. Counting and logging do not change
  refusal answers. The simulator
  provider connection and a payment provider base URL accept the same
  loopback address literals as the rest of the Adapter (the rest of
  `127.0.0.0/8`, `::1` and the IPv4-mapped forms) and still refuse the name
  `localhost`.
- The facade counts and logs every refused caller under the check that
  refused it. `adapter_request_refusals_total{check}` rises by one and the log
  carries one `request refused` line with the fixed `failed_check` label, at
  most five lines per check per minute, replacing the per-stage
  authentication log line. Counting and logging do not change refusal answers.
  Loopback is one definition
  everywhere the Adapter decides it: the rest of `127.0.0.0/8`, `::1` and the
  IPv4-mapped forms count beside `127.0.0.1`, the name `localhost` is pinned to
  loopback addresses, and `a.localhost` and `localhost.` stay named hosts.
- BREAKING: the facade listener answers `GET /health` and `GET /ready` without
  authentication. `/health` answers `{"status":"ok"}`. `/ready` answers `200`
  with `status: "ready"`, `posture` and `developmentSettings` when the journal
  migrations match the binary, the runtime role has the required journal and
  configured payment privileges, and the listener is not shutting down. It
  returns a constant 503 `{"status":"not-ready"}` otherwise. The bodies never vary with the
  project. A project operation whose facade path is `/health` or `/ready` is
  unserved under `adapter.operation.reserved-facade-path`. Migration: Rename
  the record type or change the operation path so no binding's concrete path
  is `/health`, `/ready` or the effective-contract path. `adapterctl check`
  refuses such a binding with `adapter.project.reserved-facade-path` and
  `adapterctl compile` refuses it with `adapterctl.compile.reserved-path`.
  Probes that parse the new readiness body should accept the posture members.
- `adapter serve` grants the runtime database role the table privileges its
  deployment needs, after it migrates and before it listens, when the runtime
  and migration sessions run as different roles. The grantee is the role the
  runtime session reports as its `current_user`, read before any grant, never
  the name in a URL. A runtime connection that fails stops startup before any
  grant. The grants are the ones the startup check already required, plus
  `USAGE` on the schema. Only privileges the role lacks are granted, in one
  transaction under an advisory lock, and nothing more: no default privileges,
  no revoke. A successful grant logs one line naming the role and the number
  of privileges. No grant is made to a role that lacks a privilege and has
  members that would inherit it. A member that holds `ADMIN OPTION` on the
  role and has no members of its own does not count. A grant the migration
  role has no right to make (it does not own the object) stops startup with
  the missing privilege named and rolls everything back. With one role in both
  sessions, no grant is issued. The payment tables under
  `--payments-config` follow the same rules: the collection tables always, the
  G2P tables when `payments.yaml` declares disbursement connections, with
  `USAGE` on their events sequences, in the facade's grant transaction or, when
  serving payments without a project, in a grant step of their own that also
  grants `USAGE` on the schema. The runtime role must exist,
  and the migration role must own the tables.
- `adapter serve --payments-config` hosts typed synthetic payment collection
  operations on the shared listener and PostgreSQL store, including without
  a record project. Connections bind institution/service scope, admitted
  callers, provider tenant/biller and separate BReg reporting credentials.
  Retained attempts preserve their original binding and exact commands across
  response loss and restart. Only a confirmed, correlated receipt can mark
  the authoritative bill paid. One attempt is permitted per bill version,
  including after definitive failure. Collections are simulation-only: a
  collection binding other than the simulator with `simulation: true` is
  refused with `adapter.payment.collection-simulation-only`. Live collection
  providers, replacement attempts, refunds and settlement are outside this
  slice.
- The same host serves typed G2P disbursements: request a disbursement from an
  approved BReg instruction, read its correlated provider observation, and
  report verified provider confirmation through a restricted BReg Action. An
  uncertain submission is never sent again. Disbursement connections pin a
  provider pack, passed to `adapter serve` with a repeatable
  `--payment-provider-pack`, and authenticate with `bearer` or, for Mifos
  Payment Hub EE, `mifos-legacy-signature`, which signs the exact Bulk request
  through a pinned Transit key and reads Operations status under a separate
  bearer credential. Full Linux CI exercises the signature with OpenBao and
  a synthetic provider. Verify your deployed provider pack and Mifos route
  in a sandbox before moving money. Verify beneficiary credit and settlement
  separately.
- `adapterctl payments check` validates connections offline and
  `adapterctl payments contract` exports their typed HTTP contract. Generated
  schemas, a native Coordinator workflow, the restricted BReg fee fixture,
  and a joined native acceptance runner accompany the payment host.

## 0.47.0 - 2026-11-21

- Accept an optional `project.label` and `project.description` in the project
  block, as the shared project block does. They are display text for
  people and change no compiled output.

- BREAKING: `database.trustedRootCertificateRef` -> `database.caBundleRef` in
  the runtime configuration, and `store.trustedRootCertificateRef` ->
  `store.caBundleRef` in the job runtime configuration, as a pre-1.0 cleanup,
  to match the `caBundleRef` the other TLS blocks use. The old key is refused
  as an unknown key. The value is unchanged: a secret reference to the PEM CA
  bundle the connection trusts.

- Serve Prometheus metrics from the facade and from `adapter-job pass --loop`
  on an optional `metricsListener.bind` in the runtime document, off by default
  and loopback or private only. An address equal to the serving or hook
  listener is refused when the document is read. The facade reports requests by
  route template and status class, upstream failures by class (including
  status polls and recovery checks), journal write failures and retention sweep
  failures. The job reports items by state, including `held` and `refused`, the
  age of its last settled pass, pass failures, hook refusals and failed item
  samples. Item counts are read one scrape at a time, reused for 5 seconds and
  bounded by one 5 second scrape deadline. A metrics listener closes within 10
  seconds of a stop signal, even with a stalled client. Held items stay
  read-only: the owning product resolves them.
- The facade and job metrics listeners accept
  `metricsListener.networkExposure`. Set `metricsListener.networkExposure:
  container-private` to also allow the unspecified address (for example
  `0.0.0.0`), for a container whose network is private to the deployment. The
  default, `private-address`, keeps the loopback-or-private rule.
- The job's item counts take their statement timeout from one 5 second scrape
  deadline. Failed reads are logged by error class.

- PostgreSQL jobs can project bounded JSONB values, including the geometry
  and related rows in the [QField PostGIS example](examples/qfield-postgis/README.md).
  Item keys and query parameters keep their existing scalar contract.
- BREAKING: an ingestion job counts an item as possibly admitted when its
  BReg or Coordinator answer was lost and the retry was then refused,
  because that refusal says nothing about the first attempt. A later source
  edit or `rescan` of the item goes to the job's revised trigger, or is held
  as `adapter.job.revised-item` on a direct BReg job or a Coordinator job
  without one. An item whose first attempt never arrived is held the same
  way: correcting its source record does not deliver it, and no Adapter
  command releases a held item. A Coordinator item with no revised trigger
  to select is held instead of stopping the pass as
  `adapter.job.coordinator-receiver-changed`, and restoring the trigger does
  not resend it. A `rescan` of a refused item sends it to the receiver
  selected at that time, so adding a revised trigger after a refusal does
  not stop the pass. A refused item whose revised event may have been
  admitted is the exception: a `rescan` sends that event only to the same
  revised receiver with the same body, and a changed revised trigger,
  binding, `job.version` or projection stops the pass as
  `adapter.job.coordinator-receiver-changed` or
  `adapter.job.coordinator-body-changed` before any request. Store schema
  104 treats every refused revised event with a frozen receiver this way.
  It also marks a refused first registration with a recorded retry as
  possibly admitted. Before running `init-store` and resuming ingestion,
  check BReg or Coordinator for admissions of legacy refused items whose
  earlier attempts the store did not record.
- BREAKING: an asynchronous write is polled only at the source origin it was
  sent to. Before the send, its store row pins the configured `baseUrl` of
  every endpoint its write, status and uncertainty routes reach. A status GET,
  a bounded wait and a same-key retry poll only while the runtime
  configuration still gives those endpoints the same `baseUrl`; rotating a
  credential changes nothing. After a `baseUrl` change, an unfinished write is
  held and never polled: its status link answers the stored 202 and a retry
  answers 409 without `Retry-After`, until the original `baseUrl` is restored
  or the write expires. Each held poll logs a value-free warning. Let async
  writes settle before upgrading; rows written by an earlier version are
  quarantined and expire.
- BREAKING: an `oauth2-private-key-jwt` runtime credential and an adapter job's
  `direct-breg` destination require `clientAssertionAudience`, with no
  default. The client assertion carries it as its only audience and has the
  header `typ: client-authentication+jwt` (RFC 10070 section 4). A configuration
  without it fails to load with a refusal that names the member. Migration:
  set the audience member to the authorization server's issuer identifier,
  exactly as its metadata publishes it. The direct BReg receiver identity
  includes `clientAssertionAudience`, so a direct BReg item left pending by a
  previous binary whose stored receiver identity did not include it stops the
  pass as `adapter.job.breg-receiver-changed`
  before any BReg call, with the job position unchanged, and no configuration
  under this version releases it: run passes with the previous binary until
  `adapter-job status` lists no pending items, and take a database backup,
  before upgrading. After `init-store` the store is at schema 104, which the
  previous binary refuses: restore that backup, settle the items with the
  previous binary, then upgrade and run `init-store` again.

- An Adapter job can receive a governed offline QField submission. The
  [QField PostGIS example](examples/qfield-postgis/README.md) reads a completed
  submission (a site point, its boundary polygon and repeated contact rows) from
  the collection database that QFieldSync returns to, and starts a BReg Action
  or Proposal from it. A reconciliation step authorizes the result written back
  to the source.
- A projection pack whose `fieldsSchema` constrains which fields are present is
  refused when the projection compiles. Remove `required`,
  `minProperties`, `maxProperties`, `dependentRequired`, `dependentSchemas` and
  top-level composition keywords from the schema and describe each field only;
  each view already requests its own fields and every requested field must be
  returned.
- A reviewed projection operation serves BReg's read-only external views. See
  the BReg changelog and the
  [external projections pack](examples/external-projections/README.md).

## 0.46.0 - 2026-11-08

- A host protocol's verified response can carry one opaque attachment
  (`VerifiedHostProtocolResponse::with_attachment`) that the engine hands to
  the embedding Evidence host without reading it; the engine stays free of
  Evidence semantics. A second attachment in one Evidence acquisition fails
  the lookup as a protocol refusal, and an attachment the host does not read
  has no effect. Every acquisition now fixes one evaluation instant (the
  host-supplied one, or the wall clock read once at the start), and a host
  protocol verifier receives it from `HostProtocolWireResponse::evaluation_instant`
  so it never reads the wall clock itself. `registry-adapter-engine` depends
  on `chrono` in every build.
- BREAKING: pack scripts run on a deterministic engine, so the call deadline
  holds for every call a script can make. `timestamp`, `elapsed`, `sleep`,
  `exit`, `take`, `tag`, `set_tag`, `parse_json` and `get_fn_metadata_list`
  are no longer available, and string `pad` with an empty padding string,
  which never returned, now fails. A script that uses the `curry` keyword no
  longer compiles. A script that makes such a call fails the
  call as any failing script does; `adapterctl check` does not flag it.
  Evidence Sources run their packs on the same engine. Remove those calls.

- A mapping's preview samples can record the result each should give in
  `preview/expected.yaml` beside them, an `AdapterPreviewExpectations`
  document (`type: accepted`, or `type: refused` with an optional `target`
  the refusal must name). `adapterctl mapping preview` reads the file in the
  directory of its `--input` files and adds `expected` and `matched` to each
  judged result and `mismatched` to the report. A result that differs from
  its expectation raises `adapterctl.mapping-preview-mismatch` and exits 1; a
  sample the file does not list has no expectation. A name with no sample
  file, or a refusal target no assignment reads from the source, is refused
  (`adapter.mapping.expectation-sample-unknown`,
  `adapter.mapping.expectation-target-unknown`). `expected.yaml` is never a
  sample. `mapping preview` also takes `--deny-warnings`. The new format has a
  generated schema, `preview-expectations.v1alpha1.schema.json`, and the
  KoboToolbox example ships its `preview/expected.yaml`.
- `adapterctl mapping check` reports the `title` of the target schema's root
  as `targetTitle`, beside `targetTree`, so a tool can name what the mapping
  fills. It is display only, absent when the root has no title or the schema
  cannot be read, and present on a refusal.
- A quoted mapping selector key or filter literal takes any Unicode
  character except a control character, a text-direction control or a line
  or paragraph separator (joiners stay allowed), so a source key such as `prénom` can be mapped. `\"`
  and `\\` are its only escapes, keys compare byte for byte with no
  normalisation, and the 128-character bound stays. Every selector valid
  before parses to the same segments; unquoted names are unchanged. The
  `targetTree` of `adapterctl mapping check` now marks a target key with a
  non-ASCII character, a quote or a backslash as mappable, and findings name
  such a target with the quote and backslash escaped.
- `adapterctl job check` warns with `adapter.job.mapping-unprojected` when a
  generated `direct-breg` destination mapping reads a source key that the
  job's `projection.fields` does not list, once per assignment, at the
  assignment's `from` in the model and with the assignment's `target`. Such a
  mapping previews cleanly over a sample but refuses every live item, or
  always omits the field under `whenMissing: omit`. `--deny-warnings` makes it
  a refusal; a missing, invalid or drifted model adds nothing beyond the
  existing drift warning.
- `adapterctl mapping check`, `generate` and `preview` refuse a
  `mapping.targetSchema` that resolves, through a symbolic link, outside the
  model's directory, with `adapterctl.mapping-schema-outside` at
  `/mapping/targetSchema`, and write nothing. A link that stays inside the
  directory is still followed.
- `adapterctl job lock job.yaml` and `adapterctl mapping generate` on a model
  named without a directory write in the current directory instead of
  failing with `adapterctl.io-failure`.
- `adapterctl mapping check` compares an integer constant with the target's
  `enum` and `const` members exactly, as the runtime does: a constant above
  2^53 no longer matches a member it only rounds to, and `1` still matches
  `1.0`. A model that passed the check with such a constant and then failed
  every record at runtime is now refused by `check`, `generate` and
  `preview`.
- `adapterctl job lock` rewrites a pin under a section header that carries a
  comment, such as `mapping: # note` or `source: # note`, instead of refusing
  with `adapterctl.job-lock-layout`. The comment is kept.
- `adapterctl fixtures replay` accepts built-in GovStack projects that serve
  Write. It detects the built-in target, composes the profile and assembles
  the contract exactly as `check` and `compile` do, so a read+write project
  no longer fails with `adapter.project.unknown-operation` on its Create and
  Update bindings, a Write-only project no longer asks for a `profile.yaml`,
  and a Create or Update fixture entry is held against its compiled
  operation.
- Continuation cursors (GovStack List and Search, and every other paginated
  facade operation) are bound to the verified client the caller acts
  through (`azp` or `client_id`) as well as the issuer and subject, so a
  cursor issued to one client is refused with `invalid-cursor` when the
  same subject presents it through another. A refreshed token for the same
  subject and client still continues. The cursor length and the published
  cursor `maxLength` are unchanged. Cursors issued before the upgrade are
  refused after it; a caller restarts the traversal from its first page.
  Committed fixtures that pin sealed cursor bytes carry the new values.
- GovStack Update: the ETag validator closure also binds the companion
  read's route (its steps, the direct routes they call and the pinned
  digests of their scripts) and the pack's code maps, so changing a mapping
  the read applies invalidates outstanding ETags. Client, OIDC and deployment
  identity stay outside it. The closure domain is now `v3`; ETags issued
  before the upgrade return 412 and need a fresh companion read.
- GovStack generated OpenAPI declares the runtime bounds of its identifiers:
  `recordId` path parameters carry the same single-path-segment restriction
  the facade enforces and the effective contract already declared, and
  `Idempotency-Key` carries a pattern for the quoted Structured Field String
  the facade parses. Regenerate committed `generated/openapi.json` files with
  `adapterctl compile`.
- GovStack Lookup with a selector the Collection does not declare points its
  422 `invalid-content` at `/selector` instead of `/values`; Search with an
  undeclared search points at `/search` instead of `/criteria`.
- GovStack Update: a retry under the same Idempotency-Key and fingerprint
  replays its stored answer even when its If-Match can no longer be opened,
  after a redeploy changed the guard's closure or its sealing key was rotated
  out, instead of returning 412. A retry while the first attempt still runs
  gets 409 `idempotency-in-flight` with `Retry-After`, as it would under a
  guard that opens. Authentication and authorization still run first.
- GovStack Update no longer returns 406 for an `Accept` that admits neither
  JSON form; its success has no body and its Problems are always
  `application/problem+json`. Create and reads keep the 406.
- GovStack Update refuses a merge-patch member whose value is an object with
  422 `invalid-content` and one `errors` pointer per such member, even when
  the project input schema admits it.
- `adapterctl mapping check` reports the target schema as `targetTree`: each
  property's path, key, type, required flag, `mappable` flag (a scalar leaf
  whose path the target-path grammar can express; never an object), format,
  const, enum, children and, for a mappable leaf, the `convert` values the
  checker accepts. It is also present on a refusal, including one raised by
  `--deny-warnings`, whenever the schema root is supported.
- `adapterctl mapping check` findings about one target field carry a `target`
  member naming it in the format's target syntax; message text is unchanged.
- The `adapter.mapping.script-drift` warning from `adapterctl mapping check`
  carries `cause`: `model-changed` (the header's model digest is stale) or
  `script-differs` (the digest matches, or the header itself was edited, yet
  the bytes differ; a hand edit or another adapterctl version's generator can
  cause it). Its message now names the cause. The text output of
  `mapping check` leaves `targetTree` to `--format json`.
- The GovStack Write path through the Adapter (direct Create and conditional
  Update) is experimental. `CONSULTATION.md` now lists what a source must
  offer to back it; BReg is the one maintained source that does.
- BREAKING: the GovStack Digital Registries facade no longer sends the
  `x-registry-idempotency-replay-window-seconds` response header. Capability
  discovery publishes the window as `write.idempotencyReplayWindow` (integer
  seconds, equal to the deployment's response retention) on every Create and
  Update entry, and the generated OpenAPI describes the member. A read-only
  deployment publishes no window.
- BREAKING: Lookup and Search answer an invalid field or value with the problem
  type `https://govstack.global/problems/digital-registries/invalid-content`
  instead of `.../invalid-field`, the type Write already used. The `errors`
  pointer list is unchanged; the internal class `facade.invalid-field` is
  unchanged.
- A built-in Lookup whose identifier cannot travel as a source path segment
  (for example `.`) answers 404 `record-not-available`, as Retrieve does,
  instead of 500.
- The Write receipt schema allows a `collectionId` of 128 characters, matching
  the published contract.
- BREAKING: the configured `govstack-consultation` profile, the
  `dhis2-govstack` example and its fixtures are removed. A deployment moves to
  the built-in GovStack Consultation profile by declaring a `consultation:`
  section in its project (see `examples/dhis2-consultation`). A configured
  profile that names itself `govstack-consultation` no longer gets any
  GovStack behaviour.
- BREAKING: the `dhis2-tracker` pack's `page-tracked-entities` and
  `page-tracked-entities-by-org-unit` routes take a required
  `tie_breaker_attribute` parameter, the UID of a unique program attribute.
  They page by `createdAt:desc,<attribute>:asc` because DHIS2 2.43 refuses
  `trackedEntity` as a sort key. Add the parameter to each templated route
  that uses them and re-lock the project.
- Remove the `range`, `set-membership` and `prefix` source comparisons, which
  no pack used. Only `equality` remains.
- A pack route's `writeSupport` is flat: `type` is `create-one` or
  `conditional-update-one`, with `replayWindowSeconds`. The single-value
  `identity`, `replay` and `precondition` members are removed.
- An Adapter project needs less configuration. A Consultation collection's
  `view` defaults to its `dataSchema`; its `transform` applies to every
  Retrieve, Lookup, List and Search binding of that record type unless
  `bindingTransforms` names one for the binding. `recordTypes` entries with no
  fields are derived from the collections. `maximumUpstreamCalls` defaults to
  4. A Write Update's `companionRead` is inferred when exactly one Retrieve or
  `writable-read` binding serves the record type, and is required when the
  choice is ambiguous. The explicit forms stay valid.
- A `writable-read` binding that no Write Update names as its companion read
  is refused by `adapterctl check` and at load, naming the binding, instead of
  stopping the Adapter.
- A credential kind mismatch names the bound kind and the endpoint's
  declared kind, for example ``the runtime credential's kind (`none`) does
  not match the endpoint's declared kind (`basic`)``, in `adapterctl check`,
  `adapterctl verify`, and the facade and job startup refusals.
- A job pass stops as the new `adapter.job.projection-flat-dotted-name`
  when a declared dotted projection field (`household.size`) misses as a
  path but the row carries a flat member of exactly that name, as a CSV
  column or SQL alias can. The projection handed off `null` for it. The
  stop comes before any item of the page is staged, and its next step says
  to group the columns into a nested object in the route.
- BREAKING: a local file job source must declare how it knows a file is
  complete, so a read never takes a file the producer is still writing.
  `adapterctl job check` and `adapter-job` startup refuse a source with no
  `doneFileName`, no `readLock: changed`, and no `producerAtomicHandover:
  true` (the SFTP `completed-name` promise, for a producer that renames each
  finished file into the directory). Migration: add one of the three to
  each `sources.file` entry; `readLock: changed` suits a producer you do not
  control.
- BREAKING: the maintained `kobotoolbox` pack authenticates with the
  account's API token (`static-authorization`, `scheme: Token`) instead of
  Basic, so a leaked adapter credential no longer signs in to the Kobo web
  UI. The pack digest changes. Migration: in the runtime, replace the
  `kobo-api` credential's `usernameRef` and `passwordRef` with `type:
  static-authorization` and a `tokenRef` naming the token, and repin the pack
  digest in `project.yaml` and the job file. A deployment that must keep
  Basic pins its own copy of the pack with `type: basic`.
- The maintained `dhis2-tracker` pack's two Evidence lookups send
  `orgUnitMode=SELECTED` with their organisation unit, so the lookup scope
  stays that one unit on a DHIS2 version whose default mode differs. The pack
  digest changes, and the DHIS2 Evidence reference bundle captures the new
  pack.
- BREAKING: the maintained Kobo Coordinator workflow gives the unresolved-lookup
  revision its own finish outcome, `unresolved-reviewed`; it finished as
  `revised-reviewed`, the same as a resolved one. Its README lists every
  outcome, notes that a review or Proposal timeout finishes the Run as
  `review-timeout` or `proposal-timeout` rather than raising attention, and a
  new `scenarios.yaml` covers the revised branches and the timeout. A client
  that matches the outcome of an unresolved revision must now match
  `unresolved-reviewed`.
- An Adapter job profile may omit `read` when its source route reads no file
  and no PostgreSQL row (an HTTP-only route). A route that reaches a
  `pollEnrich` step or a `postgres:` send or enrich still needs the bounds,
  and `adapterctl job check` refuses their absence with the new
  `adapter.job.profile-read-required`. Existing jobs are unaffected.
- BREAKING: job item and check codes are renamed in one pass, with no alias.
  A refusal a destination answered is now stored as
  `adapter.job.breg.<word>` or `adapter.job.coordinator.<word>` (the
  destination's own word is the last segment), so `holdsByCode` and
  `adapter-job status` counts no longer mix the two destinations. A stored
  item row written by an earlier release keeps its old spelling; a script
  that matches a code must match both spellings until those rows are
  settled. Folded authoring codes are split so each names its own fault:
  `adapter.job.trigger-hook-unserved` is retired for
  `adapter.job.trigger-hook-binding` (a hook trigger with no binding, or a
  repeated one), `adapter.job.trigger-hook-path` (a missing, malformed or
  repeated path) and `adapter.job.trigger-member` (a member the trigger kind
  does not accept, such as `path` on an interval trigger); the Postgres send
  member faults move to `adapter.job.postgres-send-members` and the missing
  JSONL key pointer to `adapter.job.poll-key-pointer`. The `adapter-job`
  host codes `adapter.job.hook-configuration` and
  `adapter.job.hook-not-compiled` are split by cause:
  `adapter.job.hook-configuration-trigger`, `-ingress-missing`,
  `-ingress-unused`, `-binding` and `-path`, and
  `adapter.job.hook-not-compiled-trigger` and `-ingress`. Each authoring
  code has a bad-corpus member.
- BREAKING: `asyncCompletion.mode` is renamed `asyncCompletion.type` in an
  Adapter project binding. There is no alias and the project `apiVersion` is
  unchanged, so a project that still writes `mode` is refused at that key
  with `config.removed-key`, which names `type` as the replacement. Rename
  the member and keep its value (`status-link` or `bounded-wait`).
- `adapter serve` takes its access-token algorithm roster from
  `registry-platform-oidc`. The facade still accepts exactly RS256 and ES256,
  now pinned by a test. It already installed SIGTERM and SIGINT before serving
  and refused startup when one could not be installed; it now does so through
  `registry_platform_httpsec::shutdown_signal`, with the same startup error
  text and no change in behavior.
- Continuation cursors are sealed and opened through the shared XChaCha20-Poly1305
  primitive in `registry-platform-crypto`. The wire format is unchanged (golden
  tokens pin it), including under the previous key after a rotation; cursors
  issued before the upgrade are still refused because of the client binding
  described above.
- A pending direct BReg delivery is now fenced before it is retried: the job
  freezes the BReg binding, base URL, token endpoint, caller, TLS trust
  profile, access profile, Action and mode, and the mapped operation, and a retry that differs stops the pass before any
  BReg call as `adapter.job.breg-receiver-changed` or
  `adapter.job.breg-body-changed`. A direct BReg item left pending by
  v0.45.0 has no recorded identity, so its first retry under this release
  adopts the current destination and mapping: settle pending direct BReg
  items with v0.45.0, or keep the destination and mapping unchanged, before
  upgrading. A row staged before store schema 103 stops as
  `adapter.job.breg-identity-unrecorded`.
- Registry Stack releases publish the `adapter` and `adapterctl` binaries for
  Linux amd64, Linux arm64, and macOS arm64, with an `adapter-<tag>-install.sh`
  installer and an `adapter` component for `rstack install`. `rstack adapter`
  runs `adapterctl`. There is no Adapter container image. `adapter-job` is not
  released yet; build it from source.
- `adapter` gains `--version`, and `adapter-job --version` reports the
  Registry Stack display version instead of its crate version, as the other
  release binaries do.
