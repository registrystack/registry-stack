# Registry Document Store changelog

## Unreleased

- `POST /v1/document-reservation-settlements` and
  `POST /v1/documents/{documentId}/grant-settlements` close an `Idempotency-Key`
  for ever, or answer what it already created. A caller that cancels after a lost
  answer can now be sure that a late request creates nothing. The Rust client has
  `settle_reservation` and `settle_grant`. The TypeScript client has
  `settleDocumentReservation` and `settleDocumentGrant`, and refuses both without
  the original key. One caller can close 100 keys in a minute. Beyond that the
  answer is 429 `idempotency.closing-limit-exceeded` with `Retry-After`, and the
  key stays open. Send the same request again. Run `documentsctl apply` for
  migration 0107.
- A grant can name the issuer of the recipient's access token with the optional
  `grantee.issuer`. Without it the recipient is at the caller's token issuer.
  An answer always gives the issuer. The issuer must be the `issuer` of an entry
  in `authentication.oidc.issuers`, letter for letter. Any other is refused with
  422 `document-grant.issuer-unknown` and gives no access. A caller that may
  grant can open a document to a person of any token issuer this runtime
  accepts. List only issuers whose people may receive documents.
- Before upgrading, rename any protocol or issuer-owned claim used for
  `principalClaim` at the issuer and in `documents.yaml`, then rebuild the
  package. Keep the same subject values and use one claim per actor kind
  so existing custody and grants still resolve. `sub` stays valid, and
  only profiles with `actorKind: service` may use `client_id`.
- BREAKING: the Document Store supports people who sign in at an outside
  provider. A person is the subject and the issuer they sign in with. A
  document records the sign-in issuer of its custodian and of the person who
  reserved it, when a verified call context names another issuer than the token.
  Reading, listing, uploading, granting, removing, the quota and an
  `Idempotency-Key` compare it. A grant that names another issuer than the
  token's in `grantee.signInIssuer` opens only for a person whose call context
  names it. A document or grant without a sign-in issuer belongs to a person of
  the token's own issuer. `documentsctl apply` runs migrations 0105 and 0106.
- BREAKING, only with `authentication.callContext`: a service that places a
  document under `custodian: person` must name where that person signs in, with
  `custodian.signInIssuer`. Without it `POST /v1/documents` answers
  `422 request.unprocessable`. For people of your own issuer, name that issuer.
  The same holds for whoever gives a person access, service or person:
  `POST /v1/documents/{documentId}/grants` needs `grantee.signInIssuer`. A grant
  to a service names none, and the retry of an earlier grant under its key is
  still answered.
  A person who places their own document, and `custodian: institution`, need nothing.
  With the TypeScript client, a function passes `custodian: ctx.caller.person` to
  `documents.upload` and the client sends both members. `documents.share` takes
  the same two members in `with`.
- The Rust and Node.js clients ignore a member of an answer that they do
  not know, as [API stability](../../docs/site/src/content/docs/reference/api-stability.mdx)
  states. Before, a service of a later release that adds one made each such call
  fail. The service still refuses an unknown member of a request.
- `documentsctl plan` now refuses with `documentsctl.activation.role-mode-weakened`
  a runtime role that owns a Document Store object, holds `CREATE` on the schema,
  or holds `TRIGGER` on a table, also through a default privilege of the migration
  role. The refusal gives the statements that take this authority away. Before,
  the plan could be clean, or name no statement, and `apply` then refused. The
  plan also reports `activate` when `apply` would record another role mode.
- `documentsctl check --runtime-config` with the project now refuses a runtime
  file whose `storage.maximumDocumentBytes` is below the maximum of a document
  policy, with `documents.package.policy-above-ceiling`. Before, only `plan`,
  `apply` and startup refused it.
- Fixed: when another process holds the audit file, or the file cannot be opened, the
  refusal says what to do and no longer prints the configured path.
- Fixed: a refused audit file name is reported at `/audit/path` with a fix that
  fits. Before, the fix asked for an absolute path, whatever the fault was. A missing
  `path` or `retentionDays` is reported at `/audit`, with its line. The codes stay
  the same.
- Fixed: `documents` logs at every level when an event hook delivery is blocked or its
  payload is about to expire, and when a development posture loads a secret file that
  production refuses. Before, the log filter hid these warnings.
- BREAKING: `documentsctl plan` and `documentsctl apply` refuse a changed
  package that drops or renames a document policy while documents are still
  held under it (#3420). Before, `apply` accepted such a package, and custodians
  and recipients lost access to these documents. The refusal is
  `documentsctl.activation.policy-undeclared` at `/package`, once for each policy,
  with the number of documents. Declare the policy again under its old id, and
  remove it only when its documents are erased. Before you remove it, discard its
  dead-lettered verification jobs and settle its dead-lettered hook deliveries.
  Afterwards the operator routes no longer show them, and the verification jobs
  stay in the dead-letter gauge. For another name, keep the id and change
  `label`. For other terms, add a second policy and keep the first.
  The package that is already active is never refused. If it lost a policy
  under an earlier release, the upgrade works, the service starts, and `plan`
  gives a warning. The next changed package must declare that policy again.
  Going back to an older package is refused too, if it lacks a newer policy that
  holds documents.
- Where a policy that the package no longer declares still holds documents, an
  operator profile that every remaining policy lists in `operatorProfiles` now
  sees all verification, erasure and hook work about these documents, also if it
  never operated the missing policy (#3420). If they all list it in
  `recoveryProfiles` too, it can replay or discard this work. Until now the
  operator routes showed it to nobody. Only the policies declared now count, so
  in a package with one policy its operator is enough. Work about an erased
  document stays hidden, so a policy that you remove after its documents are
  erased opens nothing to other operators. Custodians and recipients gain no access. The operator sees
  identifiers, states, counts and times, never content.
- BREAKING: `documentsctl apply` with the package that is already active no longer
  reports `restartRequired: false`. The command cannot know which package the
  running service loaded, so that value could leave the earlier one serving.
  The report now names `activeActivationId` and `activatedAt` from the ledger
  and a `nextStep`: restart the Document Store unless you know that it was restarted
  after that activation finished. A recorded activation still reports
  `restartRequired: true`. Read `change` (`none` or `activate`) to tell the two
  apart.
- The Document Store can start without sending or erasing, for use after a
  restore. No content is verified, no hook is delivered, and no version or
  orphaned object is erased until the next ordinary start. The records of
  finished hook deliveries also stay past their retention until then. A new
  upload stays unverified until then. When the content verifier changed since the backup,
  every version the earlier one verified is suspended at the start and stays
  unavailable until then. The API accepts and answers, and lapsed uploads still
  expire. Deadlines keep running: the next ordinary start erases everything due
  by then, and never sends a hook past its payload retention. The option for operators is
  `registry-compact --restore-hold documents`.
  Rust callers use `StartupInputs::without_sending`. The new gauge
  `documents_sending_held` is `1` for a process started this way, and a warning
  at the start names the work that waits. The audit journal does not record it.
- Usage errors of `documentsctl` are consistent with those of the other
  operator CLIs. They name the declared argument that is wrong with its value
  name, list the accepted values or the range where these are declared, show
  the usage except when only a value was refused, and point to `--help`. They
  do not repeat what was typed as a value.
- `documentsctl init` writes an `AGENTS.md` that leads an AI coding tool to the
  documentation of the installed version. You can edit or delete it. When a
  `service.yaml` already exists in the parent directory or in the directory
  given, `init` links to the steps that add the new project to that service.

## 0.61.0

- BREAKING: a changed hook destination no longer refuses startup, so a
  deployment that relied on that refusal now serves. After a restart, check the
  startup log for `hooks.delivery.retained_blocked`, and restore the old
  destination if those deliveries must still be sent. A hook delivery
  already captured for another URL, key reference, transport or private range
  under the same destination id, or for a removed destination, is blocked. It
  stays pending, spends no attempt and is never sent to the new recipient.
  Startup logs each blocked group as `hooks.delivery.retained_blocked` with the
  reason `destination-binding-refused`. A replay of a dead letter for the old
  recipient answers `503` until that recipient is configured again, and a
  discard still works. A changed `attemptTimeoutMilliseconds` or
  `maximumAttempts` applies to later events and blocks nothing. Deliveries
  captured by v0.60.0 are read the same way (#3420).
  Startup still refuses while a hook in the package names a destination that the
  runtime file lacks. Change or remove that hook before you remove its
  destination.
  To go back, restore the pre-upgrade database: v0.60.0 refuses to start on one
  that retains a blocked delivery, or one captured with another timeout or
  attempt count.
- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted).

- BREAKING: `Idempotency-Key` now accepts 1 to 256 visible ASCII bytes
  (`0x21..=0x7e`), rejects duplicate headers, and answers `400
  idempotency.key-invalid`. v0.60.0 answered `request.invalid` for a missing or
  malformed key. Update clients that match that code. `documentsctl` accepts
  the same length for
  `--idempotency-key`, up from 128 characters.

- `documentsctl generate identity-facts` now accepts runtime files that declare
  `assertionIssuers`.

- BREAKING: Drain Document Store and apply migrations 103 and 104 together.
  Migration `0104_verification_job_part.sql` records each
  finalized version's current verification job part on
  `documents_versions.current_verification_part` (backfilled from the existing
  binding), so `/metrics` scrapes, operator verification job pages, and the
  dead-letter listing match jobs by equality instead of hashing every version
  row. The migration runs under a 5-second transaction `lock_timeout` and
  updates every finalized `documents_versions` row inside the
  `documentsctl apply` transaction. While this apply runs, the runtime refuses
  writes and every read of a document waits until apply commits. Stop or drain
  the runtime first. Run `documentsctl apply --runtime-config FILE` even
  if the package digest is unchanged. Confirm schema
  version `104` with `documentsctl status --runtime-config FILE` before restarting.
- Document Store frees the space of an upload that never started as soon as it
  is removed. Content that was received counts against the custodian's quota
  until it is erased.
- The startup verifier binding sweep re-arms and cancels verification jobs in a
  single batched statement each instead of two statements per version.
- The runtime PostgreSQL pool opens at most 10 connections by default, down
  from 32, sized by `database.pool.maximumConnections` (2 to 128). The
  verification and erasure workers can hold 8 connections across verifier and
  object storage calls, so set `database.pool.maximumConnections: 32` to keep
  the earlier headroom. The migration pool `documentsctl apply` uses opens at
  most 2. Pools keep socket bounds only and set no session `statement_timeout`
  or `idle_in_transaction_session_timeout`, because S3 uploads and worker
  attempts hold a fenced transaction across object storage I/O.
- Additive schema migration `0103_performance_indexes.sql` adds an index on
  `documents_documents (party_register, party, created_at, document_id)` for
  representative document listings and partial dead-letter indexes on the
  verification and erasure job tables for operator listings. The apply
  transaction's 5-second `lock_timeout` bounds the wait for each lock, not the
  upgrade. Writes to these tables wait while the indexes build, so apply in a
  quiet window.
- Content verification and erasure workers reuse their open fenced PostgreSQL
  transaction for `under_removal`, content reads, and `committed_objects`
  instead of checking out a nested connection from the same pool, eliminating
  pool-exhaustion deadlocks.
- Terminal hook delivery metadata pruning now drains up to 100 bounded batches
  per 60-second cleanup pass (stopping early on a short or empty batch) instead
  of capping each pass at one 256-row batch.
- Reduced redundant PostgreSQL pool checkouts on document reads, downloads,
  grants, and erasure requests (keeping database connections released before S3
  object fetches), and replaced nullable `IS NULL OR` predicates in operator
  and paginated list queries with direct sargable filters.
- BREAKING: a project whose operator profile (`actsAs: operator`) declares any `actorKind` other than `human` is refused at load with `documents.project.operator-not-human` at that profile's `actorKind`. Operators replay and discard held work, and only a named person makes such a change, so a service token never reaches the operator routes. Migration: set `actorKind: human` on every operator profile and give its console a person's sign-in. `documentsctl check` reports the profile before you package.
- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix instead of only saying the signing keys could not be loaded. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).

## 0.60.0

- On upgrade, run [`documentsctl apply`](../../docs/site/src/content/docs/operate/documents.mdx#check-apply-and-start) even if the package digest is unchanged. Confirm schema version `102` with `documentsctl status` before restarting. This migration is separate from the `v1alpha2` rename. It adds register and party columns without backfilling existing documents.
- A signed-in person with a mandate can list documents, read metadata and download verified content reserved for the selected party. [Representative access](../../docs/site/src/content/docs/reference/documents-configuration.mdx#representative-access) is read-only and never falls back to personal documents or grants. Set `representation` on the policy to name the register, mandate sources and eligible `actsAs: person` profiles. Sign-in must supply the required scopes.
- Only a service reserving under a policy with `representation` may supply the optional `party` (canonical lowercase UUID) on `POST /v1/documents`. The party and register audience are fixed at reservation. Only the reserving service and an admitted representative see `party` in the document view. Update strict readers to accept this field and both mandate problem codes. In Rust, add `party: None` to existing `ReserveDocumentRequest` and `DocumentView` literals.
- Configure `authentication.callContext` to verify Session's signed `Txn-Token` separately from the required bearer. For representation, both the store and register must trust the same Session domain and public keys. [Rotate the keys](../../docs/site/src/content/docs/operate/documents.mdx#verify-session-call-contexts) and restart every verifier before switching Session signers.
- Bind each register under runtime `mandateChecks` with the store's own service credential. In BReg, grant that client [`permissions.mandateChecks`](../../docs/site/src/content/docs/reference/breg-configuration.mdx#mandate-checks) for the same sources. The store matches `Registry-Acting-For` to the signed selection on every representative request. It forwards the context with `basis: person-context` and keeps the person's bearer local.
- BREAKING: Document Store no longer ignores the party headers. On a document route, `Registry-Acting-For` without a verified Session call context gets HTTP 400 `call-context.required`. Outside representative access, `Registry-Acting-For` or `Registry-Acting-For-Actor` gets HTTP 403 `acting-for.unsupported`. Migration: send `Registry-Acting-For` only for representative access through Session, and remove `Registry-Acting-For-Actor`.
- If all sources refuse, lists return `403 mandate.refused` and reads and downloads return `404 resource.not-found`. [Any unavailable check](../../docs/site/src/content/docs/operate/documents.mdx#diagnose-mandate-checks) stops the request before lookup with `503 mandate.unavailable` and `Retry-After: 5`. Each process caches only allowed answers (up to 4,096) until `validUntil` or 60 seconds from the start of checks, whichever comes first. Revocation can take that long to stop access.
- BREAKING for audit readers that reject unknown fields. Before upgrading, accept the optional `record.callContext` object on `registry-documents-audit/v1` request entries. Audited function calls and direct page requests for a selected party add it when Session's context verifies. Bearer-only calls keep the existing format. For [representative access](../../docs/site/src/content/docs/security/documents.mdx#what-the-journal-records), accept `documents.document-list` and `documents.document-read` alongside `documents.content-download`, `memberships` on allowed requests, and `outcome` plus list `itemCount` on responses.

- BREAKING: `documentsctl check` takes the project directory positionally as `documentsctl check [PROJECT]` and refuses the retired `--project` flag (exit 2). `--runtime-config FILE` alone and `PROJECT --runtime-config FILE` together remain supported. Migration: replace `documentsctl check --project <dir>` with `documentsctl check <dir>`, and `documentsctl check --project <dir> --runtime-config <file>` with `documentsctl check <dir> --runtime-config <file>`.
- BREAKING: `documentsctl package PROJECT` requires exactly one of `--output DIRECTORY` or `--dry-run` (exit 2 when both or neither are passed). Previewing with `--dry-run` takes no output directory, writes nothing, and reports the package digest with no output path. Migration: replace `documentsctl package <dir> --output <out> --dry-run` with `documentsctl package <dir> --dry-run`, and keep `documentsctl package <dir> --output <out>` to write a package.
- BREAKING: `DocumentsProject` moves from `v1alpha1` to `v1alpha2`: rename `actsAs: represented-principal` to `actsAs: person`, `representedPrincipalProfile` to `personProfile`, `representedPrincipalGrants` to `personGrants`, and `custodian: represented-principal` to `custodian: person`. Every policy digest changes even at unchanged `version`, while prior documents keep their frozen digest with no SQL migration. Migration: update `documents.yaml`, run `documentsctl check <dir>`, then package, apply, and restart `documents serve`. See [Migrate a v1alpha1 project to v1alpha2](../../docs/site/src/content/docs/operate/documents.mdx#migrate-a-v1alpha1-project-to-v1alpha2).

## 0.59.0

- BREAKING: Document Store refuses an access token that carries `act`,
  `may_act`, or `cnf` with HTTP 401 `authentication.refused` under the
  `delegation` or `sender-constraint` check, even when an exchange client is
  listed in `allowedClients`, because it declares no delegation and checks no
  proof of possession. See the Platform changelog for upgrade steps.

## 0.57.0

First release of the Registry Document Store, in Beta. (Historical `BREAKING:` items below reflect pre-release development changes before this first Beta release.)

- v0.57.0 ships the `documents` and `documentsctl` binaries for Linux amd64,
  Linux arm64 and macOS arm64, their installer, the `documents` component of
  `rstack install`, and the `ghcr.io/registrystack/documents` container image.
  The reference Helm chart in `deploy/` gains an opt-in `documents` entry.
- Operators read and act on stuck verification, erasure and hook work over
  HTTP, through the Rust client and `documentsctl`.
- A profile a policy lists in `recoveryProfiles` replays or discards one dead-lettered item with `POST /v1/operator/verification-jobs/{versionId}/replay` or `/discard`, the same on `/v1/operator/erasure-jobs/{versionId}`, and on `/v1/operator/hook-deliveries/{eventId}/{deliveryId}`. Each needs an `Idempotency-Key` and `{"expectedGeneration", "reasonCode", "operatorReference"}`: a reason code from the closed list `dependency-restored`, `receiver-recovered`, `configuration-corrected`, `destination-retired`, `reupload-required`, `incident` and `other`, and an optional operator reference of 1 to 64 ASCII letters, digits and `.` `_` `:` `/` `#` `-`, which `incident` and `other` require. The body has no free-text field. Each action is journaled as `documents.operator-action`, with the reason code and operator reference in clear, before it changes anything, and its response entry records what committed even when the caller was answered with an outage. An erasure job discard is always refused with `operator.erasure-discard-refused`. The new 409 codes are `operator.generation-mismatch`, which carries `currentGeneration`, `operator.not-dead-lettered`, `operator.not-recoverable` and `operator.erasure-discard-refused`.
- The Rust client gains one method per operator route and `ready()`. BREAKING: `DocumentsClientError::Problem` gains `current_generation`, set only on `operator.generation-mismatch`. Migration: add `current_generation` to exhaustive patterns, or end them with `..`.
- `documentsctl verification list` and `replay`, and `erasure list` and `replay`, take `--url` with `--token-file` and an optional `--ca-file` to call the operator routes, as an alternative to `--runtime-config`. `verification show` and `discard`, `erasure show` and `discard`, and the new `hook list`, `show`, `replay` and `discard` run over HTTP only. An action without `--idempotency-key` generates one and reports it. Every replay and discard takes `--reason-code` and, optionally, `--operator-reference`, which `--reason-code incident` and `--reason-code other` require. A replay from the host names both in the companion journal.
- `documents_verification_jobs` and `documents_verification_oldest_overdue_age_seconds` count only the job under each version's current verifier binding, the one the operator routes list. A job a later binding superseded no longer holds a dead-letter alert up.
- Hook deliveries are captured for operator replay, so a dead letter keeps its payload until `retention.hookPayloadRetentionDays` ends. Like a pending delivery, it pins its destination binding: startup refuses a runtime file that removed or changed that destination until the delivery is replayed, discarded or past its retention.
- BREAKING: An operator action's reason is the shared Registry Stack operator reason: `reasonCode` and `operatorReference` on the wire and in the journal, and `--reason-code` with `--operator-reference` in `documentsctl`, the shared platform names that other products take as they adopt the shared reason. The reference follows the shared grammar of 1 to 64 ASCII letters, digits and `.` `_` `:` `/` `#` `-`, starting with a letter or a digit. A hook receiver that answers again is `receiver-recovered`, and `dependency-restored` now covers the verifier and the storage. The new `incident` code, like `other`, requires a reference. Migration: send the reference as `operatorReference` or `--operator-reference`, and give `receiver-recovered` for a hook receiver outage.
- A PostgreSQL test proves a production runtime releases a version an HTTP content verifier approves and never one it rejects, against pinned request and response fixtures.

- BREAKING: Every document policy requires `operatorProfiles` and `recoveryProfiles`, and an access profile may declare `actsAs: operator`. An operator profile listed in a policy's `operatorProfiles` lists and reads that policy's verification jobs, erasure jobs, and hook deliveries under `GET /v1/operator/verification-jobs`, `/v1/operator/erasure-jobs`, and `/v1/operator/hook-deliveries`, with one-item reads. Every other caller, and an item under another policy, answers `resource.not-found`. Migration: add `operatorProfiles: []` and `recoveryProfiles: []` to each policy, or list an operator profile; an operator's OAuth client must be admitted by `allowedClients`.

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: For non-loopback HTTP observer hooks, the runtime requires explicit private-network transport. Runtime load checks hook transport before resolving protected material. An undeclared private HTTP hook reports `platform.destination.private-network-not-declared` at its URL. Migration: Use HTTPS or loopback HTTP, or set `transport: private-network-plaintext` and supply allowed private CIDRs for the observer destination.

- BREAKING: A valid token whose caller is not admitted (its actor kind or its client) answers HTTP 403 `profile.not-authorized` instead of HTTP 401 `authentication.refused`, an exchanged token without declared assertion authority answers HTTP 401 `authentication.refused` with a `Bearer` challenge instead of HTTP 403 `profile.not-authorized`, and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 `service.unavailable` alongside live key-source outages. Migration: Treat HTTP 403 on valid tokens as caller admission failure, HTTP 401 on undeclared token exchanges as credential refusal, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.
- BREAKING: Production runtimes refuse bearer tokens carrying `registry_posture: development` on every route with HTTP 401 `authentication.refused`. Development runtimes accept them. Migration: Point production Document Store deployments at production token issuers.

- The `documents` runtime accepts `--posture` before or after `serve` and refuses repeated declarations.

- BREAKING: Rust client configurations take a peer policy in `DocumentsClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.

- Document Store accepts development S3 and content-verifier responses when the runtime declares development.

- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. Write `host=::1`. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works.

- Start a local development run from the starter with `rstack dev start`.

- A reservation may omit `custodian` when the caller is a person: the document is
  held in that person's own custody, as if the body had named their own subject.
  A service must still name the custodian and is refused `request.unprocessable`
  without one. The OpenAPI `ReserveDocumentRequest` no longer requires
  `custodian`.
- Signed deliveries have the same form in both postures.
- BREAKING: The runtime accepts access tokens from several issuers. The issuer
  members move under `authentication.oidc.issuers.ISSUER_ID`, one entry per
  issuer: `issuer`, `audience`, `jwksSource`, `allowInsecureHttp`,
  `allowedClients`, `assertionIssuers` and `scopeClaim`. The old flat members
  under `authentication.oidc` are refused with the entry they move under. A
  client belongs to one entry, and two entries that name one issuer are
  refused. The same subject at two issuers is two callers. Custody a service
  places, and a grant's recipient, are scoped to the caller's issuer entry: a
  person who signs in through another entry does not see them.
  Migration: Wrap the members of `authentication.oidc` in `issuers.main`, then run `documentsctl check`.

- BREAKING: An access token typed `JWT` is refused unless the issuer entry sets `accessTokenType: JWT`. Under either type an ID token is refused, and a resolved package client equal to the audience is refused under `JWT`.
  Migration: Set `accessTokenType: JWT` on the entry of an issuer that types its access tokens `JWT`.

- BREAKING: A token that grants only OpenID Connect scopes, or none, is refused at authentication unless the issuer entry or the client declares an actor kind. A kind the token claims does not exempt it. An identity-only token refused by this rule answers HTTP 403 `profile.not-authorized`.
  Migration: Declare `actorKind` or `clientActorKinds` on the issuer entry, or issue tokens that carry the scopes the access profile requires.

- An issuer entry can declare the actor kind of its tokens with `actorKind`, or of each client's tokens with `clientActorKinds`. A token that names another kind than the declared one is refused. A caller with no kind is refused by every access profile with 403, because every profile pins a kind.

- A refusal in development carries `failedCheck` in the problem body, naming the check that failed. Production answers are unchanged.

- `documentsctl generate identity-facts PROJECT --runtime-config FILE --output FILE` writes the identity facts one issuer entry states. With more than one entry, `--issuer ISSUER_ID` names it, and a missing or unknown id is refused with `identity.facts.issuer-required` or `identity.facts.unknown-issuer`.

- `documentsctl check` reports `explicitProductionSettings`, right after `posture`: each explicit setting of the runtime file that is valid in every posture and worth a reviewer's attention, such as `accessTokenType: JWT` or a non-default `scopeClaim`.

- Startup reports the same hook destination diagnostics as `documentsctl check`,
  including the code and pointer for a refused URL, transport or private range.
  For example, a refused URL can point to `/destinations/hooks/owning-system-events/url`.
- BREAKING: In the Rust API, `HookActivationError` gains `DestinationRefused`,
  and `HookActivationError::code` becomes non-const and returns `Option<&str>`.
  Migration: Update exhaustive matches and handle the optional code at runtime.
  Use `HookActivationError::pointer` to get the refused member's pointer.

- A `destinations.hooks` URL over https to a loopback address literal or the
  exact name `localhost`, such as `https://localhost:9443/hooks`, now
  activates and delivers. Before, `https://localhost` was refused at startup
  and an https loopback literal failed at every delivery. `localhost` is
  delivered to only when every address it resolves to is loopback.
- `documentsctl check` runs the shared hook destination check on each
  `destinations.hooks` entry, so it refuses what startup refuses, at the
  destination's own pointer. For example, `https://localhost.:9443/hooks`
  or a name under `localhost` is now refused by the check with
  `config.invalid-value` at `/destinations/hooks/<id>/url`. Before, it
  passed the check and was refused at startup. A refusal the check already
  reports at that member, such as `documents.runtime.insecure-url`, keeps
  its code.
- BREAKING: an S3 `storage` URL or an HTTP verifier's `contentVerification` URL over
  https whose host name answers a loopback, link-local, `0.0.0.0` or cloud
  metadata address is now refused at every request, so document uploads,
  reads and verification fail. Before, such a name was followed wherever it
  answered. An https URL whose host is a cloud metadata or always-denied
  address literal is refused at startup. To reach a store or a verifier on
  the same host, write `https://localhost:<port>` or a loopback literal such
  as `https://127.0.0.1:<port>`, both admitted. `http://localhost` is now
  accepted beside the loopback literals.
  An https URL whose address literal, or an address its name answers, is an
  IPv4-compatible (`::/96`) or 6to4 (`2002::/16`) IPv6 address carrying a
  loopback, link-local, `0.0.0.0` or cloud metadata IPv4 address is now
  refused. Migration: Write the store's or verifier's own IPv4 or native
  IPv6 address, or a name that answers one.

- BREAKING: the project reader refuses an access profile when other profiles
  together require all its scopes
  (`documents.project.profile-without-own-scope`). A person signs in through
  any client of the deployment, so a profile selected by its client is safe
  only when its scope gate cannot be met by a token meant for another profile.
  Migration: Give each profile a scope no other profile requires. The starter's
  `staff` profile now requires `documents:staff`.
- BREAKING: the project reader refuses `openid`, `profile`, `email`, `phone`,
  `address` and `roles` as required scopes (`documents.project.standard-scope-name`).
  It also refuses entries that fail the scope token grammar
  (`documents.project.invalid-scope`). Migration: Replace these scopes with
  valid application scope names and issue those scopes to the admitted callers.
- Omit `PROJECT` from `documentsctl generate identity-facts` to read the
  verified package named by the runtime. Hosted generation refuses issuer
  entries that declare assertion issuers.

- BREAKING: Document Store hook deliveries use Standard Webhooks. Each POST
  carries `accept`, `content-type`, `webhook-id`, `webhook-timestamp` and
  `webhook-signature`. The signature covers `webhook-id`, the attempt
  timestamp and the exact body bytes. `webhook-id` equals the envelope `id` and
  stays the same on every retry. The Version 1 headers and `Idempotency-Key`
  are no longer sent. A receiver verifies the signature, checks a 300-second
  window, parses the body and compares the envelope `id` with `webhook-id`.
  Migration: Configure `hmacSha256KeyRef` for each hook and update receivers to
  verify signed deliveries and deduplicate by `webhook-id`.
  See [Receive signed deliveries](https://docs.registrystack.org/reference/delivery-signing/).
- Each `destinations.hooks.<id>.hmacSha256KeyRef` must resolve to 32 to 64
  exact bytes. Startup refuses a longer key, a key that starts with `whsec_`,
  an unavailable key, and two destinations that share key bytes. The refusal
  names the full `destinations.hooks.<id>.<member>` paths and never a key
  byte. A trailing newline counts as a key byte, so write a key with
  `openssl rand -hex 32 | tr -d '\n' > key`.
- During rotation, set `destinations.hooks.<id>.previousHmacSha256KeyRef`. The
  Document Store signs with both keys, current first, including retried
  deliveries. The previous reference is outside the binding a pending delivery
  pins. Startup refuses a previous key equal to the current key.

- Activation refusals name their path as a JSON pointer, such as `/database/runtimeUrlRef`, `/identity/databaseId` and `/arguments`. Earlier releases used dotted names for some.

- BREAKING: An undeclared posture is production.
  Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs; rstack dev sets it for you.

- BREAKING: `check` reports development settings as errors under the production default.
  Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.

- BREAKING: Use `loopback-plaintext` for loopback listener placement.
  Migration: Set `tlsTermination` to `loopback-plaintext` for a listener behind a TLS proxy on the same host.

- BREAKING: Issuer `allowInsecureHttp: true` requires development.
  Migration: Delete allowInsecureHttp where the issuer is on loopback: no setting is needed in any posture.

- Development deployments can now set `database.transport` to `private-network-plaintext` for PostgreSQL on the private network.

- Loopback HTTP storage, content verifier, hook and issuer URLs are accepted in either posture. Non-loopback storage and content verifier URLs require HTTPS. A non-loopback HTTP issuer requires an explicit development opt-in.

- PostgreSQL on the same host can now use `database.transport: loopback-plaintext` in either posture.

- BREAKING: Activation records the declared posture. Startup, plan and apply refuse a different posture. Status reports a finding. Existing rows read production.
  Migration: Recreate development databases: a fresh apply is the way.

- BREAKING: `/ready` returns a JSON object with `posture` and `developmentSettings`.
  Migration: No change for probes that read the status code.

- BREAKING: Audit lines carry `posture`.
  Migration: Audit readers with a closed line parser accept the posture member.

- Development responses carry `Registry-Posture: development`. The Document Store Rust client enforces its configured `PeerPolicy`.

- BREAKING: `contentVerification: {type: disabled}` requires development.
  Migration: Declare development to keep contentVerification: disabled, or configure a verifier.

- BREAKING: `documents.posture.content-verification-disabled` and `platform.database.test-only-plaintext` replace the corresponding runtime refusal codes.
  Migration: Update scripts that match the old codes.

- An issuer entry's `allowedClients` accepts the keyword `from-package`,
  which admits the requester clients of the package's access profiles, so the
  clients are written once, in the package. The member stays required, and an
  omitted member, an empty list and `unrestricted` are still refused.
- BREAKING: An explicit list
  must now include every client a profile names, or startup is refused with
  `documents.runtime.profile-client-not-allowed`, where before the runtime
  started and the missing client failed at run time. A client named under
  `assertionIssuers` must be an admitted client, or startup is refused with
  `documents.runtime.assertion-issuer-client-not-allowed`.
  Migration: Include every profile and assertion issuer client in the
  applicable issuer entry's admission rule before starting the service.

- The Document Store counts every refused request by the check that refused
  it, in `documents_request_refusals_total{check}` on the metrics listener,
  published at zero for every check. Each refusal writes one `request refused`
  line with `failed_check`, at most five lines per check per minute. A scope
  refusal's line also names the scope claim the deployment configured, the
  scope the access profile requires and the profile's id, as `scope_claim`,
  `required_scope` and `access_profile`, and carries a fixed remedy that names
  `scopeClaim` on the issuer entry. No value from the token is written.
  Refusal statuses, headers and production bodies are unchanged.
- A static key set with a private key member or a repeated member name is
  refused at startup, and the error names the rule it broke, and the key's
  position for a rule about one key, never a key value.
- A token verifier that cannot fetch, read or use its key set still answers
  503. A key endpoint the verifier refuses to contact answers the refusal a bad
  credential gets, with its `WWW-Authenticate` header. The operator's record of
  either is the `request refused` line with `failed_check`
  `key-source-unavailable` and the counter, not a warning per request, so
  `DOCUMENTS_LOG=warn` writes no line for it.
- A caller that sees a document and does not hold custody of it is counted
  under `ownership` when it lists or issues grants, as it is when it downloads
  or requests erasure. A custodian without grant authority is counted under
  `operation`. The answer is unchanged.
- `documentsctl provision` creates the migration and runtime login roles and
  the database that the runtime file's two database URLs name, grants both roles
  `CONNECT`, gives the migration role `USAGE` and `CREATE` on the `public`
  schema and the runtime role `USAGE` on it, from a PostgreSQL administrator
  URL. Running it again restores the runtime role's `USAGE`. It creates only
  what is missing,
  refuses a role whose password differs from its URL, refuses an administrator
  URL that names another host or port than the product URLs, and with
  `--print-sql` prints the script without connecting or printing a password.
  `documentsctl apply` still grants the runtime role what serving needs.
  Provisioning accepts `database.transport: loopback-plaintext` under the
  runtime loopback host rule in both postures and refuses
  `private-network-plaintext` execution (`platform.provision.transport-unsupported`).

- The Rust Documents client accepts a `/health` answer with an empty body or a
  JSON object body of at most 4096 bytes, and ignores the object's members. A
  larger body, or a body that is not a JSON object, is still a body protocol
  failure.

- Accept an optional `project.label` and `project.description` in the project
  block, as the shared project block does. They are display text for
  people and change no compiled output.

- BREAKING: the runtime refuses `database.trustedRootCertificateRef` as an unknown key. Migration: Rename it to `database.caBundleRef` and retain the reference to the trusted PEM CA bundle.

- Serve Prometheus metrics on an optional operator-private listener. Set
  `metricsListener.bind` in `runtime.yaml` to a loopback or private address,
  distinct from the serving listener. It is off by default, and the serving
  listener never answers `/metrics`. The series report content verification,
  erasure and hook delivery jobs by state, the age of the oldest overdue item
  of each, the last success of the cleanup pass, and requests by route and
  status class. A failed sample is logged and counted in
  `documents_metrics_sample_failures_total` and its gauges are left out, never
  reported as zero.
- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.

- Each access profile may carry an optional `label` and `description`, accepted for authoring and tooling; the Document Store does not serve them until a view exists. Neither is matched against a caller, and a profile that writes neither reads as before.

- BREAKING: Document Store access profiles rename `role` to `actsAs`; the values are unchanged; the schema definition `AccessRole` is now `ActsAs`. Migration: in each `accessProfiles` entry, write `actsAs: VALUE` where the file wrote `role: VALUE`. A file that still writes `role` is refused with `config.removed-key` naming `actsAs`.

- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.
  Migration: Set ownership to root or the runtime user and remove group and
  other write permissions from the runtime file and its directories.
- Adopt the shared platform implementations for the access-token algorithm
  roster (still exactly RS256 and ES256), framework-rejection normalization
  (400, 413, 415 and 422 answer the same `request.*` problem codes) and the
  stop signal. `serve` refuses startup with the signal error when a stop-signal
  handler cannot be installed; SIGINT is now installed at startup alongside
  SIGTERM.

Initial scope of the Document Store: custody of document bytes for an owning
system, exact-version document grants, content verification before release,
scheduled erasure, and after-commit document events, served over `/v1/` with
`documentsctl` for operators. The product ships in releases from v0.57.0.
Under citizen delivery the reserving system sees a document's
metadata and status only: it cannot grant, read the bytes, or list the grants
(`GET /v1/documents/{documentId}/grants` is the custodian's alone and answers
the reserving system `profile.not-authorized`), so the issuer never learns
whom the citizen shared with.

`documentsctl check --project` reads an optional `check-acceptances.yaml`,
keeps exactly matched warnings visible with their reasons, and excludes only
those accepted warnings from `--deny-warnings`.
