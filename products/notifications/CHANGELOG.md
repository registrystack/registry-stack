# Registry Notifications changelog

## Unreleased

## 0.63.0

- BREAKING: Notifications refuses a protocol or issuer-owned claim as
  `principalClaim`. Have the issuer send the identifier under a dedicated name,
  name it in the project and build the package. `sub` stays valid. Only a
  profile that explicitly sets `actorKind: service` may use `client_id`.

- BREAKING: Registry Messaging is now Registry Notifications. Replace
  `messaging` and `messagingctl` with `notifications` and `notificationsctl`.
  Use a fresh installation for v0.63.0. There is no supported upgrade from
  v0.62. Keep the original package, verification keys and outstanding sends
  on the original installation. Check uncertain outcomes with the provider.
  Do not replay those sends in Notifications. Verification of a Messaging
  package preserves its exact bytes and policy.

  [Reuse an authored project](README.md#reuse-an-authored-project) by adapting
  a copy to `notifications.yaml` and `NotificationsProject`. Update the provider,
  template and runtime formats and coordinate starter grants with the issuer.
  Build and verify a separate package. Update callbacks and subscriptions.
  The message API stays at `/v1/messages` and callbacks at
  `/v1/provider-callbacks/{provider}`.

- BREAKING: an access profile accepts at most 100 messages to one address in 24
  hours with one template. Past that, a submission gets
  `429 recipient-quota.exceeded` with `Retry-After`, before it is accepted.
  - Migration: if a profile sends more to one address, set
    `maximumMessagesPerRecipientPerDay` for it. A caller that sends to an address
    of its own configuration, such as the mailbox of an office, adds
    `fixedRecipient: true`, and those messages are not counted.
  - Confirm: `notifications_limit_refusals_total{limit="recipient"}` stays at the
    number you expect.
  - Before: a profile without `maximumMessagesPerRecipientPerDay`.
    After:
    `maximumMessagesPerRecipientPerDay: 300` for a profile that needs more.
  - The count holds a keyed reference and no address, and a row goes once it is a
    day old. Replacing the key of `audit.hashKeyRef` starts the count anew.
- BREAKING: a recipient address with a quote or a backslash, such as
  `"anna"@example.org`, is refused with `422 request.unprocessable`. Write
  `anna@example.org`, which reaches the same mailbox.
- Fixed: `POST /v1/messages/settle` closes a key after its template, a value rule or
  the caller's use of the sender profile was withdrawn. Before, the request was
  checked against the current package first, so the key stayed open and a Flow
  run that was being cancelled could not end. The key, its sender and the original
  request are still checked.
- The Rust, Node.js and Python clients ignore a member of an answer that they do
  not know, as [API stability](../../docs/site/src/content/docs/reference/api-stability.mdx)
  states. Before, a service of a later release that adds one made each such call
  fail. The service still refuses an unknown member of a request.
- Fixed: the TypeScript client requires `idempotencyKey` for `settleMessage`. In
  nightly builds, a caller that left it out settled under a generated key. The
  service then answered `prevented` although the original message could still be
  accepted. Pass the key of the original submission.
- Fixed: `notifications_http_requests_total` counts only successful answers as `2xx`.
  Before, it also counted a `1xx` or `3xx` answer there. Notifications has no route
  that sends one, so existing counts do not change.
- Fixed: when another process holds the audit file, or the file cannot be opened, the
  refusal says what to do and no longer prints the configured path.
- Refusals of the `audit` block of the runtime file use the same text as the other products:
  the rule, and what to write instead.
  A missing `path` or `retentionDays` is reported at `/audit`, with its line. The
  codes stay the same.
- Fixed: `notifications` logs when a development posture loads a secret file that production
  refuses. Before, the log filter hid this warning.
- BREAKING: `notificationsctl apply` with the package that is already active no longer
  reports `restartRequired: false`. The command cannot know which package the
  running service loaded, so that value could leave the earlier one serving.
  The report now names `activeActivationId` and `activatedAt` from the ledger
  and a `nextStep`: restart Notifications unless you know that it was restarted
  after that activation finished. A recorded activation still reports
  `restartRequired: true`. Read `change` (`none` or `activate`) to tell the two
  apart.
- A message id is now derived from the caller's issuer, subject and
  `Idempotency-Key` instead of being random. A caller that repeats a submission
  with the same key after the database was restored to a time before it gets the
  same message id. When the content is also the same, the provider gets the same
  idempotency key, so a provider that deduplicates on that key does not send the
  message twice while it remembers the key. Many providers forget a key after
  hours or days. A provider without idempotent submit still sends it twice.
  This is a safety net for a caller that repeats anyway, not a step to recover
  a missing submission.
  This does not cover a message that was still queued in the backup: the
  restored worker sends it whether or not it was sent before. It also does not
  cover a submission first accepted by v0.62.0 or earlier, whose id was random.
  Ids are version 8 UUIDs, so update any reader that accepts only version 4.
- Anyone who knows a caller's issuer and subject and guesses its key can compute
  the message id. Use random keys, and never put personal data or a case number
  in a key. The id gives no access: a caller
  who may not see a message still gets `404 message.not-visible`.
- Notifications can start without its dispatch worker, for use after a restore.
  The API accepts and answers, but no message is sent, no lapsed attempt is
  recovered, no message expires and nothing is erased until the next ordinary
  start. Data past its retention period therefore stays until then. Deadlines
  keep running: a message past its `expiresAt` then expires unsent. The option for operators is
  `registry-compact --restore-hold notifications`.
  Rust callers use `StartupInputs::without_sending`. The
  `notifications.runtime.started` audit entry now carries `sendingHeld`, the new
  gauge `notifications_sending_held` is `1` for a process started this way, and a
  warning at the start names the work that waits.
- The `Message-ID` header of an email is now
  `<{message id}-{acceptance time}@{sender domain}>`, with the time the message
  was accepted in microseconds since 1970. Every attempt for one stored message
  has the same header, also from a restored database. A submission accepted
  again after a restore gets another header, so a mail system that drops known
  headers does not drop it: the recipient can get the email twice, but it is
  not lost silently. Update a filter or a log search that matches the whole
  header.
- `notificationsctl messages park-restored --accepted-before TIME` marks the
  messages of a restored database that may already have left as `unknown`, so
  that Notifications does not send them again. A person then compares each one with
  the provider's log and settles it with `messages settle`. Run it before the
  first start after a restore. It only reports until you pass `--apply`. A
  message whose `notBefore` is still to come stays queued. The report also
  counts the messages accepted at or after the time you enter, which it leaves
  as they are. Before the first start that count must be 0.
- `notificationsctl messages list` says when there are more messages than it shows:
  in a last line, and as `more` in the JSON report.
- BREAKING: `notificationsctl check` compares the SMS segments of each rendered
  `sample.json` with `maximumSegments`. It refuses with
  `notifications.template.sample-too-many-segments`, at the text file, when an access
  profile lists the template and none of its SMS sender profiles allows that many.
  The service would refuse the same message with `content.too-many-segments`.
  Before, `check` printed the count and passed. To clear the refusal, shorten the
  text or raise `maximumSegments`. The service still loads such a package, and
  `package` and `preview` do not compare.
- Usage errors of `notificationsctl` are consistent with those of the other
  operator CLIs. They name the declared argument that is wrong with its value
  name, list the accepted values or the range where these are declared, show
  the usage except when only a value was refused, and point to `--help`. They
  do not repeat what was typed as a value.
- `notificationsctl init` writes an `AGENTS.md` that leads an AI coding tool to
  the documentation of the installed version. You can edit or delete it. When a
  `service.yaml` already exists in the parent directory or in the directory
  given, `init` links to the steps that add the new project to that service.
- A message whose sender profile declares no `retry` gets 20 attempts instead
  of 5, spread over 6.5 to 13 hours. `expiresAt` still ends it earlier. An HTTP
  provider that answers `401` gets the message again instead of failing it, and
  so do the `interpret` scripts of the examples. A project keeps its own copy of
  a script.

## 0.61.0

- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted).

- BREAKING: `Idempotency-Key` now accepts 1 to 256 visible ASCII bytes
  (`0x21..=0x7e`), rejects duplicate headers, and answers `400
  idempotency.key-invalid`. v0.60.0 answered `request.invalid` for a missing or
  malformed key. Update clients that match that code. Apply migration
  `0104_idempotency_key_length.sql` to
  widen `messaging_idempotency.idempotency_key` to 256 bytes, then confirm schema
  version `104` with `messagingctl status --runtime-config FILE` before
  restarting.

- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix instead of only saying the OIDC issuer could not be initialized. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).
- The Messaging dispatch worker now runs lapsed-lease recovery and
  undispatched-message expiry sweeps on the shared periodic maintenance cadence
  (immediately on the first tick, then at most once every 2 seconds across all
  eight worker lanes) instead of on every claim tick, removing repeated expiry
  scans from the claim hot path while still expiring due messages past their
  `expiresAt` inline before sending.
- BREAKING: Apply schema version 103 before restarting Messaging.
  Its partial index lets retention skip erased payloads. Each pending
  migration waits up to 5 seconds per lock. Index builds can take longer
  and hold up writes, so use a quiet window. Run
  `messagingctl apply --runtime-config FILE` even if the package digest
  is unchanged. Confirm schema version `104`, this release's latest, with
  `messagingctl status --runtime-config FILE` before restarting.
- The runtime request pool opens at most 10 PostgreSQL connections by default
  instead of 32, sized by `database.pool.maximumConnections` (2 to 128,
  default 10), and its sessions carry a 30 second statement timeout and a 30
  second idle-in-transaction timeout. To keep the earlier size set
  `database.pool.maximumConnections: 32`. The session settings are sent as
  startup options, and a value you set in the connection URL's options takes
  precedence. The serving runtime's retention sweep uses the request pool and
  sets its own per-transaction timeout. Migrations, activation, and
  `messagingctl` reach PostgreSQL through separate pools of at most 4
  connections without those session timeouts.

## 0.60.0

- Before upgrading, update readers that reject unknown fields in
  `registry-messaging-audit/v1`. Accept optional `record.traceId` and
  `record.callContext` on request records. Audited HTTP requests carry the
  response trace ID even without a valid inbound `traceparent` or a verifier.
  Submission, preview, receipt lookup and cancellation can also record
  verified Session context. Audited provider callbacks include the trace ID
  and omit `callContext`.
- Set `authentication.callContext` beside `authentication.oidc` to verify
  Session's optional `Txn-Token` for audit. Without the verifier Messaging
  ignores that header. On bearer routes an invalid or repeated token with
  verification enabled returns `400 call-context.invalid`. After that check,
  Messaging rejects `Registry-Acting-For` or `Registry-Acting-For-Actor` with
  `403 acting-for.unsupported` even without a verifier. A verified party
  without either header returns `400 call-context.invalid`.
- BREAKING: The optional `--operator-reference` flag on `messagingctl apply`
  now enforces the shared 1 to 64 character ASCII identifier grammar and exits
  `2` during argument parsing without repeating rejected values. Replace spaced
  or non-conforming values such as `--operator-reference "change 1234"` with an
  identifier such as `--operator-reference CHANGE-1234` and keep descriptions
  in your change record. Existing ledger rows, audit entries, keyed-hash
  storage, and `--backup` rules remain unchanged. See
  [Deploy Registry Messaging](../../docs/site/src/content/docs/operate/messaging.mdx#record-and-serve-the-package)
  for the full grammar, original-record guidance, and backup limits.

- BREAKING: `messagingctl check`, `messagingctl preview`, and
  `messagingctl generate templates` take the editable project directory as the
  last positional argument `PROJECT` instead of `--project` (CFG-CLI-1). Passing
  `--project` now exits 2 (`usage.invalid`). `--package DIRECTORY` and
  `--runtime-config FILE` remain unchanged on `check` and `preview`, and
  `--output FILE` remains required on `generate templates`. Migration: pass the
  project directory as the last positional argument instead of `--project`:
  `messagingctl check ./notices`,
  `messagingctl check ./notices --runtime-config FILE` (or
  `messagingctl check --runtime-config FILE ./notices`),
  `messagingctl preview TEMPLATE VERSION ./notices --locale LOCALE --data FILE`,
  and `messagingctl generate templates ./notices --output FILE`.

- BREAKING: `messagingctl package PROJECT` now requires exactly one of
  `--output DIRECTORY` or `--dry-run` (mutually exclusive). Passing both flags
  or omitting both now exits 2 (`usage.invalid`). A `--dry-run` run writes
  nothing, omits `output` from its JSON report while preserving `dryRun: true`
  and the identical `projectDigest` under the same `--revision`, and prints
  `dry run: <project> (no package written)` in human mode. Write runs keep
  `output` and `dryRun: false`. Migration: remove `--output DIRECTORY` from
  `messagingctl package PROJECT --output DIRECTORY --dry-run` calls (run
  `messagingctl package PROJECT --dry-run` instead) and check `dryRun` rather
  than `output` when reading dry-run JSON reports.

- `messagingctl retention erase-expired` without `--apply` now keeps only the
  cutoff and due counts on standard output in human text mode and writes
  `Preview only. Nothing was erased. Pass --apply to erase.` as the final line
  on standard error (CFG-CLI-2), replacing the previous stdout line
  `run again with --apply to erase`. Exit status `0`, `--apply` output,
  `--format json` (`applied: false` with empty standard error), failure output,
  and message actions are unchanged. Migration: update scripts or wrappers that
  read human preview output to expect counts on stdout and the preview notice
  on stderr, or switch to `--format json` and check `applied`. Pass `--apply`
  to erase expired data rather than preview it.

## 0.59.0

- BREAKING: Messaging refuses an access token that carries `act`, `may_act`, or
  `cnf` with HTTP 401 under the `delegation` or `sender-constraint` check,
  because it declares no delegation and checks no proof of possession.

- `messagingctl plan` reports `appliesUnattended` and `unattendedReasons`.
  The answer is true exactly when `change` is `none`. Any other plan names
  `messaging.unattended.initial-activation`, `package-changed`,
  `schema-migration-pending`, `apply-refused`, `role-mode-change`,
  `grants-stale`, `runtime-role-unobserved` or `runtime-role-authority`.
  `plan` reports a change of runtime role mode, and refuses the runtime
  role's stray authority and a default TRIGGER privilege that apply refuses,
  whatever role mode it observes. It reads the ledger and the runtime role
  from one snapshot.

## 0.50.0 to 0.58.0

- Update `lettre` to `0.11.26` to address `RUSTSEC-2026-0665` through
  `RUSTSEC-2026-0669`.

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: Generated Messaging clients use `messageId`, `providerId`, and
  `templateId` in `path` arguments. Replace `message_id`, `provider_id`, and
  `template_id`, and replace `version` with `templateVersion` on template
  previews. Operation names and concrete HTTP URLs stay the same.

## 0.49.0 - 2026-12-01

- BREAKING: A valid token whose caller is not admitted (its kind or its client) answers 403 instead of 401. Configuration-refused issuer key sources (`KeySourceUnavailable`) answer 503 `service.unavailable` alongside live key-source outages. Migration: Clients that retried or re-authenticated on 401 treat 403 as final, and operators diagnosing 503 key-source refusals inspect issuer key-source configuration alongside network availability.
- BREAKING: Production runtimes refuse bearer tokens carrying `registry_posture: development` on every route with HTTP 401 `authentication.refused`. Development runtimes accept them. Migration: Point production Messaging deployments at production token issuers.

- The shared-issuer journey checks external-issuer delivery and refusal when an operator tries to submit a message.

- Clean up managed project data through `rstack dev` after fixture runs.
- `messaging` refuses repeated `--posture` flags, including flags on both sides of `serve`.

- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- BREAKING: The `messagingctl dev` command and its session-state format are retired. Migration: Start a fresh local Messaging run with `rstack dev start`.

- BREAKING: Rust client configurations take a peer policy in `MessagingClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.
- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- BREAKING: Under `database.transport: loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works. Migration: Remove brackets from IP addresses in keyword `host` values, for example `host=::1`.

- BREAKING: An undeclared posture is production. Runtime files with development settings are refused. Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs; rstack dev sets it for you.
- BREAKING: `check` reports development settings as errors when no posture is declared. Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.
- BREAKING: Settings that previously depended on the listener now follow the posture. Migration: Use `tlsTermination: loopback-plaintext` for loopback placement and declare development explicitly when you need its settings.
- BREAKING: Issuer `allowInsecureHttp: true` requires development. Migration: Delete allowInsecureHttp where the issuer is on loopback: no setting is needed in any posture.
- BREAKING: SMTP plaintext to a loopback relay uses `loopback-plaintext` in either posture. Migration: Write `tls: loopback-plaintext` in place of `tls: development-loopback`.
- BREAKING: Plaintext PostgreSQL on a private address requires development. The test-only plaintext diagnostic becomes `platform.database.test-only-plaintext`. Migration: Use database.transport: private-network-plaintext for a database container beside the product. Update scripts that match the old codes.
- BREAKING: Activation records the deployment posture. Existing rows read as production. Migration: Recreate development databases: a fresh apply is the way.
- BREAKING: Successful `/ready` replies include `posture` and `developmentSettings` in JSON. Migration: No change for probes that read the status code.
- BREAKING: Audit lines include the process posture. Migration: Audit readers with a closed line parser accept the posture member.
- BREAKING: Development responses carry `Registry-Posture: development`, and production peers refuse development responses. Migration: Point production runtimes at production peers.
- BREAKING: The runtime accepts tokens from an issuer set. `authentication.oidc` holds
  `issuers`, keyed by issuer id. Each entry carries `issuer`, `audience`,
  `allowedClients`, `jwksSource`, `allowInsecureHttp`, `scopeClaim`,
  `accessTokenType`, `actorKind`, `clientActorKinds` and `assertionIssuers`.
  `allowedClients` is required. With explicit lists, the entries together
  cover every requester client the package's access profiles name. One
  issuer entry may use `from-package` to admit all those clients directly
  from the package. Each client belongs to one issuer. Migration: Move the
  members of `authentication.oidc` under `authentication.oidc.issuers.<id>`.
  Replace empty or unrestricted client lists with explicit lists or
  `from-package`, as appropriate.
- BREAKING: An access token typed `JWT` is accepted only when the entry states `accessTokenType: JWT`, and an ID token stays refused in either setting. Migration: State `accessTokenType: JWT` for an issuer that does not type its access tokens `at+jwt`.
- BREAKING: A token that grants only OpenID Connect scopes, or none, is refused unless the issuer or client declares an actor kind. Migration: Declare `actorKind` or `clientActorKinds` for the entry, or issue tokens that carry the profile's scopes.
- A runtime declares the kind of a caller with `actorKind` for an issuer or `clientActorKinds` for named clients. A token without a kind claim is an unspecified caller and reaches an access profile unless the profile pins a kind, which refuses it with 403 `profile.not-authorized`.
- A development refusal body names the `failedCheck`. A production body is unchanged.
- `messagingctl generate identity-facts` takes `--issuer ISSUER_ID`, required when the runtime has more than one entry. A missing or unknown id is refused with `identity.facts.issuer-required` or `identity.facts.unknown-issuer`. The facts describe the entry that was named.
- `messagingctl check` lists the production settings the runtime states explicitly as `explicitProductionSettings`.

- Messaging counts every refused request by the check that refused it, in
  `messaging_request_refusals_total{check}` on the metrics listener, published
  at zero for every check. Each refusal writes one `request refused` line with
  `failed_check` and the request's trace id, at most five lines per check per
  minute. That line replaces the authentication refusal line that carried a
  `stage` field, and the three callback refusal lines. The count covers
  authentication, message, rate limit and callback refusals, each under the
  check its producer names, and a key endpoint outage under
  `key-source-unavailable`. `messaging_authentication_refusals_total{reason}`
  is unchanged. The logging change leaves refusal statuses, headers and
  production bodies as they were.
- A scope refusal line also names the scope claim the deployment reads, the
  scope the access profile requires and the profile's id. The values come from
  the configuration and the reviewed package, never from the token. No other
  refusal line carries them, and the answer is unchanged.
- BREAKING: A static key set with a private key member or a repeated member name
  is refused at startup under `messaging.runtime.unreadable-jwks-secret`, with
  the rule it broke. `messagingctl` names the rule when it refuses a borrowed
  owner's key set. Unknown public members still load.
  Migration: Remove private and repeated members before upgrading and update
  scripts that match the old diagnostic.
- `messagingctl provision --runtime-config FILE` creates the migration and
  runtime roles and the database from the runtime file's two database URLs.
  It reports all diagnostics returned by the runtime configuration loader.
  It connects as a non-superuser administrator over verified TLS by default.
  `database.transport: loopback-plaintext` uses the runtime's loopback host
  rule in either posture. Execution refuses `private-network-plaintext`
  with `platform.provision.transport-unsupported`. Use `--print-sql` to
  print the script without connecting. It grants the runtime role `USAGE`
  on the `public` schema and restores that grant on a rerun.
- A plain `http` provider base URL and an SMTP relay using
  `tls: loopback-plaintext` share the loopback rule in either posture. Both
  accept `127.0.0.0/8`, `::1`, IPv4-mapped forms of `127.0.0.0/8` or the
  exact name `localhost` pinned to loopback addresses. Both refuse
  `localhost.` and subdomains of `localhost`.

- `registry-messaging-client` accepts an empty body or a JSON object of at
  most 4096 bytes from `/health` and `/ready`, and refuses a larger one. The
  runtime still answers an empty `200` on `/health`, and returns JSON on
  `/ready`.

## 0.47.0 - 2026-11-21

- BREAKING: `providers`, `senderProfiles`, and `accessProfiles` in
  `messaging.yaml` are mappings from each item's id to the rest of its entry,
  as a pre-1.0 cleanup so an item has one name and a duplicate cannot be
  written. The old list shape is refused, and so is an `id` member inside an
  entry, with a message that names the mapping, and a repeated key is refused
  at the repeating key. `templates` stays a list, because a template is named
  by its id and version. Migration: write
  `providers: {mail-relay: {type: smtp}}` in place of
  `providers: [{id: mail-relay, type: smtp}]`, and likewise for the other two.
  Items are held sorted by id. Check findings report the item's id in place of
  its position, for example `/senderProfiles/reminders-sms/onUncertain`. The
  authoring schema states each mapping's entry count as `minProperties` and
  `maxProperties` in place of `minItems` and `maxItems`. The installed
  package's digest changes with the rewritten `messaging.yaml`, so rebuild
  packages with `messagingctl package`.

- Accept an optional `project.label` and `project.description` in the project
  block, as the shared project block does. They are display text for
  people and change no behaviour. The package digest covers the authored
  files, so a relabel changes it.

- BREAKING: in the runtime configuration, `database.trustedRootCertificateRef`
  -> `database.caBundleRef` and, for an `smtp` provider,
  `providers.*.trustedRootCertificateRef` -> `providers.*.caBundleRef`, as a
  pre-1.0 cleanup, to match the `caBundleRef` the other TLS blocks use. The old
  key is refused as an unknown key. The value is unchanged: a secret reference
  to the PEM CA bundle each connection trusts.

- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.
- Every database-sampled gauge is read under one 5 second scrape deadline,
  with a server-side statement timeout set to the time left, so the server
  cancels a slow read. Failed reads are logged by error class. A failed read
  is counted in `messaging_metrics_sample_failures_total`, and its gauge is
  left out.

- `rstack dev` runs Messaging projects. An `smtp` provider sends to a Mailpit
  container and an `http` SMS provider to a mock gateway; the run report names
  both under `sinks`. `messagingctl init` points at `rstack dev start`.
  `messagingctl dev` remains.
- BREAKING: `messagingctl api --client` is removed. Pass `--url URL --header
  @FILE` with the header file `rstack dev token RUN --as PERSON` writes, or use
  a saved `--connection`.
- The SMTP client moves to lettre 0.11.24, which fixes RUSTSEC-2026-0560 to RUSTSEC-2026-0565: STARTTLS reply injection, missing dot-stuffing after a bare CR or LF, quoted local parts sent to the wrong address, two panics on hostile input, and unbounded buffering of a server reply.

## 0.46.0 - 2026-11-08

- Each access profile may carry an optional `label` and `description`, accepted for authoring and tooling; Messaging does not serve them until a view exists. Neither is matched against a caller, and a profile that writes neither reads as before.

- BREAKING: Messaging access profiles rename `role` to `actsAs`; the values are unchanged; the schema definition `AccessRole` is now `ActsAs`. Migration: in each `accessProfiles` entry, write `actsAs: VALUE` where the file wrote `role: VALUE`. A file that still writes `role` is refused with `config.removed-key` naming `actsAs`.

- BREAKING: The `messagingctl` report names an access profile's `actsAs` where it named `role`: read `accessProfiles[].actsAs`. Values are unchanged.

- Adopt the shared platform implementations for the access-token algorithm
  roster (still exactly RS256 and ES256), framework-rejection normalization
  (400, 413, 415 and 422 answer the same `request.*` problem codes), the stop
  signal and the Prometheus exposition. `serve` refuses startup with the
  signal error when a stop-signal handler cannot be installed; SIGINT is now
  installed at startup alongside SIGTERM.
- Bound the `messaging_http_requests_total` series at 512 and the
  `messaging_authentication_refusals_total` series at 8. A series past its bound
  is not added; it is logged as a warning by metric name, never by label value.
  The scrape keeps its other series, values and `text/plain; version=0.0.4`
  content type.
- Add `messagingctl generate identity-facts --runtime-config FILE --output FILE`,
  which writes a `registry.identity-facts/v1` document from the runtime's OIDC
  settings and access profiles for `rstack identity generate thunderid`.
  A profile's `actorKind` is stated as the kind it requires, so the generator
  gives each principal granted it that `registry_actor_kind` or refuses the
  grant. A profile whose principal claim is not `sub` lists it under
  `requiredClaims`, so the generator refuses a principal granted the profile
  without it.
- BREAKING: provider `prepare`, `interpret` and `receipt` scripts run on a
  deterministic engine, so the script budget holds for every call a script can
  make. `timestamp`, `elapsed`, `sleep`, `exit`, `take`, `tag`, `set_tag`,
  `parse_json` and `get_fn_metadata_list` are no longer available, and string
  `pad` with an empty padding string, which never returned, now fails. A
  script that uses the `curry` keyword no longer compiles. A
  `prepare` script that makes such a call fails the delivery with
  `provider.prepare-failed` and sends nothing; an `interpret` or `receipt`
  script fails as any failing script does. Remove those calls.

## 0.45.0 - 2026-11-03

- BREAKING: `messagingctl` adopts the shared report envelope. `status` `passed`
  and `failed` become `complete` and `domain-refusal`. Machine-readable reports
  open with `ok`, `command`, `status`, `apiVersion` and `kind`, command members
  are flat, and every report carries the binary's displayed `version` and a
  `diagnostics` array. `status` is `complete`, `domain-refusal`, `usage-error`
  or `operational-failure`, matching exit codes 0 through 3. Command-specific
  results such as `declined` or `ready` move to `outcome`. An internal failure
  is reported as `messagingctl.internal-error` and exits 3.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.
- `messagingctl check` given an existing directory as a bare argument now says
  "did you mean `--project <dir>` or `--package <dir>`?" in its usage error.
  The directory itself is not repeated.

## 0.44.0 - 2026-10-27

- `messagingctl check --project` reads an optional `check-acceptances.yaml`,
  keeps exactly matched warnings visible with their reasons, and excludes only
  those accepted warnings from `--deny-warnings`.
- A split-mode apply that refuses a runtime role owning Messaging objects
  lists an exact `ALTER ... OWNER TO` statement for each Messaging schema
  object in place of `REASSIGN OWNED BY`, which also moves the role's objects
  outside the Messaging schema. A runtime role that is a member of the schema
  owner is now refused with the schema correction.
- `messaging --help` and `messaging --version` work even when `MESSAGING_LOG`
  is invalid; `messaging serve` still refuses that invalid log level.
- Startup names unreadable activation-ledger grants before schema reads, so a
  runtime role that lost schema usage or ledger read access gets actionable
  recovery guidance.
- The runtime dependency gate covers Discovery and Render while preserving
  public clients, shared protocols and development tooling. Transitive dev-only
  dependencies of linked crates do not become runtime dependencies.

- `messaging_dispatch_jobs` refuses a `leased` row without a
  `lease_expires_at`, through the corrected shared dispatch job shape. A
  v0.42.0 or v0.43.0 database migrates forward in place: `messagingctl apply`
  runs schema version 101, which replaces the job shape check in one
  transaction and keeps every message, job, and spent idempotency key.
  Startup refuses a database at version 100 as not current until `apply` has
  run. The dispatcher writes an expiry on every claim, so no row it wrote
  fails the stricter check.

## 0.43.0 - 2026-10-21

- BREAKING: authored display fields reject prohibited Unicode controls, and
  checked project and runtime definition namespaces reject identifiers
  differing only by `-` versus `_`. Equivalent peer labels produce warnings.
  Run the applicable checks before upgrading; see
  [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).
- The development gateway refuses a provider path segment that is not a provider ID.

## 0.42.0 - 2026-10-20

- Apply this release to a fresh database. Messaging now installs its complete
  schema as one baseline numbered version 100, above every version a pre-1.0
  release applied, and later migrations take 101, 102, and onward. A database
  whose ledger holds any version below 100 is refused by name as a pre-1.0
  schema at `plan`, `apply`, and startup, with fresh-install recovery
  guidance. A pre-1.0 binary pointed at a database this release installed
  sees version 100 and refuses it as newer than that release knows.
- BREAKING: `authentication.oidc.scopeClaim` defaults to `scope` (was
  `registry_scopes`), the default Scheduling uses and the claim stock
  ThunderID emits; `messagingctl dev` tokens carry `scope` to match.
  Migration: a deployment whose issuer emits `registry_scopes` sets
  `scopeClaim: registry_scopes` explicitly.

- A token refused because it lacks a scope its access profile requires is
  logged at `info`, naming the configured `scopeClaim`, the missing scope,
  and the access profile, and never the token's contents; the line says to
  issue the scope or set `authentication.oidc.scopeClaim` to the claim the
  issuer emits.

- BREAKING: `retention.submissionReceiptRetentionDays` is renamed
  `retention.receiptRetentionDays`, the name BReg and Scheduling use for the
  same window, and its maximum is 365 days (was 3650), still at most
  `recordRetentionDays`. The old key is refused with `config.removed-key`
  naming the new one. Migration: rename the key and keep a value of at most
  365.

- `messagingctl dev` pulls its pinned PostgreSQL 17.11 image from Docker Hub
  instead of ECR Public. The tag and digest are unchanged, and Mailpit remains
  pinned to its existing GHCR image.

- `messagingctl dev PROJECT --issuer-project BREG_OWNER --resource URI`
  borrows a ready BReg development issuer for the clients named by the
  Messaging package. It obtains credentials only through public
  `bregctl dev export-client`, requests the explicit Messaging resource and
  profile scopes, and verifies real issued tokens against a retained static
  RS256 key snapshot before becoming ready. `dev token` rechecks the retained
  public binding and caller identity. Messaging remains an ephemeral
  foreground session and never manages the BReg owner's lifecycle. Omitting
  both options preserves the standalone session-generated ES256 issuer.

- The token issuer and a JWKS URI declared in `authentication.oidc.jwksSource`
  may resolve to a private or loopback address. A discovery `jwks_uri` on
  another origin than the issuer stays under the public-network policy: it
  must use HTTPS and is refused when it resolves to a private or loopback
  address. `authentication.oidc.allowInsecureHttp: true` permits plain HTTP
  beyond loopback to the issuer and a declared JWKS URI, never to a
  cross-origin discovered one.

## 0.41.0 - 2026-10-13

- BREAKING: the published `registry-stack-client` Python package, which carries
  the Registry Messaging client, requires Python 3.11 or later: its
  `Requires-Python` is `>=3.11` (was `>=3.10`), and its wheels are built
  against the Python 3.11 stable ABI and named `cp311-abi3` (was `cp310-abi3`).
  Python 3.10 is no longer supported. Migration: run Python 3.11 or later.

- BREAKING: the published `@registrystack/client` Node.js package, which
  carries the Registry Messaging client, requires Node.js 24.11.0 or later:
  its `engines.node` is `>=24.11.0` (was `>=22.12.0`). Node.js 22 is no longer
  supported. Migration: run Node.js 24.11.0 or later.
- `POST /v1/messages/receipt` returns the retained original success receipt
  for the caller's verified issuer and configured principal, the original
  `Idempotency-Key`, and the original request body, under current ordinary
  read authority. It never renders, submits, or sends, and it neither spends
  nor requires the submission rate budget, so it never answers `429`. A
  missing, expired, or changed receipt answers `receipt.unresolved` (409),
  which is not evidence that no effect occurred. The Rust (`message_receipt`),
  Node.js (`messageReceipt`), and Python (`message_receipt`) clients carry the
  route.
- BREAKING (Rust API): `registry_messaging_core::ProblemCode`, which
  `registry-messaging-client` re-exports and its errors carry, gains
  `ReceiptUnresolved`. The enum is not `#[non_exhaustive]`, so an exhaustive
  `match` on it no longer compiles. Only Rust code that matches on the enum
  is affected. Migration: add a `ReceiptUnresolved` arm or a wildcard arm.
- `messagingctl dev` pulls PostgreSQL from
  `public.ecr.aws/docker/library/postgres` and Mailpit from
  `ghcr.io/axllent/mailpit`, each at the digest it pinned before, and its
  help names both references. An egress allowlist for local development must
  admit `public.ecr.aws` and `ghcr.io`.

## v0.40.0 - 2026-10-11

v0.40.0 does not upgrade v0.39.0 state in place; apply to a new database.
Fresh installation creates the current schema directly, without conversion
or discard of earlier rows.

- Runtime file flags use the help text "Runtime configuration file" and
  show `ABSOLUTE_FILE` wherever an absolute input path is required.

- BREAKING: the Node.js and Python clients write five error words in
  kebab-case (CFG-NAME-2): kind `invalid-request` (was `invalid_request`);
  the protocol failures `header-bounds`, `trace-context`, and `media-type`
  (were `header_bounds`, `trace_context`, `media_type`); and the transport
  kind `response-too-large` (was `response_too_large`). Migration: change
  what a consumer of a client error compares. No file an adopter writes
  changes.
- BREAKING: a client that `authentication.oidc.allowedClients` repeats is
  refused as `config.duplicate-item` at the repeated item (CFG-ID-6), where
  the list was accepted. The shared reader now also answers an omitted member
  with `config.missing-key` at `/authentication/oidc` and `[]` with
  `config.invalid-value` at `/authentication/oidc/allowedClients`, where the
  runtime reported `messaging.runtime.allowed-clients-required`; that code now
  answers `allowedClients: unrestricted`, which Messaging accepts in no mode.
  The runtime schema requires the member with `minItems: 1` and
  `uniqueItems: true`. Migration: write a repeated client once; a script that
  matches the product code for an omitted member or an empty list must match
  the reader codes. See [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: `messagingctl plan` writes `databaseId: not-recorded`, where it
  wrote `notRecorded` (CFG-NAME-2, through the shared `DatabaseIdCheck`).
  Migration: a script that compares the old value compares the new one.
- A client that `authentication.oidc.assertionIssuers` lists with an empty
  issuer list is refused by the shared reader as `config.invalid-value` at
  `/authentication/oidc/assertionIssuers/<client>`, where the runtime
  reported `messaging.runtime.empty-assertion-issuers` at the same pointer.
  The runtime schema declares `minItems: 1` on the list. Migration: no file
  changes; a script that matches the product code must match
  `config.invalid-value`.
- `messaging.package.invalid` names the binary `messagingctl`, and when
  nothing usable exists at `package.root` its next step is to build the
  package with `messagingctl package` and point `package.root` at it, instead
  of sending the reader to `check --project`.
- `messagingctl check` closes a passed run with the summary line
  (`0 errors, 0 warnings in 18 files`), and a refused run opens with
  `messagingctl check refused the input.` and closes with the summary line.
- A provider script that is a symbolic link is refused with `config.refused`
  at the manifest member that names it (`/prepareScript`, `/interpretScript`,
  or `/receiptScript`), with its line and column, instead of at the file.
- A `template.yaml` or `provider.yaml` of up to 1 MiB, the shared YAML
  document bound, is read. The package no longer applies a 64 KiB bound to
  these two files; locale text, `schema.json`, and `sample.json` keep it.
- BREAKING: an object key repeated at any depth in a template's `schema.json`
  or `sample.json` is refused with `messaging.template.schema-syntax` or
  `messaging.template.sample-syntax` at its line. Migration: keep one value
  for each key.
- BREAKING: a client listed twice in `authentication.oidc.allowedClients` is
  refused with `config.duplicate-item` at the second item. Migration: list
  each client once.
- BREAKING: the `artifact` member of a refused `messagingctl --format json`
  report is spelled in kebab-case: `command-arguments`, `package-output`,
  `runtime-configuration`, `template-data`, `runtime-dependency`,
  `database-activation`, `dev-session`, and `messaging-package` replace the
  same words written with underscores. No alias is read or written.
  Migration: a script that matches `artifact` matches the new word; the
  table is in [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: the dispatch queue's job words are spelled in kebab-case, as the
  shared dispatch primitive now writes them: the stored job state
  `dead-lettered` replaces `dead_lettered`, and the audit journal's
  `retry-pending`, `replay-pending`, and `lease-lapsed` replace
  `retry_pending`, `replay_pending`, and `lease_lapsed`. The old spellings
  are not read, and no schema version rewrites a stored job state: v0.40.0
  does not upgrade v0.39.0 state in place; apply to a new database. The HTTP
  contract and `messagingctl` output are unchanged. Migration: a query or
  alert that matches one of these words in the job table or the audit
  journal must match the new spelling. Details are in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: `authentication.oidc.jwksSource` in `runtime.yaml` is tagged by
  `type`, where it was tagged by `kind`: `jwksSource: {kind: static, ...}`
  becomes `jwksSource: {type: static, ...}`. The values `discovery`, `uri`,
  and `static` are unchanged. `kind` is refused as `config.removed-key` at
  `/authentication/oidc/jwksSource/kind`, naming `type`. Migration: rename the
  key and keep its value; the step is in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md) under "Stable move".
- BREAKING: the `messagingctl --format json` reports of `check` and
  `package` name the project the way the `--project` flag does: `project`,
  `projectDigest`, and `projectFiles` replace `package`, `packageDigest`, and
  `packageFiles`. Migration steps are in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: an optional member written as an explicit `null` is refused with
  `config.null-value` at the member (`actorKind: null` in an access profile,
  `metricsListener: null` in the runtime file). Migration: remove the key;
  leaving it out means what `null` did. Migration steps are in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: `authentication.oidc.assertionIssuers: {}` is refused: delete the
  member to apply no assertion-issuer rule. The generated runtime schema types
  the client keys as `ExternalId` and requires at least one client.
- BREAKING: the runtime file follows the Registry Stack configuration
  conventions. Its `apiVersion` is
  `id.registrystack.org/formats/messaging/runtime/v1alpha1`; the retention
  periods are `*RetentionDays`; `audit.retainDays` is `audit.retentionDays`;
  a provider connection, its `authentication`, and its `callbackVerifier`
  are tagged by `type`; an `smtp` connection's `attemptTimeoutSeconds` is
  `attemptTimeoutMilliseconds` (`attemptTimeoutSeconds: 10` becomes
  `attemptTimeoutMilliseconds: 10000`); and an `http` connection's
  `timeoutMilliseconds` and `concurrencyLimit` are
  `attemptTimeoutMilliseconds` and `maximumConcurrentRequests`. Each old
  spelling is refused with its replacement. The audit events and
  `messagingctl` reports name the retention periods with the same keys.
  Migration steps are in [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: `messagingctl check --runtime-config` reports every refusal at
  its line and column with its own `messaging.<area>.<condition>` or shared
  `config.*` code and a JSON Pointer path, where it reported `config.refused`
  at a dotted path. It checks a runtime file against `--project` or
  `--package` offline, takes `--environment` and `--deny-warnings`, and the
  digest mismatch names only the digest of the package found. A provider
  connection's out-of-range integer and a malformed callback verifier are
  refused by the reader at the member. `RuntimeConfigError::path` is
  replaced by `RuntimeConfigError::pointer`. Migration steps and the
  old-to-new code table are in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: `messaging.yaml`, `template.yaml`, and `provider.yaml` follow
  the Registry Stack configuration conventions. `messaging.yaml` declares
  `apiVersion: id.registrystack.org/formats/messaging/project/v1alpha1`,
  `kind: MessagingProject`, and a `project` block with `id` and `version`;
  every `template.yaml` and `provider.yaml` declares its own `apiVersion` and
  `kind`. `providers[].kind` is `providers[].type`,
  `accessProfiles[].dailyLimit` is `maximumMessagesPerDay`, and a provider's
  `capabilities.concurrencyLimit` is `maximumConcurrentRequests`; each old
  spelling is refused with its replacement. Identifiers, references, lists,
  and limits are typed and bounded when the file is read, and an access
  profile states its `requiredScopes` or writes `unrestricted`.
  `messagingctl check --project`, `package`, and the runtime report every
  finding at its file, line, and column with a `messaging.<area>.<condition>`
  or shared code, where they reported one `config.refused` or
  `package.project-refused`. Migration steps are in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: every `messagingctl --format json` report names its format with
  `apiVersion: id.registrystack.org/formats/messaging/ctl-report/v1alpha1`
  and `kind: MessagingCtlReport`, written after `ok`, `command`, and
  `status`. `examples/formats/ctl-report.json` is the report `check` writes
  for the starter project. Migration steps are in
  [`release/notes/config-conventions/messaging.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/messaging.md).
- BREAKING: a spent idempotency key is scoped to the caller's issuer and
  subject, as in Scheduling and Casework, instead of the caller's keyed audit
  pseudonym, so rotating `audit.hashKeyRef` no longer frees spent keys: an
  exact retry across a rotation replays its receipt or is refused with
  `410 idempotency.expired`, and never sends again. A spent key is
  recorded and found under a SHA-256 digest of the issuer, subject,
  operation, and key; the raw issuer, subject, and key stay beside it only
  until retention erases the submission receipt, which clears all three,
  and the digest alone keeps the key spent for that caller after
  `retention.submissionReceiptRetentionDays`. Past that horizon a changed
  request under the key is refused with `409 idempotency.key-reused`, as Base
  Registry Engine, Scheduling, and Casework refuse it, instead of
  `410 idempotency.expired`: only the exact request is `410`, and every
  request is once retention deletes the message record after
  `retention.recordRetentionDays`, since its request hash goes with it. Audit
  records keep the pseudonym. v0.40.0 does not upgrade v0.39.0 state in
  place: you apply it to a new database, which holds no idempotency record,
  so every key spent against the v0.39.0 runtime can be used again, and a
  retry the new runtime receives under such a key sends its message a second
  time. Before you point senders at the new runtime, stop new submissions,
  let in-flight senders finish retrying the submissions whose answers they
  lost, then stop every v0.39.0 runtime; start the new runtime only after
  `apply` succeeds (#1912).
- `registry-messaging-client` `submit`, which never retried, now resends a
  submission whose outcome is unknown (a timeout or broken exchange after
  the request was sent, or a 5xx answer) byte for byte under the same
  idempotency key, up to 2 times by default. Opt out with
  `MessagingClientConfig::with_max_mutation_retries(0)` (Node.js
  `maxMutationRetries`, Python `max_mutation_retries`; 0 to 2).
  `MessagingClientError::is_outcome_unknown()` (Node.js `outcomeUnknown`,
  Python `outcome_unknown`) reports a failure whose submission may still
  have been accepted; recover it with the same request under the same key,
  never a new key. A 429 limit refusal is never resent. One `submit` can
  now take up to three request timeouts (30 seconds each by default) plus
  the waits between attempts: 250 ms then 500 ms, or a server
  `Retry-After` of at most 5 seconds each (#1913).
- The Node.js client reports a rejected constructor setting (an unsafe
  integer, an undefined member, or a value of the wrong type) as kind
  `configuration`, where it reported `invalid_request`. Code that branches on
  `kind` sees the change.

## v0.38.0 - 2026-10-01

- An http provider whose `baseUrl` names `localhost` or a `*.localhost` host
  in a production profile is refused at activation, where it was previously
  activated and then refused on every send. Use a loopback IP literal over
  `http` for a local development provider.
- BREAKING: package activation (`messagingctl plan`, `apply`, and `status`) and
  `messaging serve` startup refuse a PostgreSQL server older than 17 with an
  upgrade instruction, before any migration or activation write. Source
  deployments on PostgreSQL 16 or older must upgrade the database server
  before updating Messaging.
- BREAKING: source deployments must set `identity.databaseId` and activate
  their package with `messagingctl apply` before starting the runtime. Use
  `messagingctl plan` to inspect changes and `messagingctl status` to inspect
  activation history. These commands replace `messaging migrate` and the old
  preview-or-write behavior of `messagingctl apply`; activation `apply` no
  longer takes `--apply`.
  Existing package history is retained as an inert legacy ledger. Activation
  atomically applies migrations, records the package and database identity,
  and establishes runtime grants. Startup and readiness refuse a missing or
  mismatched activation or insufficient runtime privileges (#1731).
- Add Linux amd64 runtime and operator binaries, a Docker image, and Messaging
  exports in the unified Node.js and Python clients from v0.38.0.
- BREAKING: every `messagingctl --format json` report opens with `ok`,
  `command`, and `status`, in that order, as `caseworkctl` and
  `schedulingctl` reports do. `ok` is true exactly when the exit code is 0,
  and `command` names the subcommand path, such as `messages retry` or
  `retention erase-expired`, on every report, failures included, and is
  `usage` for a command line that did not parse. `status` keeps a report's
  own status where it has one, `ready` or `stopped` for `dev`, and is
  otherwise `complete` for a success and `domain-refusal`, `usage-error`, or
  `operational-failure` by exit class for a failure. A successful `preview`
  still prints the exact bytes the runtime's preview route answers.
- BREAKING: each `messagingctl` diagnostic carries `severity`, `code`,
  `artifact`, `path`, `message`, and `suggestedAction`, and a human failure
  on standard error reads `error[CODE] PATH: MESSAGE` followed by
  `  next: ACTION`. A usage diagnostic's `path` is `arguments` instead of `/`.
- BREAKING: `messagingctl messages retry`, `settle`, and `cancel` report the
  message's own status as `messageStatus`; `status` is the report's.
- A command line `messagingctl` refuses is described by the kind of error and
  the argument name, such as `unexpected argument --reason`, or by the
  argument's own validation reason, such as `invalid value for --before:
  expected an RFC 3339 instant such as 2026-09-01T00:00:00Z`, and names
  `messagingctl --help` as the next step. The refused value is never repeated
  on standard output or standard error.

- Write the runtime's operational log to stderr, so a `stdout` audit
  destination carries audit entries alone.
- Never send a message after its `expiresAt`: a paced attempt's wait for its
  send slot stops at the expiry, and an attempt past it reaches no provider;
  the message expires unsent, or stops `unknown` when an earlier attempt
  may have been sent.
- Pace a provider's sends as they leave: a paced attempt holds one of the
  connection's `concurrencyLimit` sends in flight before it takes its turn,
  so attempts queued behind a slow send no longer leave back to back.
- Shut the runtime down gracefully on SIGTERM or SIGINT: the worker stops
  claiming and finishes its in-flight sends, a retention sweep finishes the
  batch it is erasing and leaves the rest for the next start, the listeners finish their requests, and the process exits 0.
- Erase retention in batches of at most 1,000 of each kind, each batch its
  own transaction and journal record.
- Report whether an unfinished `messagingctl` write changed anything:
  `message.changed`, `message.outcome-unknown`, `package.outcome-unknown`,
  `retention.outcome-unknown`, `audit.unavailable`, and `audit.unconfirmed`.
  `apply` reports the active digest it read under the ledger lock.
- Let each transport classify its own timeout: an attempt that ran out of
  time before its request left is transient; one cut off after it, or one
  that overruns its budget by more than a second, is maybe-sent.
- Classify an HTTP provider's `408`, `500`, `502`, `504`, and other `5xx`
  answers as maybe-sent by default; `429` and `503` stay transient.
- Never let a possibly-sent message end failed, expired, or cancelled on
  the dispatcher's own decision: under `onUncertain: retry` it stops
  `unknown` when its attempts or time run out, even when a later attempt
  failed transiently or was refused permanently, and so does a quarantined
  one. A queued message cancels only while every attempt ended definitely
  not sent, and otherwise answers `409 message.dispatch-started`;
  `messagingctl messages cancel` previews and applies the same rule and
  refuses such a message with `message.dispatch-started`.
- Answer a same-key submission racing for the last daily place with its
  receipt, cap `Retry-After` at 86400 seconds, and refuse a window
  narrower than the microsecond precision stored.
- Journal an oversized or unreadable submission or preview body as a
  refusal with its problem, name only a shipped template in a preview's
  request record, and authenticate before decoding a route's path.
- Publish `WWW-Authenticate` and `Retry-After` in the OpenAPI document, the
  byte bounds of `correlationId` and email recipients, and
  `content.too-large` for previews.
- Refuse a secret access key outside visible ASCII, normalize namespaced
  AWS error types, and classify AWS authentication errors as permanent.
  Refuse a provider package that names a response header scripts cannot
  read. Show a receipt script only the callback parts its verifier signs.
- Drop NUL and other C0 controls from rendered HTML parts.

- Add an AWS End User Messaging SMS provider package and bounded AWS SigV4
  JSON request signing with explicit secret references and optional session
  credentials. Preserve uncertain-send holds; AWS acceptance is submitted,
  with delivery-event ingestion outside this adapter.

- Adopt the shared runtime configuration blocks and explicit listener binds.
  Replace `jwksUri` with the closed `jwksSource` configuration.
- Separate editable projects from installed packages. Add `messagingctl
  package PROJECT --output DIRECTORY`, `--dry-run`, optional `--revision`,
  and project-mode checks/previews. The runtime verifies the shared checksum
  envelope and consumes only bounded buffers rechecked against that envelope.
  Keep the product activation ledger and explicit apply/restart behavior.

- Add the Registry Messaging skeleton: the `messaging` runtime with `migrate`
  and `serve` over PostgreSQL, the runtime configuration with its generated
  schema, package access profiles, OIDC bearer authentication, the per-process
  audit journal, `/health` and `/ready`, the authenticated message status
  route, and `/metrics` on a separate private listener. The contract is
  pre-1.0 and may change in a later minor release. The database schema is
  one migration, version 1.
- Refuse unknown configuration keys with their path. Expand `${VAR}`
  expressions inside parsed YAML string values with the shared Registry Stack
  loader; keys stay literal and expressions in secret references or provider
  declarations are refused.
- Add `messagingctl check`, which loads a runtime configuration and its
  package offline exactly as `serve` would.
- Add package providers, sender profiles, and versioned templates: bounded,
  loader-free Jinja with `date` and `number` filters, a JSON Schema per
  version, exact locales, HTML escaping that cannot be turned off, and SMS
  segment counting against a sender profile's `maximumSegments`.
- Add the package ledger: `messagingctl apply` records the package digest,
  `serve` refuses a package the ledger does not name active, a change applies
  on restart, and `package.expectedDigest` pins the digest.
- Add `POST /v1/templates/{template_id}/versions/{version}/preview`, which
  renders without persisting, audits metadata only, and answers the bytes
  `messagingctl preview` prints.
- Add `messagingctl init`, `preview`, and `apply`, and `check --package`.
- Add the problems `template.not-found`, `template.data-invalid`,
  `template.locale-unavailable`, `template.render-refused`,
  `content.invalid`, `content.too-large`, and `content.too-many-segments`.
- Add `POST /v1/messages`, which accepts one message under a caller-scoped
  `Idempotency-Key`, renders it from the active package at acceptance, and
  records the message and its dispatch job in one transaction, with an
  accepted audit request before the effect and a response after proven commit. The same key and request answer the stored receipt again
  after the caller is authorized and the message rendered again.
- Serve `GET /v1/messages/{message_id}` from the message store and add
  `POST /v1/messages/{message_id}/cancel`. Both answer only the submitting
  principal, the same issuer and subject, and operators, mask the recipient, and answer a message the
  caller may not see exactly like one that does not exist.
- Add the dispatch worker on the platform PostgreSQL dispatch substrate, with
  lease-fenced outcome writes, retries bounded by the sender profile's
  dispatch policy, a per-attempt time budget, and quarantine of a message
  whose send may have happened unless its provider deduplicates or its sender
  profile accepts duplicates. A provider without a transport fails its
  messages with `provider-unconfigured`.
- Use the shared direct audit writer with separate runtime/operator streams,
  sticky writer health in readiness, and explicit unfinished/unknown outcomes.
  Remove the unreleased audit outbox; preserve domain transactions and stable
  keyed pseudonyms. A failed post-commit response append reports unavailable
  while the committed state remains authoritative.
- Add `messagingctl messages list`, `show`, `retry`, `settle`, and `cancel`.
  Actions preview unless `--apply` is given.
- Add the problems `message.dispatch-started` and `message.terminal`, and the
  provider `idempotentSubmit` flag.
- Answer a submission whose body is well-formed JSON of the wrong shape, an
  unknown member, a recipient of the wrong channel, or a malformed or
  out-of-window instant with `422 request.unprocessable`, as the preview
  route and Scheduling do. A body that is not strict JSON, or a missing or
  malformed `Idempotency-Key`, stays `400 request.invalid`.
- Record that status reads are not journaled (MESSAGING-DEC-15).
- Read every `http` provider's package half from `providers/<id>/`:
  `provider.yaml` and exactly the scripts it names, digested with the
  package, compiled at load, and refused with its path when an entry is
  unknown, hidden, a symbolic link, or missing. The starter ships the mock
  provider as `sms-gateway`.
- Declare idempotent submission once, as `idempotentSubmit` on the manifest's
  provider entry. An `smtp` provider may not declare it, and
  `capabilities.idempotentSubmit` in `provider.yaml` is refused.
- Activate every provider the runtime configuration connects at startup:
  `providers.<id>` gives an `smtp` or `http` provider its connection and
  credentials, `tlsTrustProfiles` names PEM trust bundles an `http` provider
  may select, and every credential, bundle, and callback secret is a
  `secret:` reference resolved before either listener binds. A declared
  provider with no connection logs a warning and fails its messages with
  `provider-unconfigured`.
- Add provider delivery callbacks: `POST /v1/provider-callbacks/{provider_id}`
  and, for a `path-token` verifier, `POST
  /v1/provider-callbacks/{provider_id}/{token}`, authenticated by the
  provider's `callbackVerifier` (`hmac-sha1-url-form` with its external `url`,
  `hmac-sha256-body`, or `path-token`) rather than a bearer token. The
  package's receipt script reads a verified callback, and its receipt moves
  the message's delivery report only forward, joins a bounded history of
  distinct receipts, and is audited as `messaging.receipt.recorded` after
  the commit is established. A receipt naming no message answers 204 and is counted
  in `messaging_provider_callbacks_total`. Callbacks are charged to a fixed
  per-provider rate of 6000 a minute (burst 600) before they are verified,
  with one shared bucket for every other callback path; past it they answer
  `429 rate-limit.exceeded` with `Retry-After` and are counted in
  `messaging_limit_refusals_total{limit="callback"}`.
- Add the problems `callback.unverified` (403) and `callback.unreadable`
  (422).
- Serve the message view's `dispatch` member (`queued`, `sending`,
  `submitted`, `failed`, `unknown`, `cancelled`, `expired`) beside the
  delivery `report` (`none`, `sent`, `delivered`, `undelivered`, or
  `unavailable` when the provider records no receipts) and `reportedAt`.
  `status` is derived from the two: a submitted message is `delivered` or
  `failed` once its report is final. `messagingctl messages list --status`
  filters on the derived status, list and show print the dispatch state, and
  `retry`, `settle`, and `cancel` decide eligibility from it.
- Enforce each access profile's `requestsPerMinute` and `burst` per caller
  (`429 rate-limit.exceeded`) and its `dailyLimit` over the profile's
  accepted messages of the last 24 hours (`429 quota.exceeded`), both with
  `Retry-After`. Pace each `http` provider's sends to its
  `capabilities.ratePerSecond`.
- Add the problems `rate-limit.exceeded` (429) and `quota.exceeded` (429).
- Enforce retention: a payload is erased `retention.payloadDays` and a
  record deleted `retention.recordDays` after the message reached a terminal
  state, and a submission receipt is dropped after
  `retention.submissionReceiptDays`. A queued, sending, or unknown message
  is never erased. The runtime sweeps at start and hourly and journals
  `messaging.retention.erased`; `messagingctl retention erase-expired
  --before` runs the same sweep on demand, previewing unless `--apply` is
  given. A deleted record keeps its idempotency key spent: the key
  row stays under the caller's keyed pseudonym, and a repeat is
  `410 idempotency.expired`.
- Answer `/ready` with `503` once the package ledger names a package other
  than the one the runtime serves, until the runtime is restarted onto it.
- Add `registry-messaging-client` with health, readiness, and
  `MessagingClient::message`, which reads one message's view under a bearer
  token.
- Publish the security invariant matrix, the recorded decisions, and the
  problem catalog under `https://id.registrystack.org/problems/registry-messaging/`.
- Add the metrics `messaging_provider_attempts_total`,
  `messaging_limit_refusals_total`, `messaging_retention_runs_total`, and the
  `messaging_dispatch_jobs` gauge, sampled from the database on each scrape,
  each under closed labels only.
- Enforce MESSAGING-SEC-08: one journey through every audited operation
  checks that audit envelopes, operational logs, and metrics carry no raw
  recipient, body, template datum, principal, or credential.
- Accept an SMTP provider's `tls: development-loopback` in a release build
  when the runtime's own listener is `development-loopback`; behind an
  `operator-controlled-upstream` listener it is still refused.
- Add `messagingctl dev`, a foreground local session that runs a package
  against a pinned PostgreSQL and a pinned Mailpit in Docker and a mock HTTP
  gateway that reports delivery through signed callbacks, and removes its
  containers when it stops, and `messagingctl dev token CLIENT`, which writes
  a one-hour bearer header file for a client an access profile names.
- Add `products/messaging/scripts/measure-throughput.sh`, which measures SMS
  dispatch on one replica against a 200 ms mock provider; the README records
  the measured rates.
- Extend `registry-messaging-client` with `submit` under a caller-chosen
  idempotency key, `cancel`, and `preview`, each refusing a malformed key,
  message identifier, template identifier, or version before any request,
  and never retrying. Expose the client through the Rust facade crate
  `registry-stack-client` and through Node.js and Python bindings, which the
  published `@registrystack/client` package and `registry-stack-client` wheel
  leave out until Messaging joins a release, and hold those bindings to the
  dependency-direction and vendor-neutrality gates. A `rate-limit.exceeded` or
  `quota.exceeded` refusal carries the bounded `Retry-After` wait, at most one
  day, in all three languages.
