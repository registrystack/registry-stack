# Registry Booking changelog

## Unreleased

- BREAKING: Registry Scheduling is now Registry Booking. Move from `scheduling`
  and `schedulingctl` to `booking` and `bookingctl`. For releases through
  v0.62.x use their original installer, asset names and checksums.

  1. Rehearse on a restored copy of the database. Save the active package,
     manifest, runtime file, binaries and a tested database backup. Record
     the project ID, policy revision and digest, live holds, booked
     appointments, available counts and pending deliveries. Check each
     receiver, secret reference and grant issuer before replacing any
     binaries. Pause writers and delivery workers
     before the final snapshot. Keep the same database, roles, project ID,
     issuer, audience, client IDs, destinations, keys and secret references.
  2. In a copy of the authored project move `scheduling.yaml` to
     `booking.yaml`. Set `kind: BookingProject` and
     `apiVersion: id.registrystack.org/formats/booking/project/v1alpha1`.
     Change the product segment of the records, fixture and runtime format
     URLs to `booking` and their kinds to `BookingRecords`, `BookingFixture`
     and `BookingRuntimeConfig`. Update schema comments. Keep `project.id`
     and the offering, location, pool and resource IDs unchanged. Keep
     the old package intact. The new runtime can verify and read it in place.
  3. Update the service key to `booking`, request fresh `booking` grants
     with the same bounds and use `bookingManager` for the manager selector.
     Configure the read and explain scopes explicitly or issue the new
     defaults `booking:read` and `booking:explain`. Keep public
     `availabilityScope` separate. Only staff with the appropriate grant
     may book. Update clients from `GET /v1/scheduling` to `GET /v1/booking`
     and from `schedulingId` to `projectId`. Keep reservation identifiers
     separate. Update receivers for the `org.registrystack.booking.` event
     prefix, `urn:registrystack:booking:` source and schema prefix, and
     `/problems/registry-booking/` problem types. Finish processing existing
     deliveries with their original identifiers and payloads. Accept both
     event namespaces until all earlier intents finish. Existing calendar
     UIDs keep the `appointments.scheduling.registrystack.org` domain.
  4. Run `bookingctl check ./counter`, `bookingctl test ./counter` and
     `bookingctl package ./counter --output ./next`. Point the copied
     runtime file at that absolute package path. If pinned, set
     `package.expectedDigest` to the new manifest digest.
     Run `bookingctl plan --runtime-config "$PWD/runtime.yaml"`. Stop on a
     refusal or an unexpected change to the policy digest or revision.
     The plan defers the revision check when a migration is pending.
     Compare the active and candidate policy digests and confirm the
     original revision in the apply report.
     For a digest mismatch check the new manifest and its pin. For a
     database mismatch restore the original database ID and connection.
     Resolve each `blockedHookDeliveries` entry by restoring its original
     destination binding. Run the plan again before proceeding. A verified
     destination does not confirm delivery. Check the delivery audit and
     receiver for pending observer event IDs. Earlier observer retries retain
     the Scheduling source, original body and recipient. New captures use
     Booking. If an observer exhausted its attempts, pause writers and
     reconcile the event ID with the receiver. Restore a backup with the
     event pending only after confirming the receiver never accepted it
     and reconciling later writes. If the outcome is unknown, keep delivery
     paused. Operator replay is disabled for observers. Never reset attempts
     or rewrite the stored payload.
  5. Run `bookingctl apply --runtime-config "$PWD/runtime.yaml" --operator-reference CHG-1234 --backup snapshot-1`
     with your change and backup references. Check `bookingctl status`
     with the same runtime file. Restart with `booking --runtime-config "$PWD/runtime.yaml" serve`.
     Compare counts, identities and policy history, retry a prior request
     with its original key and check that another plan has no pending changes.
     From v0.62.0 expect only migration 202. It records which product
     issued each delivery intent. Retained rows use the original source
     even on retry. The `scheduling_*` tables, roles and hash domains
     stay in place. Reimporting records is unnecessary.
     Before resuming writes, roll back a failed check by restoring the
     snapshot, previous package, binaries, runtime file and issuer settings
     together. After writes resume, reconcile later commitments before
     restoring any snapshot.

- `bookingctl plan` now refuses with
  `bookingctl.activation.split-role-weakened` a runtime role that gets
  `TRIGGER` on new tables from a default privilege of the migration role. The
  refusal gives the statement that takes the privilege away. Before, the plan was
  clean and `apply` then refused.
- Fixed: `booking` logs why the hook delivery worker cannot go on: the database
  cannot be reached, or the audit entry cannot be written. Before, the log only
  said that the delivery failed.
- Refusals of the `audit` block of the runtime file use the same text as the other products:
  the rule, and what to write instead.
  A missing `path` or `retentionDays` is reported at `/audit`, with its line. The
  codes stay the same.
- `bookingctl test` prints one line for each failing fixture case, with its
  file, name and reason, and then how many cases passed and failed. Before, it
  printed the results of all cases as one line of JSON. `--format json` is
  unchanged.
- A live hold survives a policy change that leaves its offerings alone. Before,
  every published policy, and some release upgrades, made each open hold answer
  `policy.changed`. Confirming now compares the whole entry of every offering the
  hold uses with the current policy, and the appointment names the current
  policy revision. If an entry changed, its `label` and `because` included, the
  answer stays `412 policy.changed` and nothing is booked: release the hold and
  hold again (#3420).
  A process that was not restarted after `bookingctl apply` answers a hold
  confirmation with `503 service.unavailable` where it answered `412`, and
  stores nothing, so the same `Idempotency-Key` works after the restart. A key
  that already holds a stored `412` keeps answering it, so confirm that hold
  under a new key.
  A Coordinator run that confirms a hold between `bookingctl apply` and the
  restart now waits in `attention` with `transport-uncertain`, where the `412`
  failed the run. Restart Booking, then use `coordinatorctl retry-same` on
  the runs at the step that confirms the hold. If a run stops again with
  `product-refused`, no appointment was booked: end it with
  `coordinatorctl cancel --checked receiver`, release the old hold or let it
  expire, and start the case again. If it stops with `product-forbidden`, use
  `coordinatorctl reconcile` first, because the appointment may exist.
- Confirming a hold on an arrival window now checks that the location is still
  open, as an exact-time hold does. A closure in the records answers
  `409 location.closed`, and a day that the policy no longer opens answers
  `422 schedule.unpublished`. Before, the hold was booked into the closed day
  (#3420).
- An exact-time hold whose offering changed its duration now answers
  `412 policy.changed` where it answered `422 request.unprocessable`.
- BREAKING: `bookingctl apply` with the package that is already active now
  exits `0` when the database is at the target. Releases before v0.63.0 exited `1` with
  `schedulingctl.activation.package-already-active`. A pipeline that read that
  exit code as "nothing changed" must read `change` in the JSON report:
  `none` for an unchanged database, `activate` for a recorded activation.
  Running `apply` again after an interrupted update is therefore safe. An
  unchanged `apply` writes no activation. It reports `activeActivationId` and
  `activatedAt` from the ledger, and a `nextStep`: restart Booking unless
  you know that it was restarted after that activation finished. It still
  refuses every other difference, and now also a newer schema version, another
  stored policy digest, and a default `TRIGGER` grant, which the refusal used
  to hide. Its audit entry says `unchanged` and does not complete the entries
  of an earlier `apply`. `bookingctl plan` is unchanged.
- Booking can start without sending, for use after a restore. No reminder and
  no hook leaves, and no expired data is erased, until the next ordinary start.
  Data past its retention period therefore stays until then. The API accepts and
  answers, and holds still expire. Deadlines keep running: a hook past its
  payload retention is never sent. The option for operators is
  `registry-compact --restore-hold booking`.
  Rust callers use `StartupInputs::without_sending`. The new gauge
  `booking_sending_held` is `1` for a process started this way, and a warning
  at the start names the work that waits. The audit journal does not record it.
- Usage errors of `bookingctl` are consistent with those of the other
  operator CLIs. They name the declared argument that is wrong with its value
  name, list the accepted values or the range where these are declared, show
  the usage except when only a value was refused, and point to `--help`. They
  do not repeat what was typed as a value.
- `bookingctl init` writes an `AGENTS.md` that leads an AI coding tool to the
  documentation of the installed version. You can edit or delete it. When a
  `service.yaml` already exists in the parent directory or in the directory
  given, `init` links to the steps that add the new project to that service.
- Fixed: opening hours follow the current clocks. `booking` and `bookingctl`
  contained the time zone data of March 2025 and now contain IANA 2026f. Times
  were one hour wrong in Morocco and Western Sahara since
  20 September 2026, in British Columbia, Alberta, the Northwest Territories,
  Manitoba and Cuba since 1 November 2026, and for one hour on each day that
  the clocks change in Moldova.
  Upgrade all replicas together. Held and booked times stay as they are, so
  check the appointments in these places after the upgrade.

## 0.61.0

- `scheduling serve` now stops cleanly on SIGTERM or Ctrl-C: it accepts no new
  request, finishes the ones it is answering, and exits `0`. A stop now takes as
  long as those requests, up to 30 seconds. After that it exits `1` with
  requests unanswered, so give a container or service manager a stop timeout
  above 30 seconds. Before, the signal cut off a native process's requests, and
  the container image ignored it, so only SIGKILL ended the container.
- Background workers now start only after the API and metrics listeners are
  bound. Before, a start refused because a port was busy could expire holds or
  send reminders for a moment.
- BREAKING: a changed hook destination no longer refuses `schedulingctl apply`
  or startup, so a pipeline that relied on that refusal now continues. Before
  `apply`, check that `blockedHookDeliveries` in `schedulingctl plan` is
  empty, and stop there if those events must still be sent. A hook event
  already captured for another URL, key reference, transport or private range
  under the same destination id, or for a removed destination, is blocked with
  the reason `destination-binding-refused`. It stays pending, spends no
  attempt and is never sent to the new recipient. `schedulingctl plan` reports
  `retainedHookBindings: blocked` where it reported `refused`, `plan` and
  `apply` list the groups in the added `blockedHookDeliveries`, and startup
  logs each one. A changed `attemptTimeoutMilliseconds` or `maximumAttempts`
  applies to later events and blocks nothing. Events captured by v0.60.0 are
  read the same way (#3420).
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
  malformed key. Update clients that match that code.
- BREAKING: List routes now refuse `limit=0` and `limit > 200` with `400
  request.limit-out-of-range` instead of clamping silently.

- The runtime request pool now opens at most
  `database.pool.maximumConnections` PostgreSQL connections (`2` to `128`,
  default `10`, was a fixed `32`) and its sessions carry a 30-second `statement_timeout` and
  `idle_in_transaction_session_timeout`. To keep the earlier size set
  `database.pool.maximumConnections: 32`. The session settings are sent as
  startup options, and a value you set in the connection URL's options takes
  precedence. Migration, activation and `schedulingctl records` connections
  keep socket bounds only, a pool of `2`, and schema migrations set a 5-second
  transaction `lock_timeout`.
- Concurrent direct appointments targeting different windows of one
  arrival-window offering under the same `duplicateKey` now serialize on a
  transaction-scoped advisory lock acquired after supply anchors and before
  the ledger snapshot, so `duplicateActiveKey` rejects concurrent duplicates
  across windows without deadlocking. Confirming an arrival-window hold now
  acquires the same lock and re-checks active bookings for that key, refusing
  with `409 booking.duplicate-active` while keeping the hold active when
  another booking already holds the key.
- `schedulingctl status` refuses with `schedulingctl.activation.ledger-unreadable` when the runtime role cannot read the activation ledger, as `plan` does, instead of reporting an activated database as empty with every migration pending. Run `schedulingctl apply --runtime-config FILE` to restore the runtime role's grants (#1728).
- A capacity commit or activation whose `COMMIT` was not acknowledged is now read back by the attempt or activation row it wrote, after a bounded wait for the lock it held, instead of by its transaction identifier, which a server promoted after a failover can hand to another transaction. A records swap whose acknowledgment was lost is now reported unacknowledged; run `schedulingctl records apply` again, since a swap is wholesale (#1604).
- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix instead of only saying the OIDC issuer could not be initialized. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).
- A capacity commit or activation whose `COMMIT` was not acknowledged now closes its database connection before it takes another one to read the outcome back. Before, as many such commits at once as `database.pool.maximumConnections` could block each other until the 5-second pool wait failed, and a change that took effect was answered `503 service.unavailable` and audited `commitment.unfinished`.

## 0.60.0

- BREAKING: Every protected route refuses `Registry-Acting-For` or
  `Registry-Acting-For-Actor` with `403 acting-for.unsupported` after the
  access profile check, with or without a signed context. Scheduling does
  not support acting for a party. Remove both headers from direct calls to
  Scheduling. On a page route, Registry Session already refuses a chosen
  party before it forwards to Scheduling.
- Optionally set `authentication.callContext` beside `authentication.oidc` to
  verify Session's `Txn-Token` for audit. Set `trustDomain` to Session's
  public origin, `jwksSource.type` to `static`, and `jwksSource.documentRef`
  to a `secret:file/` reference to Session's mounted public key set. Without
  the verifier Scheduling ignores `Txn-Token`. With it, an invalid context
  or a signed party without its header returns `400 call-context.invalid`.
  A context grants no booking authority and never replaces a task grant.
  See [the security model](../../docs/site/src/content/docs/security/scheduling.mdx#scope-and-trust-boundaries).
- Before enabling the verifier, update readers that reject unknown fields in
  `registry-scheduling-audit/v1`. Accept an optional `record.callContext` on
  `request` entries. Responses and `unfinished` entries omit it, and the
  journal format is unchanged without a verifier or a context.
- BREAKING: The optional `--operator-reference` flag on `schedulingctl apply`
  now enforces the shared 1 to 64 character ASCII identifier grammar and exits
  `2` during argument parsing without repeating rejected values. Replace spaced
  or non-conforming values such as `--operator-reference "change 1234"` with an
  identifier such as `--operator-reference CHG-1234` and keep descriptions in
  your change record. Existing ledger rows, audit entries, activation-scoped
  keyed-hash storage, and `--backup` rules remain unchanged. See
  [Deploy and operate Registry Scheduling](../../docs/site/src/content/docs/operate/scheduling.mdx#plan-apply-and-load-environment-records)
  for the full grammar, `status` versus `apply` output, original-record
  guidance, and backup limits.

## 0.59.0

- BREAKING: Scheduling refuses an access token that carries `act`, `may_act`,
  or `cnf` with HTTP 401 under the `delegation` or `sender-constraint` check,
  because it declares no delegation and checks no proof of possession.

- An exact retry of an assisted hold or appointment commitment recovers its
  receipt only under the claim's source-bound manager. The same actor retrying
  under another manager's grant answers `operation.not-authorized`.

## 0.50.0 to 0.58.0

- `authentication.oidc.availabilityScope` admits `GET /v1/availability`
  only, for a public Registry Session function. The scope reaches every
  published offering in the deployment, so restrict at the issuer which
  service identities receive it.

- `records apply` reserves resources for new and revised windows in
  authored `windows` list order and rolls back the whole apply when a
  reservation fails. A previously activated window whose record and
  `revision` are unchanged keeps its retained allocations regardless of
  list position. Advance that window's `revision` to release and recompute
  its allocation on reapply. `schedulingctl explain` lists `windows` in
  authored list order.

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- BREAKING: Write `locations`, `pools`, and `exceptions` as
  id-keyed maps in `records.yaml` and fixture `facts`. Move the `id` from
  each list entry to its map key. In each pool, move each member's
  `resourceId` to its key. Keep `windows` in their authored list order with
  an `id` in each entry. In each window, move each subquota's `id` to its
  key. Use `{}` or omit an empty `locations`, `pools`, or `exceptions`
  collection. A window with no subquotas omits `subquotas`. If a window
  reuses a subquota ID, give each subquota a distinct ID and keep its
  channel and units. Advance that window's revision before applying the
  records. Keep the existing revisions for windows with distinct subquota
  IDs. After conversion, run `schedulingctl check PROJECT` and
  `schedulingctl test PROJECT`. Apply the converted records against the active package with
  `schedulingctl records apply --runtime-config ABSOLUTE_RUNTIME_CONFIG PROJECT/records.yaml`.
  Use the same policy package digest during conversion.

  Before conversion

  ```yaml
  pools:
    - id: stations
      members:
        - resourceId: station-1
          available: true
  ```

  After conversion

  ```yaml
  pools:
    stations:
      members:
        station-1:
          available: true
  ```

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: Generated Scheduling clients use `holdId` and `appointmentId` in
  `path` arguments. Replace `hold_id` and `appointment_id` when calling the
  generated methods. Operation names and concrete HTTP URLs stay the same.

## 0.49.0 - 2026-12-01

- Signed reminders require HTTPS or loopback HTTP in either posture. The
  fallback and all purpose URLs share this policy. For plain HTTP, reminders
  and observers accept `127.0.0.0/8`, `::1`, IPv4-mapped forms of `127.0.0.0/8`
  and the exact name `localhost` in any case. `localhost.` and subdomains of
  `localhost` are refused.
- BREAKING: Reminder URLs must spell the exact fixed path. Migration: Replace
  dot segments or other parser-normalized spelling in fallback and purpose URLs
  with the final path before running `schedulingctl check`. For transport
  refusals, use the shared `platform.destination.*` code and pointer from the check.
- BREAKING: Remove the `/healthz` and `/readyz` probe routes and the corresponding
  `getLiveness` and `getReadiness` operations in the generated Scheduling TypeScript
  client. Both replacement probes accept unauthenticated requests. `/health`
  returns `{"status":"ok"}` and `/ready` returns JSON with `status`, `posture` and
  `developmentSettings`. Migration: Use `/health` and `getHealth` for liveness,
  and `/ready` and `getReady` for readiness. Accept JSON if your probe checks the body.
- Add `schedulingctl generate identity-facts --runtime-config FILE --output FILE [--issuer ISSUER_ID]` to write `PlatformIdentityFacts` for a selected issuer entry, requiring `--issuer` with `identity.facts.issuer-required` when multiple entries are declared and refusing unknown issuer ids or existing output files.
- BREAKING: Scheduling derives HTTP refusal status for authentication and admission checks from the shared `FailedCheck::class()` classification, so a verified token from an unlisted client (`token-client`), an identity-only or kind-conflicting token (`actor-kind`), or a partial or expired task grant (`task-grant-claims`, `task-grant-expired`) now answers HTTP 403 `profile.not-authorized` without a Bearer challenge instead of HTTP 401 `authentication.refused`; failed credentials remain 401, development assertions remain 401 `platform.task-grant.development-assertion`, key-source outages remain 503, and production bodies are unchanged. Migration: Update callers that matched HTTP 401 on admission refusals to treat HTTP 403 `profile.not-authorized` as an authorization refusal rather than retrying token sign-in.
- BREAKING: Scheduling's source-busy (`/v1/source-busy/preview`, `/v1/source-busy/apply`) and operational appointment (`/v1/operational/appointments`) routes replace the `profile` query parameter with optional `accessProfile` and choose the access profile by fit from the token's verified claims, breaking ties with an optional `default: true` profile or answering HTTP 400 `access-profile.ambiguous` naming the sorted admitting `accessProfiles`; the Rust, Node, Python, and generated TypeScript clients are updated accordingly. Migration: Pass `accessProfile` instead of `profile` when naming a profile explicitly, or omit it when one profile admits or a default is configured.
- Fix an application/database clock mismatch in `insert_outbox` and `outbox_depth` (`scheduling_outbox_oldest_pending_age_seconds`) that could delay immediately due confirmation, change, and cancellation intents or skew pending-age metrics when the host clock ran ahead.
- `scheduling` refuses repeated `--posture` flags, including flags on both sides of `serve`.
- BREAKING: Production rejects verified bearer tokens marked as development
  with 401 `platform.task-grant.development-assertion` and a Bearer challenge.
  Migration: Use production-issued tokens in production and declare development
  for local runs using development tokens.

- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- BREAKING: Rust client configurations take a peer policy in `SchedulingClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.
- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- BREAKING: Under `database.transport: loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works. Migration: Remove brackets from IP addresses in keyword `host` values, for example `host=::1`.

- Start a local development run from the starter with `rstack dev start`.

- BREAKING: `schedulingctl records apply` reports a swap the store refuses (`package-not-active`, `deployment-identity`, `not-activated`, `database-id-mismatch`, `combined-invariant`) as a domain refusal with exit 1 and its own code, as the other activation commands do. It was exit 3 `store-unavailable`. Migration: Scripts that retry on exit 3 no longer retry these refusals. Run the command the message names.

- Signed observers can use private-network HTTP in either posture when their
  destinations select `private-network-plaintext` and declare the permitted CIDRs.
  With resolved settings, `schedulingctl check` and startup use the same fixed-path
  and transport rules as activation, reporting a code and pointer for a refused URL,
  transport or private range. For example, they refuse `https://localhost.:9443/hooks`
  and subdomains of `localhost` with `config.invalid-value` at
  `/destinations/hooks/<id>/url`. A refusal the check already reports at that
  member keeps its Scheduling code.
- BREAKING: In the Rust API, `HookActivationError` gains `DestinationRefused`,
  and `HookActivationError::code` becomes non-const and returns `Option<&str>`.
  Migration: Update exhaustive matches and handle the optional code at runtime.
  Use `HookActivationError::pointer` to get the refused member's pointer.

- A `destinations.hooks` URL over HTTPS to a loopback address literal or the
  exact name `localhost`, such as `https://localhost:9443/hooks`, now
  activates and delivers. `localhost` must resolve exclusively to loopback
  addresses. Reminder destinations keep their usual verified HTTPS profile.
- BREAKING: Scheduling signs every reminder delivery with Standard Webhooks.
  The POST carries `accept`, `content-type`, `webhook-id`,
  `webhook-timestamp` and `webhook-signature`. `webhook-id` is the outbox id and
  stays the same on every retry. The timestamp is the Unix time at which
  Scheduling leases the attempt. The signature covers the id, the timestamp and
  the exact body bytes. A receiver checks a 300-second window in either
  direction. Hook deliveries use the same signature. Migration: Update reminder
  and observer receivers to verify Standard Webhooks over the exact request body.
- BREAKING: `destinations.reminders.hmacSha256KeyRef` is required, and
  `bearerTokenRef` is removed. `destinations.reminders.purposeUrls` is
  replaced by `destinations.reminders.purposes.<purpose>`, which takes its own
  `url` and `hmacSha256KeyRef` for `confirmation`, `change`, `cancellation` or
  `reminder`. A purpose URL keeps the fallback URL's scheme, host and port.
  Startup and `schedulingctl plan` refuse `bearerTokenRef` and `purposeUrls`
  with the replacement. Migration: Remove `bearerTokenRef`, set
  `hmacSha256KeyRef` on the fallback and move each `purposeUrls` entry into
  `purposes.<purpose>` with a `url` and its own `hmacSha256KeyRef`.
- Each key is 32 to 64 exact bytes. Startup and `schedulingctl plan` refuse
  unavailable keys, keys outside that size, keys starting with `whsec_` and
  duplicate key bytes across reminder and hook destinations. A duplicate-key
  refusal names both full paths. Refusals omit key bytes.
- To rotate, set `previousHmacSha256KeyRef` on the reminder destination, a
  purpose or a hook destination. Scheduling signs with both keys, current
  first. A previous key equal to the current key is refused.

- BREAKING: An undeclared posture is production. Runtime files with development settings are refused. Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs; rstack dev sets it for you.
- BREAKING: `schedulingctl check` and `schedulingctl test` refuse development-only runtime settings under production. Migration: Use `--posture development` or `REGISTRY_STACK_POSTURE=development` when checking or replaying fixtures for a development project.
- `schedulingctl plan` reports `platform.activation.posture-mismatch` at `/database` as its first diagnostic when the activation posture differs.
- BREAKING: Settings that previously depended on the listener now follow the posture. Migration: Use `tlsTermination: loopback-plaintext` for loopback placement and declare development explicitly when you need its settings.
- BREAKING: Issuer `allowInsecureHttp: true` requires development. Migration: Delete allowInsecureHttp where the issuer is on loopback: no setting is needed in any posture.
- BREAKING: Plaintext PostgreSQL on a private address requires development. The test-only plaintext diagnostic becomes `platform.database.test-only-plaintext`. Migration: Use database.transport: private-network-plaintext for a database container beside the product. Update scripts that match the old codes.
- BREAKING: Activation records the deployment posture. Existing rows read as production. Migration: Recreate development databases: a fresh apply is the way.
- BREAKING: Audit lines include the process posture. Migration: Audit readers with a closed line parser accept the posture member.
- BREAKING: Development responses carry `Registry-Posture: development`, and production peers refuse development responses. Migration: Point production runtimes at production peers.
- BREAKING: The runtime accepts tokens from an issuer set. `authentication.oidc` holds `issuers`, keyed by issuer id, and each entry carries `issuer`, `audience`, `allowedClients`, `jwksSource`, `allowInsecureHttp`, `scopeClaim`, `accessTokenType`, `actorKind`, `clientActorKinds` and `assertionIssuers`. `readsScope`, `explainScope`, `appointmentReadProfiles` and `busyImportProfiles` stay under `authentication.oidc`. A client belongs to one issuer, and two entries cannot name one issuer. Startup and `schedulingctl check` refuse the old members of `authentication.oidc` and name where each one moves. Migration: Move `issuer`, `audience`, `jwksSource`, `allowInsecureHttp`, `allowedClients`, `assertionIssuers` and `scopeClaim` under `authentication.oidc.issuers.<id>`.
- BREAKING: Scheduling refuses `allowedClients: unrestricted` in every entry, under `scheduling.runtime.allowed-clients-required`. Migration: List the clients each entry admits.
- BREAKING: An access token typed `JWT` is accepted only when the entry states `accessTokenType: JWT`, and an ID token stays refused in either setting. Migration: State `accessTokenType: JWT` for an issuer that does not type its access tokens `at+jwt`.
- BREAKING: A token that grants no scope, or only OpenID Connect scopes, is refused unless the issuer or client declares an actor kind. A booking agent that holds only a task grant is such a caller. Migration: Request a scope with the access token, such as `scheduling:commit`, or declare the client's kind with `clientActorKinds`, as `clientActorKinds: {<client>: agent}` for a Casework task agent, whose assertion claims that kind.
- A runtime declares the kind of a caller with `actorKind` for an issuer or `clientActorKinds` for named clients. A token without a kind claim is an unspecified caller, and the audit record names its kind as `unspecified`. A kind that is not `human`, `agent` or `service`, or that contradicts the declared kind, is refused.
- With more than one issuer entry, the audit record of a granted commitment names its principal by its verified issuer as well as its subject, so one subject from two issuers is two principals. Going from one issuer entry to more changes the principal pseudonym of audit records for task-grant callers, as rotating the audit hash key does. Going back to one entry restores the one-entry form.
- A caller that does not own a hold is refused as not authorized before anything about the hold's state, offering or window is read. Only the owner is told the hold has expired, been released or changed policy.
- With status authorities listed under `taskGrantStatus`, every issuer entry names the same audience, and startup and `schedulingctl check` refuse entries that differ under `platform.oidc.audiences-differ`.
- A development refusal body names the `failedCheck`. A production body is unchanged.
- `schedulingctl check --runtime-config` lists the production settings the runtime states explicitly as `explicitProductionSettings`, including when the check refuses the file.

- Add `schedulingctl provision`. From the two database URLs in the runtime file
  and an administrator URL (`--admin-url-file` or `--admin-url-env`, a role
  with `CREATEROLE` and `CREATEDB` on the same host and port), it creates the
  migration role and the runtime role with `LOGIN` and the database, closed
  to `PUBLIC`. Both roles get
  `CONNECT` on the database. The migration role gets `USAGE` and `CREATE` on
  the `public` schema, `CREATE` on it is taken from `PUBLIC`, and the runtime
  role gets `USAGE` on it. Running it again creates only what is missing and
  refuses a role that exists with a different password than its URL holds.
  `--print-sql` connects to nothing and prints a `psql` script that prompts for
  each password. `--format json` reports each statement and its outcome.
  The administrator connection uses verified TLS by default.
  `database.transport: loopback-plaintext` uses the runtime's loopback host
  rule in either posture. Execution refuses `private-network-plaintext`
  with `platform.provision.transport-unsupported`.
- Scheduling counts responses carrying a fresh authority refusal, by check, in
  `scheduling_request_refusals_total{check}` on the metrics listener,
  published at zero for every check. The rate-limited log includes
  `failed_check` and the request's trace ID. It uses `request refused`,
  with `task grant refused` for a development task grant status peer.
  These diagnostics replace the authentication refusal line that carried a `stage` field. The logging change
  leaves refusal statuses, headers and production bodies as they were. Replaying a stored receipt
  under the same idempotency key leaves refusal telemetry unchanged. A grant or access token that lapses while a
  commitment waits inside the capacity transaction counts under
  `task-grant-expired`, a hold or appointment that another caller or
  source manager holds counts under `ownership`, and an appointment that takes
  no attendance in its current state counts under `visibility`.
- A `request refused` line for a scope refusal names the scope claim the
  deployment configured, the scope the route needs, and the source-busy
  profile id when one applies. It never names a scope the token carries.
  Production answers are unchanged.
- BREAKING: A static key set that the shared key set rule refuses is refused at startup
  under `scheduling.runtime.unreadable-jwks-secret`, with the rule it broke,
  in place of `scheduling.runtime-dependency.unavailable`. The rule refuses a
  key set that is not JSON, is not a key set, is empty, holds a key that is
  not an object, a symmetric or unsupported key type, an OKP key or a key of
  the wrong shape, a private key member, a missing `kid`, or a repeated
  `kid`.
  Migration: Match `scheduling.runtime.unreadable-jwks-secret` for a refused static key set.
- BREAKING: A task grant with more than 900 seconds left on the offline path
  (`taskGrantStatus: unchecked-final-fifteen-minutes`) now answers 403
  `grant.lifetime-too-long` in place of `operation.not-authorized`, so the
  caller learns to present a grant that expires sooner. The status is
  unchanged. An expired grant, a missing grant, and a grant that does not cover
  the offering still answer `operation.not-authorized`, and a deployment that
  lists status authorities never answers the new code. The code is answered
  only where no existing hold or appointment is named, which is creating a
  hold and creating an appointment. Releasing or confirming a hold,
  rescheduling, recording attendance and cancelling answer
  `operation.not-authorized` for the same grant, as an unknown identifier does,
  so the answer does not say whether the identifier exists. Clients that
  branch on the code gain the new member in `SchedulingProblemCode`. A client
  from before this release reports the code as a protocol error with an
  unknown outcome. Migration: Upgrade clients before upgrading the server if
  grants can have more than 900 seconds left on the offline path.

## 0.47.0 - 2026-11-21

- BREAKING: `services`, `offerings`, `holidaySets`, `openings`, and `hooks` in
  `scheduling.yaml` are mappings from each item's id to the rest of its entry,
  as a pre-1.0 cleanup so an item has one name and a duplicate cannot be
  written. The old list shape is refused, and so is an `id` member inside an
  entry, with a message that names the mapping, and a repeated key is refused
  at the repeating key. The `locations`, `pools`, `windows`, and `exceptions`
  lists in `records.yaml` and the fixture files are unchanged. Migration: write
  `services: {registry-update: {label: Registry record update}}` in place of
  `services: [{id: registry-update, label: Registry record update}]`, and
  likewise for the other four. Items are held sorted by id. Check findings
  report the item's id in place of its position, for example
  `/offerings/registry-update-30/exactTime/durationMinutes`, and the
  `schedulingctl check` report lists ids in sorted order, so duplicate-label
  warnings now come in id order. The authoring schema
  states each mapping's entry count as `minProperties` and `maxProperties` in
  place of `minItems` and `maxItems`. The policy digest changes with the
  rewritten `scheduling.yaml`, so rebuild packages with
  `schedulingctl package`. This release does not read Scheduling state stored
  by an earlier release: a stored policy that holds one of these collections in
  the list form is refused with a message that says it was stored by an
  earlier release and names the member, for example `services[*].id`. Put
  Scheduling on a new database.

- Accept an optional `project.label` and `project.description` in the project
  block, as the shared project block does. They are display text for
  people and change no scheduling behavior. The policy digest covers the whole
  authored document, so a relabel changes it, and activation stores the
  relabelled policy.

- BREAKING: in the runtime configuration, `database.trustedRootCertificateRef`
  -> `database.caBundleRef`, as a pre-1.0 cleanup, to match the `caBundleRef`
  the other TLS blocks use. The old key is refused as an unknown key. The value
  is unchanged: a secret reference to the PEM CA bundle the connection trusts.

- Serve Prometheus metrics on an optional operator-private listener. Set
  `metricsListener.bind` in `runtime.yaml` to a loopback or private address,
  distinct from the serving listener. It is off by default, and the serving
  listener never answers `/metrics`. The series report outbox and observer-hook
  work by state, including `dead-lettered`, how far the oldest pending item is
  past its due time, the last success of the hold-expiry and retention workers,
  and requests by route and status class. A failed sample is logged and counted
  in `scheduling_metrics_sample_failures_total` and its gauges are left out,
  never reported as zero.
- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.
- Every database-sampled gauge is read under one 5 second scrape deadline,
  with a server-side statement timeout set to the time left, so the server
  cancels a slow read. Failed reads are logged by error class.

- BREAKING: `schedulingctl api --client` is removed. Pass `--url URL --header @FILE`
  with a bearer header file, or use a saved `--connection`.
- BREAKING: Appointment detail (`GET /v1/appointments/{id}`) rests on how the
  caller was admitted. A token that holds the reads scope reads the appointments
  it owns, as before. A token that holds no reads scope and is admitted only
  through an `appointment.read` task grant is held to that grant (service,
  location, current status), even for an appointment its own subject booked.
  Migration: a client that read its own bookings with a grant-only token must
  also carry the reads scope.

## 0.46.0 - 2026-11-08

- A holiday set's `label` is optional, as in the Casework holiday-set file; the id names a set that writes none.

- BREAKING: This release does not read state stored by 0.45.0 or earlier. A stored policy that still holds `holidaySets[*].because` is refused with a message that says it was stored by an earlier release and names the member. Put Scheduling on a new database.

- BREAKING: A holiday set's `because` is renamed `label`, so a holiday set has the
  same `{id, revision, label, dates}` shape as the Casework holiday-set file. The
  schema definition `HolidaySetPolicy` is now `HolidaySet`. Migration: under
  `holidaySets`, write `label: TEXT` where an entry wrote `because: TEXT`; the old
  key is refused with `config.removed-key` naming `label`. `because` is unchanged
  on every other Scheduling item.

- Adopt the shared platform implementations for the access-token algorithm
  roster (still exactly RS256 and ES256, now a named constant with a test that
  pins it) and framework-rejection normalization (400, 413, 415 and 422 answer
  the same `request.*` problem codes, with a test for an oversized body). No
  wire change.

## 0.45.0 - 2026-11-03

- BREAKING: `schedulingctl` adopts the shared report envelope. `status` `passed`
  and `failed` become `complete` and `domain-refusal`. Machine-readable reports
  open with `ok`, `command`, `status`, `apiVersion` and `kind`, command members
  are flat, and every report carries the binary's displayed `version` and a
  `diagnostics` array. `status` is `complete`, `domain-refusal`, `usage-error`
  or `operational-failure`, matching exit codes 0 through 3. Command-specific
  results such as `declined` or `ready` move to `outcome`. An internal failure
  is reported as `schedulingctl.internal-error` and exits 3.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.

## 0.44.0 - 2026-10-27

- `schedulingctl check` reads an optional project `check-acceptances.yaml`,
  keeps exactly matched warnings visible with their reasons, and excludes only
  those accepted warnings from `--deny-warnings`.
- Split-mode refusals for a runtime role that owns Scheduling objects name an
  exact `ALTER ... OWNER TO` statement for each Scheduling schema object, then
  `schedulingctl apply`, in place of `REASSIGN OWNED BY`, which also moves the
  role's objects outside the Scheduling schema.
- Startup reports an unreadable activation ledger before attempting schema
  reads, matching plan/status when the runtime role lost schema usage or ledger
  read access.
- The runtime dependency gate covers Discovery and Render while preserving
  public clients, shared protocols and development tooling. Transitive dev-only
  dependencies of linked crates do not become runtime dependencies.

- BREAKING: Scheduling installs its schema, with the hook delivery tables, as
  a new baseline numbered version 200, and later migrations take 201, 202,
  and onward. A database whose ledger holds any version below 200, including
  the version 100 that v0.42.0 and v0.43.0 recorded, is refused by name as a
  pre-1.0 schema at `schedulingctl plan`, `apply`, and startup. Recovery:
  keep the old database with the release that wrote it, create a fresh
  database, and apply the package. Holds, appointments, and queued intents in
  the old database are not carried forward.

- `scheduling_outbox` and the hook delivery state refuse a `leased` row
  without a `lease_expires_at`, through the corrected shared dispatch job and
  delivery state shapes. Apply this release to a fresh database.

- BREAKING: confirmation, change, cancellation, and reminder delivery runs on
  the shared dispatch core. `scheduling_outbox` takes the dispatch job table
  shape: the attempt count is `attempt`, a lease carries `lease_token`, and an
  intent that stops without delivery ends `dead-lettered` with a
  `last_failure_class` instead of `local` or `failed`. A cancellation or
  reschedule cancels the obsolete reminder in its own transaction, ending it
  `cancelled` instead of `suppressed`; a reminder a dispatcher already holds
  is read under its lease just before its send and set aside as `superseded`
  without one. Delivered, cancelled, and superseded intents age out on the
  receipt retention cutoff. A lapsed lease counts as a failed attempt and
  waits the next back-off. `schedulingctl intents` reports the same `local`
  and `failed` delivery states as before. Apply this release to a fresh
  database.
- `destinations.hooks` entries are the shared `UrlHookDestinationConfig`
  block from `registry-platform-config`, activated by
  `registry-platform-hooks`. The keys, bounds, defaults, refusals, and the
  recorded binding digest are unchanged; the runtime schema names the
  definition `UrlHookDestinationConfig` instead of `HookDestinationConfig`.
- BREAKING: the hook delivery worker checks its identity against the
  activation record instead of the `scheduling_meta` row. Every claim,
  finalization, and replay transaction now requires the active activation in
  `scheduling_activations` to name the database and package the worker was
  started with; a worker left running after a later activation stops
  delivering instead of serving the superseded package. Migration: none for a
  deployment activated with `schedulingctl apply`, which records the
  activation the runtime starts from; restart the runtime after each apply, as
  before.
- The URL hook destination, signing, pooled connection, audit mapping, and
  retry schedule come from `registry-platform-hooks`, and the runtime
  re-checks every hook declaration against the url-only hook capability set,
  refusing anything else with `hook.capability.unsupported`. The policy shape,
  the `destinations.hooks` keys, the audit schema and the
  `scheduling.hook-delivery` event, the envelope, and the delivery refusals
  are unchanged.

- The version 200 baseline includes operational reads, resource
  availability, booking parties, source managers, atomic allocations, source
  busy facts, window resource reservations, attendance, and the retained
  source busy outcome. A database an unreleased build created at version 200
  has an earlier shape of this baseline, which changed in place, and is not
  refused by name: create a fresh database and apply the package.
- Reserve named resources for caller-selected intervals. An exact-time offering
  can opt into `partyCounts: optional`, so a room or equipment booking omits
  `party`, and availability and explain reads accept a hard `durationMinutes`
  (up to seven days) and `resource` selection that never silently substitutes
  another member. Omitting them keeps default-duration, fungible allocation.
  `schedulingctl init PROJECT --template resource-reservations` writes the
  matching starter, whose fixtures replay offline.
- Admit a composed bundle atomically. An exact-time admission accepts
  `resourceUnits` and up to 15 `additionalAllocations` (offering, optional
  resource, physical units); the response returns the `allocations`,
  confirmation preserves them, and rescheduling replaces the bundle in one
  capacity transaction. `POST /v1/availability/preview` returns
  `capacityAvailable` for the bundle without reserving it.
- Pool members accept dated `availability` `openings` and `closures`. A
  recorded absence blocks new admissions, rescheduling into it, and
  confirmation of an affected hold, and leaves existing bookings in place.
  `records apply --format json` reports `resourceImpacts`, the first 256
  affected allocations with the exact total. A records swap that removes or
  reduces physical supply is applied as sent; existing allocations survive,
  and new allocations and hold confirmations recheck actual supply.
- An arrival offering may omit `arrival.window`. It then serves every
  records-published window whose `offering` names it, and a hold, appointment,
  availability, or explain request picks the window by its `start`; a start
  that matches none of them is refused with `schedule.unpublished`. Records
  refuse two windows of one offering at the same start. A reschedule may move
  a booking to another window of the same offering, locking both windows in
  window id order. The offering catalogue carries `windows`, every window the
  offering serves in start order, when it names no window. An offering that
  names its window behaves as before.
- A records window accepts an optional `resources` list (requirement, offering,
  optional resource, units). Each requirement names an exact-time offering at
  the window's location with `partyCounts: optional` that sells the window's
  whole span; `records apply` and a policy publication both refuse a
  requirement the deployed policy cannot reserve that way with
  `mismatched-reference`, and a resource that is not a member of that
  offering's pool is refused with `unknown-resource`. The window
  reserves those resources once, through a parent claim in the allocation
  ledger, while its bookings carry only units. The reservation conflicts with
  exact-time bookings and other windows that need the same resource,
  `records apply` refuses it when the resource is unavailable, busy, or not
  freshly covered by a configured busy source, and it appears once in
  `resourceImpacts` and source busy impacts. A window whose record is
  unchanged keeps its reservation across later records applies and policy
  publications.
- Add operational appointment reads. `authentication.oidc.appointmentReadProfiles`
  defines separately scoped roles with explicit service, location, and resource
  permissions and an opt-in projection, and `GET /v1/operational/appointments`
  returns a bounded work list without owner, manager, name, or contact data.
- Add source busy import. `authentication.oidc.busyImportProfiles` binds a
  `sourceId`, write scope, and resource set;
  `POST /v1/source-busy/preview` and `POST /v1/source-busy/apply` reconcile a
  bounded snapshot with an exact `expectedRevision`. An unavailable or expired
  feed blocks new allocations for its resources and never alters existing
  appointments. The Rust client gains `preview_source_busy` and
  `apply_source_busy`.
- Add source-managed assisted booking. An admission can select
  `manager: schedulingManager`, a fixed value from the source grant's signed
  identity, authorized by the `hold.create-for` and `appointment.create-for`
  task actions with fresh online grant status. `appointment.read` lets that
  manager, or a current grant for the appointment's service and location, read
  one appointment's detail by id; it grants no list or history access.
- Add attendance observations. `PUT /v1/appointments/{appointment_id}/attendance`
  records `arrived`, `completed`, or `no-show` under the `attendance.record`
  task action, with revisioned corrections, and emits the
  `appointment.attendance-observed` event as a fourth appointment trigger.
  Recording attendance does not confirm, cancel, move, or release capacity.
- Reminder and appointment events can be signed with
  `destinations.reminders.hmacSha256KeyRef` (a key of at least 32 bytes),
  using the shared CloudEvents delivery headers and HMAC-SHA-256 signature.
  An optional closed `purposeUrls` block selects separate `confirmation`,
  `change`, `cancellation`, and `reminder` endpoints on the fallback `url`'s
  origin. Destinations without the key keep their unsigned behavior.
- Add maintained recipes under `products/scheduling/integrations`:
  `calendar-busy` (calendar snapshot to source busy intervals),
  `calendar-export` (on-demand iCalendar snapshot of appointments with a
  minimal default projection, run through the `calendar-export` example of
  `registry-scheduling-client`), `finite-series` (bounded weekly reservation
  series), and `operational-reporting` (JSON or CSV export of the operational
  appointment list, from which downstream tools build work lists and counts).

## 0.43.0 - 2026-10-21

- BREAKING: authored display fields reject prohibited Unicode controls, and
  checked project, runtime, fixture, and records definition namespaces reject
  identifiers differing only by `-` versus `_`. Equivalent peer labels produce
  warnings. Run the applicable checks before upgrading; see
  [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).

## 0.42.0 - 2026-10-20

- Apply this release to a fresh database. Scheduling now installs its complete
  schema as one baseline numbered version 100, above every version a pre-1.0
  release applied, and later migrations take 101, 102, and onward. A database
  whose ledger holds any version below 100 is refused by name as a pre-1.0
  schema at `plan`, `apply`, and startup, with fresh-install recovery
  guidance. A pre-1.0 binary pointed at a database this release installed
  sees version 100 and refuses it as newer than that release knows.
- Prune every delivered outbox intent (confirmation, change, cancellation,
  reminder) and terminal observer delivery metadata in bounded batches using `retention.receiptRetentionDays`. Preserve active and
  uncertain work, dead letters through payload expiry, shared-event siblings,
  audit evidence, and spent idempotency keys. Dead-letter metadata ages from the
  original `dead_lettered_at`, not from later payload expiry. Completed expiry
  and erased payload bytes remain prerequisites; an already old dead letter can
  be removed as soon as expiry completes instead of waiting another metadata
  window.

- Raw claim owners expire after `retention.claimOwnerRetentionDays` (default 7,
  range 1 through 365) following an appointment's end or cancellation, or a
  hold's expiry, release, or consumption. This default is a placeholder.
  The sweep keeps an inert digest and the claim, history, and audit, but the
  former owner can no longer list, read, act on, observe, or replay a receipt
  containing the claim.

- BREAKING: a `taskGrantStatus` entry names its status resource
  `statusResource` (was `caseworkResource`), since any task authority, not
  only Casework, can answer grant status. The old key is refused with
  `config.removed-key` naming `statusResource`. Migration: rename the key;
  the value stays as it is.

- BREAKING: `retention.attemptReceiptRetentionDays` is renamed
  `retention.receiptRetentionDays`, the name BReg and Messaging use for the
  same window, and its maximum is 365 days (was 65535). The old key is
  refused with `config.removed-key` naming the new one. Migration: rename the
  key and keep a value of at most 365.

- BREAKING: reminder events are delivered as the shared hook envelope that
  appointment observers receive, so a receiver parses one envelope. The body
  drops `specversion`; `source` is `urn:registrystack:scheduling:<id>`;
  `time` is UTC at millisecond precision; it adds `subject` (the appointment's
  record reference and revision), a per-purpose `dataschema`, and a root
  `causation`. The request `content-type` is `application/json` (was
  `application/cloudevents+json`). Migration: parse reminder bodies as the
  hook envelope the Events and observers section of the README describes.

- BREAKING: `authentication.oidc.scopeClaim` defaults to `scope` (was
  `registry_scopes`), `readsScope` to `scheduling:read` (was
  `scheduling-read`), the values every maintained example sets, and
  `explainScope` to `scheduling:explain` (was `scheduling-explain`), so both
  scope defaults take the colon form. A read or explain refusal for a missing
  scope logs the claim and scope it expected. Migration: a deployment whose
  issuer emits `registry_scopes`, the `scheduling-read` scope, or the
  `scheduling-explain` scope sets `scopeClaim`, `readsScope`, or
  `explainScope` explicitly.

- Appointment observers read their allowed projection fields from the
  policy model instead of a second copy in the runtime.

- The token issuer and a JWKS URI declared in `authentication.oidc.jwksSource`
  may resolve to a private or loopback address. A discovery `jwks_uri` on
  another origin than the issuer stays under the public-network policy: it
  must use HTTPS and is refused when it resolves to a private or loopback
  address. `authentication.oidc.allowInsecureHttp: true` permits plain HTTP
  beyond loopback to the issuer and a declared JWKS URI, never to a
  cross-origin discovered one.

## 0.41.0 - 2026-10-13

- BREAKING: the published `registry-stack-client` Python package, which carries
  the Registry Scheduling client, requires Python 3.11 or later: its
  `Requires-Python` is `>=3.11` (was `>=3.10`), and its wheels are built
  against the Python 3.11 stable ABI and named `cp311-abi3` (was `cp310-abi3`).
  Python 3.10 is no longer supported. Migration: run Python 3.11 or later.

- BREAKING: the published `@registrystack/client` Node.js package, which
  carries the Registry Scheduling client, requires Node.js 24.11.0 or later:
  its `engines.node` is `>=24.11.0` (was `>=22.12.0`). Node.js 22 is no longer
  supported. Migration: run Node.js 24.11.0 or later.
- BREAKING: three refusals that named input only releases before v0.40.0
  wrote or accepted are removed. v0.40.0 refused each of them too, so nothing
  v0.40.0 wrote or accepted changes, and each input is still refused, without
  a name of its own:
  - `scheduling migrate` is no longer a command. It was hidden and only
    exited 2 naming `schedulingctl plan` then `schedulingctl apply`. It now
    fails as any unknown command does, with the usage error `unrecognized
    subcommand 'migrate'` and exit 2. Migration: activate with `schedulingctl
    plan --runtime-config FILE` then `schedulingctl apply --runtime-config
    FILE`, and start the runtime with `scheduling serve`.
  - `scheduling.package.retired-manifest` is removed. A `package.root` that
    holds `scheduling.package.json` is refused at startup like any other
    file `SHA256SUMS` does not list, as `scheduling.package.invalid` at
    `/package/root` naming the extra file, or as
    `scheduling.package.unexpected-contents` when `SHA256SUMS` lists it. A
    `package.expectedDigest` that pins another digest is checked before the
    contents and is reported first, as `scheduling.package.digest-mismatch`.
    Migration: rebuild the package with `schedulingctl package`.
  - `schedulingctl.activation.earlier-release` is removed. `schedulingctl
    plan`, `apply`, and `records apply` do not read a retained policy whose
    identity sits under `scheduling` where `project` is required, and now
    fail on it as on any database that is not in the state the release
    expects: `schedulingctl.store-unavailable`, exit 3. Migration: start from
    a new database, then run `schedulingctl apply --runtime-config FILE` and
    `schedulingctl records apply --runtime-config FILE RECORDS`.

  The `registry-scheduling` crate loses `RuntimeError::RemovedCommand`,
  `RuntimeError::exit_code`, `runtime::removed_command_refusal`,
  `RuntimeConfigError::RetiredPackageManifest`,
  `config::RETIRED_PACKAGE_MANIFEST_FILE`, and `StoreError::EarlierRelease`.
  `schedulingctl plan` runs its read-only publication check only when no
  schema version is pending; a database v0.40.0 activated has none.
- The runtime file must state a top-level `taskGrantStatus`, which decides
  how Scheduling learns whether a task grant is still current. A list of one
  to 32 Casework task authorities, each named by the exact `sourceIssuer` its
  grants carry, makes every capacity commitment and idempotent replay first
  obtain a fresh exact status answer from the grant's authority, with no
  fallback: an inactive, mismatched, unlisted, or incompletely bound grant
  answers `operation.not-authorized` (403), even with less than fifteen
  minutes left, and an authority or credential outage answers
  `service.unavailable`. The whole check is bounded at ten seconds and ends
  before the capacity transaction opens. `statusScope` and `statusPath` are
  optional and default to Casework's `casework:grants:status` scope and
  `/v1/task-grants/{grantId}/status` route. The keyword
  `unchecked-final-fifteen-minutes` instead accepts only a grant with at most
  900 seconds left at request entry and performs no revocation check; a grant
  with more answers `operation.not-authorized` (403) and is audited as
  refused. An empty list is refused, naming both choices. See
  `products/scheduling/RUNTIME-CONFIG.md`.
- BREAKING: a runtime file without `taskGrantStatus` is refused at startup
  with `scheduling.runtime.missing-task-grant-status`. v0.40.0 had no such
  member and accepted every unexpired task grant. A Casework immediate grant
  never lasts longer than fifteen minutes. The offline path checks remaining
  lifetime alone, so it also admits the final 900 seconds of a deferred grant
  without checking revocation. After it acquires
  its locks, the capacity transaction rechecks the execution token's expiry
  as well as the grant's, on either path. Migration: list the task
  authorities under `taskGrantStatus`, or write
  `taskGrantStatus: unchecked-final-fifteen-minutes`, which accepts only a
  grant with at most 900 seconds left at request entry and performs no
  revocation check.
- `POST /v1/appointments/receipt` returns the retained original success
  receipt for the caller's verified issuer and subject, the original
  `Idempotency-Key`, and the original request body, under ordinary read
  authentication. It never creates, replays, or claims capacity, and it can
  observe work after the task grant has ended. A missing, expired, changed,
  or refused receipt answers `receipt.unresolved` (409), which is not
  evidence that no effect occurred. The Rust (`appointment_receipt`),
  Node.js (`appointmentReceipt`), and Python (`appointment_receipt`) clients
  carry the route.
- BREAKING (Rust API): `registry_scheduling_core::ProblemCode`, which
  `registry-scheduling-client` errors carry, gains `ReceiptUnresolved`. The
  enum is not `#[non_exhaustive]`, so an exhaustive `match` on it no longer
  compiles. Only Rust code that matches on the enum is affected. Migration:
  add a `ReceiptUnresolved` arm or a wildcard arm.

## v0.40.0 - 2026-10-11

v0.40.0 does not upgrade v0.39.0 state in place; apply to a new database.
Fresh installation creates the current schema directly, without conversion
or discard of earlier rows.

- BREAKING: `schedulingctl records apply` and `intents` take their
  runtime file as `--runtime-config FILE` instead of a positional argument.
  Add the flag before the runtime path in scripts; the positional form is
  refused.

- BREAKING: the Node.js and Python clients write five error words in
  kebab-case (CFG-NAME-2): kind `invalid-request` (was `invalid_request`);
  the protocol failures `header-bounds`, `trace-context`, and `media-type`
  (were `header_bounds`, `trace_context`, `media_type`); and the transport
  kind `response-too-large` (was `response_too_large`). Migration: change
  what a consumer of a client error compares. No file an adopter writes
  changes.
- BREAKING: `schedulingctl test` writes `proofBoundary: offline-synthetic`
  (was `offline_synthetic`) in its JSON report and its human output
  (CFG-NAME-2), the spelling `caseworkctl test` writes. Migration: a script
  that compares the value reads the new spelling. No file an adopter writes
  changes.
- BREAKING: `authentication.oidc.allowedClients` in the runtime file is
  required (CFG-EMPTY-2) and is a list of at least one client, none repeated
  (CFG-ID-6). On development loopback an omitted member or `[]` admitted
  every client; both are now refused in every mode when the file is read, as
  `config.missing-key` at `/authentication/oidc` and `config.invalid-value`
  at `/authentication/oidc/allowedClients`, and a repeated client is refused
  as `config.duplicate-item` at the repeated item.
  `scheduling.runtime.allowed-clients-required` now answers the shared
  keyword `unrestricted`, which Scheduling accepts in no mode. The maintained
  examples write `allowedClients: [scheduling-booking-agent]`. Migration:
  list the clients that call the deployment, and write a repeated client
  once. See [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md).
- BREAKING: `authentication.oidc.assertionIssuers` in the runtime file
  refuses a client written with an empty issuer list (CFG-EMPTY-2), as
  `config.invalid-value` at `/authentication/oidc/assertionIssuers/<client>`;
  the runtime schema declares `minItems: 1` on the list. Migration: remove
  the client from `assertionIssuers`, or list its issuers. A client that is
  not listed may exchange from no authority, which is what the empty list
  meant.
- BREAKING: the hook delivery words Scheduling shares with the hook delivery
  crate are written and stored in kebab-case. In a `scheduling.hook-delivery`
  audit record, the `outcome` words `http_non_success`, `destination_timeout`,
  `destination_policy_refused`, `destination_binding_refused`,
  `handler_binding_refused`, `handler_deadline`, `handler_resource`,
  `handler_execution`, `handler_source`, `handler_unavailable`,
  `payload_refused`, and `worker_interrupted`, and the `disposition` words
  `retry_pending`, `dead_lettered`, and `replay_pending`, are now spelled with
  hyphens; records already written keep their spelling. A captured delivery
  stores the authentication profile `hmac-sha256-v1` and the delivery mode
  `after-commit`, where it stored `hmac_sha256_v1` and `after_commit`; an
  exhausted delivery is `dead-lettered`, and each stored dead-letter reason
  replaces its underscores with hyphens. No schema version rewrites a stored
  word: v0.40.0 does not upgrade v0.39.0 state in place; apply to a new
  database.
  The tables are in [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md), under
  "Protocol words".
- BREAKING: `schedulingctl` reports write their own words in kebab-case. A
  diagnostic's `artifact` is `scheduling-project`, `runtime-configuration`,
  or `command-arguments`, where it was `scheduling_project`,
  `runtime_configuration`, or `command_arguments`; `database`, `audit`, and
  `filesystem` are unchanged. The `proofBoundary` of `schedulingctl test` is
  `offline-synthetic`, where it was `offline_synthetic`, in the JSON report
  and in the text line. Migration: a script that compares one of these
  values compares the new spelling.
- BREAKING: the hook delivery audit words Scheduling defines are written in
  kebab-case. In a `scheduling.hook-delivery` record, the `outcome` words
  `attempt_started`, `destination_resolution_refused`,
  `destination_transport_unavailable`, `payload_expired`, `replay_requested`,
  `replay_committed`, `replay_refused`, `replay_unfinished`,
  `discard_requested`, `discard_committed`, `discard_refused`, and
  `discard_unfinished`, and the `disposition` word `discard_pending`, are now
  spelled with hyphens (`attempt-started`, `discard-pending`). The proposal
  refusal code retained with a delivery is
  `scheduling.hook.proposal-unsupported`, where it was
  `scheduling.hook.proposal_unsupported`. Records and rows already written
  keep their spelling. The old to new table is in
  [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md), under "Protocol words".
- `schedulingctl check --runtime-config` is package-free by design (the
  runtime file is checked against the project, as the other products' offline
  checks are); its help and `RUNTIME-CONFIG.md` now say that `package.root` is
  not read and that `scheduling serve` verifies the package at startup.
- A refused `schedulingctl check` opens with
  `schedulingctl check refused the input.` and closes with the summary line,
  as the other check commands print it.
- BREAKING: `authentication.oidc.allowedClients` is required in every file. An
  omitted member and `[]` are refused with
  `scheduling.runtime.allowed-clients-required`, development loopback
  included; before, only `operator-controlled-upstream` refused them. The
  generated runtime schema requires the member with at least one item.
  Migration: list the clients the deployment admits.
- BREAKING: a repeated `id` in a project, records, or fixture-facts list is
  refused with `config.duplicate-id` at the second item's `id`, where the
  finding was `scheduling.project.duplicate-identifier`,
  `scheduling.records.duplicate-identifier`, or
  `scheduling.fixture.duplicate-identifier`. Migration steps are in
  [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md).
- BREAKING: `authentication.oidc.jwksSource` in `runtime.yaml` is tagged by
  `type`, where it was tagged by `kind`: `jwksSource: {kind: static, ...}`
  becomes `jwksSource: {type: static, ...}`. The values `discovery`, `uri`,
  and `static` are unchanged. `kind` is refused as `config.removed-key` at
  `/authentication/oidc/jwksSource/kind`, naming `type`. Migration: rename the
  key and keep its value; the step is in
  [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md) under "Stable move".
- BREAKING: `authentication.oidc.assertionIssuers: {}` is refused: delete the
  member to apply no assertion-issuer rule. The generated runtime schema types
  the client keys as `ExternalId` and requires at least one client.
- BREAKING: the authored files follow the Registry Stack configuration
  conventions and are read by the shared configuration reader, which reports
  every problem at its line and column with a JSON Pointer and a next step.
  `scheduling.yaml` is `kind: SchedulingProject` at
  `id.registrystack.org/formats/scheduling/project/v1alpha1`, names itself
  under `project` with a text `version`, and requires `channels`;
  `maxRecipients`, `minutesBefore`, and `maxPerCaller` are `maximumRecipients`,
  `offsetMinutes`, and `maximumPerCaller`. `records.yaml` carries a
  `SchedulingRecords` envelope, fixtures move to
  `id.registrystack.org/formats/scheduling/fixture/v1alpha1`, a units policy
  and a fixture expectation are tagged by `type` with kebab-case values, and
  an empty restricting list is refused. Each old spelling is refused with
  its replacement. The HTTP contract and the clients are unchanged.
  Migration steps are in [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md).
- BREAKING: the runtime file's `apiVersion` is
  `id.registrystack.org/formats/scheduling/runtime/v1alpha1`, the retention
  periods are `attemptReceiptRetentionDays` and `hookPayloadRetentionDays`,
  and `audit.retainDays` is `audit.retentionDays`. `scheduling serve` and
  `schedulingctl` report every rule the file breaks at its line and column
  with its own `scheduling.runtime.<condition>` or shared `config.*` code,
  where `schedulingctl` reported `schedulingctl.runtime-configuration.invalid`
  at `runtime.yaml`. `RuntimeConfigError::path` is replaced by
  `RuntimeConfigError::pointer` and `RuntimeConfigError::code`. Migration
  steps and the old-to-new code table are in
  [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md).
- BREAKING: `schedulingctl check` exits 1 on any finding, reports
  `diagnostics` and `filesChecked` in place of `findings`, takes
  `--deny-warnings` in place of `--deny-findings`, and checks a runtime file
  offline with `--runtime-config FILE` and `--environment`. Every JSON
  report names its format as `SchedulingCtlReport` at
  `id.registrystack.org/formats/scheduling/ctl-report/v1alpha1`, and `test`
  with no fixture exits 1. A database an earlier release wrote is not read:
  `plan`, `apply`, and `records apply` refuse it with
  `schedulingctl.activation.earlier-release`, and this release makes no
  promise to upgrade a database v0.39.0 wrote, because the product has no
  production deployment yet. Start from a new database. Migration steps are in
  [`release/notes/config-conventions/scheduling.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/scheduling.md).
- A hold or an appointment is owned by the verified token issuer and subject
  that booked it, stored on the claim, rather than by the audit-keyed
  pseudonym of that pair. Listing by external reference, reading,
  rescheduling, cancelling, releasing a hold, and the per-caller hold ceiling
  all decide on the stored pair, so rotating `audit.hashKeyRef` no longer
  detaches any claim from its owner. History and audit still carry the
  pseudonym. Migration 12 adds the owner; a hold or appointment written before
  it recorded only the pseudonym, keeps its capacity and history, and is
  owned by no caller, so its booker can no longer list, read, confirm,
  reschedule, cancel, or release it. Run `schedulingctl plan` and
  `schedulingctl apply` with this release before starting the runtime.
- The retention sweep that erases an idempotency receipt also clears the
  attempt's raw token issuer, subject, and key. The attempt is identified by a
  SHA-256 digest of those three and the command and is never deleted, so the
  key stays spent for that caller: an exact retry still answers
  `idempotency.expired`, a changed one `idempotency.key-reused`, and another
  caller's identical key is fresh. Migration 11 re-keys every existing attempt
  and clears the raw values from receipts already erased; run
  `schedulingctl plan` and `schedulingctl apply` with this release before
  starting the runtime.
- The Rust client resends a keyed command (hold create, appointment create,
  reschedule, cancel) whose outcome is unknown, identically and under the same
  idempotency key: after a timeout or broken exchange once the request was
  sent, or after a 5xx answer. It resends at most twice by default,
  `with_max_mutation_retries(0)` turns the resend off, and reads and the
  unkeyed hold release are never resent. `is_outcome_unknown()` reports an
  error after which the command may have taken effect; the Node.js
  `outcomeUnknown` and Python `outcome_unknown` fields carry the same answer.
- Scheduling joins the unified clients beginning with v0.40.0: the
  `scheduling` namespace of `@registrystack/client` and the
  `registry_client.scheduling` module of `registry-stack-client`.
- The `idempotency.expired` detail now names the recovery for each command:
  for an appointment command, read the appointment by its external reference
  or its identifier before choosing a new key; a hold cannot be read and
  expires on its own, so start a new request. The OpenAPI document and the
  published problem table carry the new text.
- The runtime configuration schema publishes the hook destination bounds
  startup enforces: `destinations.hooks` holds at most 128 bindings whose ids
  follow the logical destination id grammar, `attemptTimeoutMilliseconds` is
  from 100 through 10000, and `maximumAttempts` from 1 through 20, where the
  schema accepted any map, any timeout, and 0 through 255 attempts.
  Configuration that started before is unaffected, since startup already
  refused values outside them.
- The runtime configuration schema publishes the retention bounds startup
  enforces: `retention.attemptReceiptDays` is at least 1, and
  `retention.hookPayloadDays` is from 1 through 30. Configuration that started
  before is unaffected, since startup already refused values outside them.
- Document the read that observes an outcome after its task grant expired: an
  expired grant refuses its whole token on every `/v1` route, so the caller
  reads with a token for the same issuer and subject that carries the read
  scope and no grant, listing by external reference or reading by identifier.
- The Node.js client reports a rejected constructor setting (an unsafe
  integer, an undefined member, or a value of the wrong type) as kind
  `configuration`, where it reported `invalid_request`. Code that branches on
  `kind` sees the change.

## v0.39.0 - 2026-10-06

- BREAKING: before 1.0, a release reads only the state its immediate
  predecessor wrote. This release reads state written by v0.38.0 and nothing
  older. If you run an older release, upgrade one release at a time and finish
  each release's upgrade steps before starting the next. The entries below
  remove what served only releases before v0.38.0.
  - Building the Registry Scheduling release image fails when no
    `schedulingctl` is staged beside the runtime.

## v0.38.0 - 2026-10-01

- BREAKING: package activation (`schedulingctl plan`, `apply`, and `status`) and
  `scheduling serve` startup refuse a PostgreSQL server older than 17 with an
  upgrade instruction, before any migration or activation write. Operators
  on PostgreSQL 16 or older must upgrade the database server before
  upgrading Scheduling.
- BREAKING: publish the `v1alpha2` HTTP contract with typed opaque
  `externalReferences` on hold and appointment
  documents and to hold or direct-booking admissions. Hold confirmation,
  reschedule, cancellation, reads, and idempotent replays retain the reference
  set. Add the owner-scoped `GET /v1/appointments` filter over one exact
  product, record type, and record identifier tuple, with bounded paging whose
  cursor is bound to both the caller and filter.
- Migration 10 stores external references. The runtime refuses to start
  until `schedulingctl plan` and `apply` run it, and existing holds and
  appointments receive an empty reference set.

- Add a standalone Linux amd64 runtime binary from v0.38.0, alongside the
  existing Docker image and operator binary.
- Share activation ledger and runtime privilege checks with Casework and
  Messaging. Activation now detects the loss of any required table DML
  privilege, including when other required privileges remain granted (#1731).

## v0.37.0 - 2026-09-29

- Read each request's `now`, and the hold-expiry, retention, and reminder
  dispatch passes' `now`, from the same clock the capacity transaction
  re-checks grants against. Production still reads the system clock, so
  deployments see no change.
- Start a hold's time to live when its capacity transaction decides, after
  the supply and per-caller locks, instead of when the request arrived. A
  hold created under lock contention now carries the whole configured
  `holdPolicy.ttlMinutes` in its `expiresAt`, its stored expiry, and its
  `held` history event, and the task grant is re-checked at that same
  instant.
- Answer availability for an offering whose `horizonDays` reaches past the
  last representable instant instead of panicking the request: such a horizon
  bounds nothing. A caller-supplied availability or explain `start` at the
  edge of the calendar is answered the same way.

## v0.36.0 - 2026-09-29

- Write operational logs to standard error instead of standard output, so a
  `stdout` audit destination carries audit entries alone. A collector that read
  `scheduling` logs from standard output reads standard error instead.
- Log at `info` when `RUST_LOG` is unset or invalid. The runtime previously
  logged errors only by default, so a deployment without `RUST_LOG` lost every
  info and warn record.
- BREAKING: activate a package with `schedulingctl plan`, `schedulingctl
  apply`, and `schedulingctl status`, recorded in a database activation
  ledger, instead of `scheduling migrate` and a startup that adopts the
  database and publishes the policy.
  - `identity.databaseId` is required in `runtime.yaml`: an operator-chosen
    logical id for the database, recorded by the first apply. An apply,
    `records apply`, or startup under another id is refused, naming only the
    key.
  - `schedulingctl plan --runtime-config FILE` reads with the runtime
    credential and writes nothing, on an empty database too. It reports the
    active and candidate package digests, the database identity check, the
    pending schema versions, the policy revision the apply would publish,
    whether retained hook deliveries stay deliverable, and `changesPending`.
  - `schedulingctl apply --runtime-config FILE [--operator-reference TEXT]
    [--backup REF]...` connects with the migration credential and, in one
    transaction under the migration advisory lock, applies the pending schema
    versions, binds the scheduling id, publishes the policy, grants the
    runtime role when the credentials are two roles, and records one ledger
    row. Any valid package applies, an earlier one included, each as a new
    row; the active package refuses with `nothing needs applying` unless a
    schema version is pending or the runtime role or its role mode changed,
    so a rotated runtime role or a move to split mode re-applies it. The
    operator reference is kept only as a keyed hash scoped by the activation
    id. Apply writes a `scheduling-activation-audit/v1` request entry to the
    `schedulingctl` sibling of `audit.path` (`audit.schedulingctl.ndjson`
    beside `audit.ndjson`) before the transaction and a response entry after
    it, and applies nothing when the request entry is refused. An
    activation whose commit was not acknowledged is read back, and one whose
    outcome cannot be read is answered `unfinished` with reason
    `schedulingctl.activation.unacknowledged`, naming `schedulingctl status`,
    since it may have taken effect. A response entry refused after the
    commit exits 3 with `schedulingctl.activation.applied-unaudited`, naming
    `schedulingctl status`; an audit destination that cannot be written
    exits 3 with `schedulingctl.audit-unavailable`.
  - `schedulingctl plan` refuses a runtime role that cannot read an existing
    activation ledger with `schedulingctl.activation.ledger-unreadable`, exit
    1, naming `schedulingctl apply --runtime-config FILE` with the migration
    credential to grant it, then `schedulingctl plan --runtime-config FILE`.
  - `schedulingctl plan` names `schedulingctl.activation.unpublished-audit`
    when schema migration 8 is pending and the audit outbox still holds
    unpublished records, counted without a lock; apply counts them again
    under an exclusive lock and refuses the same.
  - `schedulingctl plan` names `schedulingctl.activation.hook-destinations`,
    with `changesPending` false, when a destination the policy hooks name is
    not bound under `destinations.hooks` or its `hmacSha256KeyRef` does not
    resolve to a key of at least 32 bytes. Apply refuses the same before it
    writes anything, exit 1, with the same code. Plan resolves the key only
    to learn its presence and size; no report carries it.
  - `schedulingctl status --runtime-config FILE` reads the full activation
    history, the schema version, and the role mode.
  - In split role mode the runtime role reads the ledger and the schema
    history but cannot write either; it keeps ordinary write access to the
    product tables. Apply grants it only the `scheduling_*` objects and the
    platform hook delivery tables Scheduling installs, never another
    application's objects in a shared schema. Single role mode is reported by `plan`, `apply`, and
    `status`. Each ledger row records the runtime role and the role mode it
    holds after the grants, read from its privileges and memberships.
  - `scheduling serve` writes no activation state. It refuses a database with
    no active package, a verified package the ledger does not name, and a
    ledger recorded for another `identity.databaseId`, naming `schedulingctl
    plan` then `schedulingctl apply`; `package.expectedDigest` still pins the
    package at `package.root`. It refuses a ledger that recorded split role
    mode for a runtime credential that can now write it, naming
    `schedulingctl apply`.
  - In split role mode, `plan`, `apply`, and `scheduling serve` refuse with
    `schedulingctl.activation.split-role-weakened` a runtime role that owns,
    or is a member of an owner of, the Scheduling schema or a `scheduling_*`
    table, sequence, view, or function, that holds TRIGGER on a
    `scheduling_*` table or view, or that holds CREATE on the schema, and a
    database where a trigger is attached to a `scheduling_*` table. The
    refusal names `REASSIGN OWNED BY` then `schedulingctl apply`, or `REVOKE
    TRIGGER`, `REVOKE CREATE ON SCHEMA` (from PUBLIC when that is how the
    runtime role holds it), or `DROP TRIGGER` for each attached trigger, then
    a rerun of the refused command. Split-mode apply never revokes TRIGGER
    itself: before any migration it refuses a default privilege of the
    migration role that would grant the runtime role TRIGGER on the tables
    it creates, naming `ALTER DEFAULT PRIVILEGES ... REVOKE TRIGGER ON TABLES
    FROM <grantee>` then a rerun. It re-applies the active package when the
    runtime role no longer holds every grant apply issues; `scheduling serve` refuses that
    runtime role, naming `schedulingctl apply`.
  - `scheduling migrate` is removed; it exits 2 naming `schedulingctl plan
    --runtime-config FILE` then `schedulingctl apply --runtime-config FILE`.
  - The operator commands exit 0 on success, 1 on a refusal, 2 on a usage
    error, and 3 on an operational failure.
  - `schedulingctl records apply` refuses a database no `schedulingctl apply`
    has activated, and one where another package is active, checked again
    under the swap's locks so a concurrent apply cannot slip between the
    check and the swap.
  - Upgrade: add `identity.databaseId`, then run `schedulingctl apply` once
    after upgrading, before starting the upgraded runtime; a database an
    earlier release migrated is adopted by that first apply, which also
    backfills the retained policy document. With split roles, a trigger an
    operator added to a `scheduling_*` table blocks `plan`, `apply`, and
    startup until it is dropped. Apply checks that retained hook deliveries
    stay deliverable before it takes the publication locks, so a delivery an
    earlier runtime appends to a destination the upgrade rebinds, while the
    apply runs, is refused at startup instead; stop the earlier runtime, or
    keep its destination bindings until its deliveries drain, before
    `schedulingctl apply`.
- BREAKING: every `schedulingctl --format json` report opens with `ok`,
  `command`, and `status`, in that order, the envelope `evidencectl` writes.
  - `ok` is true exactly when the command exits 0. `status` is the command's
    own (`check` keeps `complete`, `incomplete`, or `invalid`), `passed`,
    `failed`, or `refused` for `test`, `refused` for a `plan` that names a
    refusal, and `complete` otherwise.
  - A refused report carries a non-empty `diagnostics` array whose entries
    each name a `suggestedAction`: a refused `check`, `test`, or `plan`
    points at its `findings`, `fixtures`, or `refusals` member, which it
    keeps.
  - A failure without a report of its own names the command and reports
    `usage-error`, `domain-refusal`, or `operational-failure` by exit class.
  - `records apply` reports `command: "records apply"` instead of
    `records-apply`.
- A command line `schedulingctl` refuses is described by the kind of error
  and the argument name, such as `unexpected argument --operator-reference`,
  or by the argument's own validation reason, such as `--backup must be
  between 1 and 256 bytes`, and names `schedulingctl --help` as the next
  step. The refused value is never repeated on standard output or standard
  error.
- `schedulingctl` is published as a release binary for `linux-amd64`,
  `linux-arm64`, and `macos-arm64`, and the Scheduling image carries it at
  `/usr/local/bin/schedulingctl` beside the runtime. The entrypoint stays
  `scheduling`; run `plan`, `apply`, and `status` from the image by
  overriding the entrypoint. The Scheduling runtime remains an image-only
  artifact.

## v0.35.0 - 2026-09-28

- BREAKING: write audit through the shared platform audit writer instead of
  a hash-chained journal published from a PostgreSQL outbox.
  - The `audit` block takes `hashKeyRef`, `destination` (`file`, the
    default, or `stdout`), and, for `file` only, the absolute `path`,
    `rotateBytes` (default 104857600, at least 1048576), and `retainDays`
    (default 90, at most 36500). An existing `{path, hashKeyRef}` block keeps
    working as a `file` destination.
  - Every entry carries the schema `registry-scheduling-audit/v1`, a
    `request` or `response` phase, and a correlation shared by a decision's
    request and response entries; a response names that correlation as its
    `eventId`. The runtime writes a commitment's request entry before it
    opens the capacity transaction and its response entry after that
    transaction commits or rolls back. A refused request entry opens no
    transaction and answers `service.unavailable`; a refused response entry
    for a committed commitment answers `service.unavailable` with the
    commitment in place. A replayed receipt is answered only after its own
    response entry, recording the decision the receipt carries, is accepted;
    a refused one answers `service.unavailable` without the receipt. A
    permission refused before the transaction is one response entry.
  - Every commitment request entry is answered. A refusal, decided by the
    ledger or by the permission check, is answered only once its response
    entry is accepted, and `service.unavailable` otherwise, where it was
    previously answered with the write failure only logged. A transaction
    rolled back on a failure, records replaced under a commitment, and a
    reused or expired idempotency key now write a response with the outcome
    `unfinished` and a closed reason, and a commitment that returns or is
    canceled before answering writes `commitment.unfinished`.
  - A capacity commit that is not acknowledged is read back by its
    transaction identifier before it is recorded: one that took effect is
    answered and recorded as committed, one that rolled back writes
    `commitment.failed`, and one whose status cannot be read writes
    `commitment.unfinished` and answers `service.unavailable`, never
    `commitment.failed`.
  - Hook delivery writes an attempt's request entry before egress and its
    terminal response entry with the same correlation; a refused entry leaves
    the delivery pending and sends nothing.
  - Entries are no longer hash-chained, and the runtime keeps no audit state
    in PostgreSQL. Schema version 8 drops `scheduling_audit_outbox`;
    `migrate` refuses while the outbox still holds unpublished records, so
    run the previous release until its publisher has drained the outbox,
    then migrate.
  - Before starting the upgraded runtime, archive the old active audit file
    and every numbered sibling separately, then use a fresh `audit.path`.
    Retention now deletes aged sealed files under that path. Update log
    consumers to the new envelope and ship entries to append-only storage
    when tamper evidence is required.
  - `/readyz` reports ready only while the audit writer is ready.
  - `schedulingctl records apply` writes its request entry before it
    replaces the records and its response entry after, to a sibling file
    named for its role beside `audit.path` (`audit.schedulingctl.ndjson`
    beside `audit.ndjson`), and refuses to replace anything when that file
    cannot be opened. A replacement whose commit was not acknowledged is
    read back, and one whose outcome cannot be read is answered
    `unfinished` with reason `records.replace-unacknowledged`, since it may
    have taken effect.

- BREAKING: read `runtime.yaml` through the shared Registry Stack runtime
  configuration loader. The file is capped at 1 MiB, and the runtime
  configuration path and every configured path are refused when they pass
  through a symbolic link.
- BREAKING: remove `authentication.oidc.jwksUri`. Declare
  `authentication.oidc.jwksSource` with `kind: uri` and `uri` instead; the
  removed key is refused with a diagnostic naming its replacement.
- BREAKING: `listener.bind` is required; it no longer defaults to
  `127.0.0.1:8105`.
- BREAKING: an environment expression such as `${VAR}` in the authored
  `scheduling.yaml`, or in a records or fixture document the authoring tooling
  reads, is refused with the path of the field that holds it.
- Accept `${VAR}`, `${VAR:-default}`, and `${VAR:?message}` in string values of
  `runtime.yaml`, never in a `*Ref` field or beneath one, nor under
  `secretProviders`.
- BREAKING: a Scheduling package is the shared Registry Stack package format.
  `schedulingctl package PROJECT --output DIRECTORY` writes `scheduling.yaml`
  and `SHA256SUMS`, one `sha256sum` line per file sorted by path, into a new
  directory, in place of `scheduling.package.json` beside the project;
  `--dry-run` reports the digest without writing, and `--revision TEXT`
  records one free-text line in a `REVISION` file the digest covers. The
  report names `packageDigest`, the SHA-256 digest of `SHA256SUMS`, and no
  longer carries the manifest's `policyDigest`; the semantic policy digest
  `explain` reports, the store records, and hooks carry is unchanged.
- BREAKING: the runtime verifies `package.root` as a package at every start,
  in every listener mode, with or without `package.expectedDigest`. A
  changed, missing, or extra file, a directory without `SHA256SUMS` such as an
  authored project, and a directory that still holds `scheduling.package.json`
  are each refused by name, naming `schedulingctl package`. A
  `development-loopback` runtime no longer serves an authored project; the
  demo packages its project copy before it starts the runtime.
- Add the optional `package.expectedDigest` pin, compared with the package
  digest at startup. A mismatch is refused in the shape every Registry Stack
  runtime shares:
  `package.expectedDigest is <pin> but the package at package.root is <found>`.
- BREAKING: `authentication.oidc.issuer` must be an absolute `https` URL
  without credentials, query, or fragment, or a loopback `http` URL under
  `development-loopback`, and `authentication.oidc.audience` is at most 512
  characters without control characters. Both are checked by the shared OIDC
  issuer block, the same one the other runtimes use.
- A refused `authentication.oidc.assertionIssuers` map is now reported at that
  field rather than at `authentication.oidc`. Its bounds are unchanged.
- `audit.hashKeyRef` must be an exact secret reference when the document is
  read, not only when its provider is checked.

## v0.34.0 - 2026-09-25

- Registry Scheduling has no user-visible changes in this release.

## v0.33.0 - 2026-09-22

- Publish the scheduling MVP: published openings, exact-time offerings over
  interchangeable resource pools, published arrival windows with channel
  subquotas, holds, and accountable appointments, over PostgreSQL. The
  contract is pre-1.0 and may change in a later minor release.
- Keep the capacity ledger inside the runtime's own transaction. A hold or
  appointment is created, moved, or released only inside that transaction, and
  no other product may write the ledger; eligibility stays with the source
  system.
- Validate a policy against the published window records it governs, which
  refuses a window whose staffing pool also backs an exact-time offering.
  The authoring tooling reports it against the files on disk, and policy
  publication and records replacement re-run the same check at the database
  under the locks they already hold, so a deployment that bypasses the
  authoring tooling cannot publish the combination it refuses.
- Keep one supply identifier to one kind of supply. A resource pool and a
  published window anchor their capacity transactions on the same row keyed by
  that identifier, so authoring refuses the collision from either side and both
  anchor writes name the standing supply rather than aborting one publish path
  and silently skipping the anchor on the other.
- Authorize every commitment with a task grant whose scheduling bounds name
  the offering's service, its location, and the action, bounded to 64
  permissions of 32 actions with no wildcard. Only the grant's expiry is
  re-checked inside the capacity transaction.
- Write one pseudonymized authorization audit record for every commitment
  decision: the allowed case, the permission mismatches refused before the
  capacity transaction opens, and the commitments that transaction refuses,
  including an admission refusal, the hold ceiling, a lapsed grant, a stale
  observed revision, and a cancellation past its cutoff. A failed transaction
  and a replaced environment decided nothing and are not audited; an
  idempotency key refusal is carried by the attempt receipt instead.
- Document the maintained Casework approval and stock ThunderID exchange path,
  and feed its exact exchanged bearer through Scheduling's real authenticator
  before the adopter uses it for an appointment.
- Emit each committed scheduling change as a CloudEvents 1.0 event through the
  outbox to a configured reminder destination, and keep intents readable in
  place when no destination is configured.
- Retain idempotency attempt receipts for the configured period and forget
  listing cursors after fifteen minutes. Appointment, history, outbox, and
  audit retention are deferred.
- Answer a release or cancellation retry from the policy revision that
  governed the claim. Publication may retire an offering, or keep its
  identifier and sell it under a different service or location, once no claim
  on it is live, and the retry each receipt exists to serve is still
  authorized against the offering as it stood when the claim was committed.
- Bound the offering-wide duplicate guard to the bookings it decides on. The
  ledger closes no booking when its time passes, so the active claims carrying
  one party's key accumulate for the life of the deployment; the guard now
  reads an index over the key, the offering, and the booking's end rather than
  over the key alone.
- Provide `schedulingctl init`, `check`, `test`, `explain`, and `package`, and
  write complete `runtime.example.yaml` and `records.yaml` documents beside
  every initialized project.
- Carry the product's own contract checks, security-invariant matrix, and
  offline authoring journey under this folder.
- Deliver declared `after` URL observers for confirmed, rescheduled, and
  cancelled appointments from a transactionally captured, bounded projection;
  refuse conditions, principals, local handlers, and observer proposals.
- Re-check hold expiry after locking its supply during confirmation, so a
  delayed confirmation cannot claim capacity that became bookable and was
  committed elsewhere after the hold expired.
- Keep arrival offerings as policy references while operators publish their
  concrete window capacity through atomic runtime records. Apply location
  openings and closures to live window availability and admission, and refuse
  a request whose start differs from the selected window.
- Close the beta review races and contract gaps: include exact-time buffers in
  locked snapshots, scope duplicate keys to their offering, enforce requested
  capabilities, reject cross-offering reschedules, keep cancellations
  available during rolling policy changes, prevent occupied resources moving
  between pools, replay the winning idempotency receipt, and refuse policy
  publications that strand standing commitments. Keep explanation probes,
  multi-pattern reopenings, long-range availability, deployment-bound records
  updates, ownership checks, and replayed response fields aligned with those
  same runtime contracts.
