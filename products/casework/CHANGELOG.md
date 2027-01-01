# Registry Casework changelog

## Unreleased

## 0.63.0

- When a source answers `401` to Casework's own credential, a decision, a
  grouped review and a review with a formal return answer
  `503 source.unavailable`. The same request goes through once the source
  accepts the credential. The log names the source, the status and the problem
  code at most once a minute.
- Fixed: when a BReg Action changes its review context, `caseworkctl provider add`
  no longer sends the author to `provider pair --apply`, which refused the same
  change. Both commands now name the new `caseworkctl provider refresh`. It lists
  the fields that reviewers gain and lose, and the fields whose definition,
  source or classification changes. With `--apply` it writes the context pins,
  the display schema file and the retained export, and keeps every other byte of
  `casework.yaml`. If a write fails, it puts the old files back. If the command
  itself is stopped while it writes, restore the files from version control and
  run it again. It warns when the policy keeps its
  version, and when the BReg project selects the policy by an exact digest that
  must change too. It refuses to change a schema file that another policy
  shows, and it says that activating the package blocks the open reviews of
  these policies. It never changes stages, outcomes, queues, producers or people.
- `caseworkctl init` and `caseworkctl provider add` can create a project with a
  working-day deadline: `--deadline-working-days`, `--working-week` and
  `--timezone`, all three chosen by the author, and an optional `--due-time`. The
  clock marks each review stage as due and does nothing else. Fill the empty
  `holiday-sets/holidays-1.yaml`. An administrator publishes it to the running
  service, and until then no due time is calculated. Without these options the
  created files are the same as before.

- Casework can tell a receiver that an officer has something to do. Declare
  optional `hooks` in `casework.yaml` for `task.opened`, `task.assigned` and
  `task.reminder`, and bind each destination under `destinations.hooks` in the
  runtime file. Events are signed and hold identifiers and times only. The new
  `retention.hookPayloadRetentionDays` defaults to 7. Apply migration 0217.
  A project without `hooks` works as before. See
  [Tell officers about their tasks](../../docs/site/src/content/docs/configure/casework-task-hooks.mdx).

- BREAKING: Casework refuses a protocol or issuer-owned claim as
  `principalClaim` or `trustedInitiatorPrincipalClaim`. Have the issuer send
  a stable identifier for each person under a dedicated name, and name it in
  all human profiles and the initiator pin before you build the package.
  `sub` stays valid. Only a requester named by `trustedProducers` may use
  `client_id` for its own service identity.

- BREAKING: Replace `type: scheduling` with `type: booking` in task grant
  bounds. Use a fresh installation and database for v0.63.0. Keep open work, templates and
  grant records on the original installation. When retiring a template,
  stop issuance, list outstanding grants and revoke them or wait for expiration.
  In a copy of the authored project, create a new template version with
  the Booking scopes and the same permitted services, locations and actions.
  Run `caseworkctl check` and review the activation plan before issuing grants
  for new work. A retained grant can still report `scheduling` in its history.
  Casework refuses to issue a new assertion from it.

- Fixed: the OpenAPI document lists `422 review.query-too-broad` on the five
  operations that already answer it: the three work lists, the next task and
  the caseload preview. It also says that the `path` of an answer document's
  `download` is a path on the source's own origin.
- `caseworkctl provider add` names each field that the Action changes and that
  the reviewer's row boundaries compare, when the review shows the change of the
  Record (`type: changes`). The JSON report lists them as `movedRecords`. A
  request that moves a Record out of or into a reviewer's rows never reaches
  that reviewer's queue, and nothing said so. The command names every complete
  reviewer profile concerned and leaves its rows as they are.
- Fixed: the Node.js client refuses a revision that is not a whole number, as
  `invalid-request` before any request. Before, it truncated the fraction, so
  `2.5` was sent as revision 2 and `NaN` as revision 0.

- A submitted approval can use `answerRoles` with exact answer policy pins,
  relationship membership and bounded revisits. Initial setup applies
  migration 0215. Configure the independent `groupSources` reader before
  using the capability. Existing closures keep their original format and digest.

- The new work submission route accepts independent first rounds on the
  same case and policy. Migration 0214 rebuilds the subject and reservation
  indexes. Work IDs and their original creation keys stay reserved after
  erasure. Use fresh opaque values.
- `GET /v1/review-submissions/acceptance` now reports a missing or invalid
  `Idempotency-Key` as `idempotency.key-invalid` instead of `request.invalid`.
  The status remains HTTP 400. Recover a submission with its original key
  and request digest.
- Fixed: a refused audit file name is no longer repeated in the message. It states
  the rule the name breaks. A missing `audit.path` or `audit.retentionDays` is
  reported at `/audit`, with its line. The codes stay the same.
- Fixed: `casework` logs when a development posture loads a secret file that production
  refuses. Before, the log filter hid this warning.
- `registry-review-client` reports a connection that was never established,
  such as a refused one, as a known failure: `mutation_class` answers
  `Deterministic`, because no request was sent. Before, it answered `Ambiguous`.
  A timeout, a broken exchange and an answer that is too large stay `Ambiguous`.
- BREAKING: `caseworkctl provider add` refuses a reviewer row boundary that
  depends on the caller: the principal claim, `sub`, a `registry:` claim or a
  membership. It also refuses when no profile states a boundary for a record
  type. The code is the existing
  `casework.provider-add.ambiguous-reviewer-boundaries`. State the reviewer's
  `rowBoundaries` in the BReg project instead. If your own reviewer
  profile uses a membership and is incomplete, complete it by hand.
  - Migration: in the BReg project, give the reviewer's access profile its own
    `rowBoundaries` for each record type that it reviews, then run
    `caseworkctl provider add` again. It keeps the boundaries you wrote.
  - Confirm: the command prints its proposed changes or creates the project, and
    no longer reports `casework.provider-add.ambiguous-reviewer-boundaries`.
  - Before: only the applicants' profile states
    `rowBoundaries: [{field: owner, operator: equals, claim: sub}]`.
    After: the reviewer's profile also states
    `rowBoundaries: [{field: district, operator: equals, claim: district}]`.
- `caseworkctl provider add` copies the reviewer's `rowBoundaries` from the
  targets under `permissions.actions` of the profiles that may start the Action,
  `unrestricted` included. The explanation of the proposed profile names each
  copied claim and each record type that is `unrestricted`. Replace a claim that
  identifies one person, and an `unrestricted` that not every reviewer needs.
- `caseworkctl provider add` keeps the `rowBoundaries` of a Record grant that the
  reviewer's profile already has.
- Producers can withdraw by original creation key and digest after a lost
  acceptance. Run `caseworkctl apply --runtime-config FILE` on the fresh
  database before starting any replica. This applies migration 0213 for
  the close capability.
  A closed key stays reserved. Keep opaque keys free of personal data.
- `caseworkctl check --runtime-config`, `plan`, `apply`, `doctor` and the start
  warn with `casework.runtime.initiator-issuer-differs` when a policy excludes
  its initiator and officers can sign in at another address than the producer's
  `trustedInitiatorIssuer`. There is one warning for each issuer entry and
  producer. `check --deny-warnings` stops on it. The start and `apply` go on.
- An open review is blocked when a remaining stage excludes its initiator and the
  package names another `trustedInitiatorIssuer` for its producer than when the
  review was accepted. `plan` counts these reviews, and `apply` needs
  `--accept-blocked` for them. Before changing this setting on an active
  installation, run `plan` and finish or cancel the affected reviews.
- BREAKING: `caseworkctl apply` with the package that is already active now
  exits `0` when the database is at the target. Releases before v0.63.0 exited `1` with
  `casework.activation.already-active`. A pipeline that read that exit code as
  "nothing changed" must read `change` in the JSON report: `none` for an
  unchanged database, `activate` for a recorded activation. Running `apply`
  again after an interrupted update is therefore safe. An unchanged `apply`
  writes no activation and needs no `--accept-blocked`, but still warns about
  the open work that is blocked now. It reports `activeActivationId` and
  `activatedAt` from the ledger, and a `nextStep`: restart Casework unless you
  know that it was restarted after that activation finished. Every other
  refusal still applies, and is now named without `already-active` beside it.
  Its audit entry says `unchanged` and does not complete the entries of an
  earlier `apply`.
- Casework can start without the work it does on its own, for use after a
  restore. No result is delivered, no file is deleted, and no clock, expiry or
  retention runs until the next ordinary start. People can work on tasks, except
  on decisions that need a newly uploaded file while the Document Store is
  started this way too. File reservations are still kept. Deadlines keep running:
  the next ordinary start applies the clocks and expiries that passed, and never
  delivers a result past its retention. The option for operators is
  `registry-compact --restore-hold casework`.
  Rust callers use `StartupInputs::without_sending`. The new gauge
  `casework_sending_held` is `1` for a process started this way, and a warning
  at the start names the work that waits. The audit journal does not record it.
- BREAKING: a file in a review result gives its size as `byteSize` instead of
  `length` (`byte_size` in the Rust client), in results, file displays,
  decisions, drafts, fixtures, the OpenAPI document and the Rust, Node.js,
  Python and TypeScript clients. v0.63.0 cannot open a file in a result or
  display stored by v0.62.0. Finish or withdraw those cases on the original
  installation.
- A stored file reference that Casework cannot read is now an error. Before,
  the review looked like one without a file.
- The OpenAPI document lists `409 review.blocked` only on the reads that can
  answer it: a task, its context and its draft, the history and clocks of a
  request, and the file routes. Other reads no longer list it.
- `caseworkctl init` writes an `AGENTS.md` that leads an AI coding tool to the
  documentation of the installed version. You can edit or delete it. When a
  `service.yaml` already exists in the parent directory or in the directory
  given, `init` links to the steps that add the new project to that service.
- Fixed: due times and reminders follow the current clocks. Casework contained
  the time zone data of March 2025 and now contains IANA 2026f. Times were one
  hour wrong in Morocco and Western Sahara since
  20 September 2026, in British Columbia, Alberta, the Northwest Territories,
  Manitoba and Cuba since 1 November 2026, and for one hour on each day that
  the clocks change in Moldova.
  Run one release on all replicas. A stored due time stays as it is until you
  recompute the review clocks of its task.

## 0.62.0

- A review request can name the piece of work it is for: `work` with a
  `procedure`, a `step` and a `round` (1 when left out). Procedures that share
  a review policy can then ask about the same subject without closing each
  other's requests. A request is a repeat only for the same step and round. A
  new one closes and resumes only requests of its own procedure and step. A
  request without `work` behaves as before and keeps its submission digest.
  Migration `0208_review_work.sql` adds the columns: run `caseworkctl apply
  --runtime-config FILE` and confirm schema version `208` with `caseworkctl
  status --runtime-config FILE` before restarting. The migration blocks
  Casework while it rebuilds indexes, so apply it in a quiet window. Upgrade
  Casework before a producer that sends `work`: an earlier Casework refuses
  such a request with `422 request.unprocessable` and stores nothing. Stop
  every older Casework instance before a producer sends `work`. An older
  instance that still runs can close such a request when one without `work`
  arrives for the same subject and policy: the open question then reads
  `superseded`, although nobody asked it again. These identifiers stay with
  the erased request, so put no personal data in them. BREAKING for Rust
  callers that list every field of `ReviewCreateRequest`: add `work: None`.
  There is no way down: an earlier Casework refuses to start on version `208`.
  To go back, restore the backup from before `apply`. Requests accepted after
  it are then missing.
- `products/casework/examples/office-question` is a general review policy for
  every question a procedure asks an office. The office answers `done` with
  one of the answers in the request, or `could-not-do` with a public reason.
- The Rust, Node.js and Python clients read a `422 request.unprocessable`
  refusal that names the member Casework does not know. Every earlier client
  reports that answer as an unreadable response with an unknown outcome,
  although nothing was stored. Casework has sent the member since v0.45.0.
  The outcome is now known, so `outcomeUnknown` (Node.js) and `outcome_unknown`
  (Python) go from true to false. Code that repeated the request because of that
  flag now stops.

## 0.61.0

- The work list no longer closes when a source is slow or hides a case.
  `GET /v1/review-tasks` by due date or subject, the delegated list, and
  holdings read the source in groups of five, two at once. When
  `inbox.pageDeadlineMilliseconds` passes, the page holds the cases confirmed
  so far, without a gap, with `status: budget-exhausted` and a `nextCursor`.
  Show the status and follow the cursor.
- A case the source hides no longer uses up the page. Before, one hidden case
  among more than 25 open ones refused the whole list with
  `review.query-too-broad`. `inbox.maximumSourceReads` now bounds each round of
  reads on these lists, and the page deadline bounds the page, so one page can
  send more reads to the source than before. A full page also reads on until it
  finds one more case to show. `GET /v1/review-tasks/next` does not, and stops
  at the first case it can show.
- A work-list cursor is a place in the order. It no longer answers
  `review.result-expired` when the case before it is claimed, settled, changed,
  or hidden. It still expires after 15 minutes and stays bound to its caller,
  profile, and filters.
- BREAKING: a source that does not complete its checks in time now answers
  `503 source.unavailable` instead of `503 service.unavailable`, on every
  route that reads a source. `service.unavailable` is left for Casework's own
  storage and services. Add the code to clients and alerts that match
  `service.unavailable`, and treat both as "try again". The Registry Stack
  clients, Coordinator, and the Base Registry Engine decide that by the `503`
  status, so they need no change for it.
- `review.query-too-broad` now says what to do when a filter or sort by
  reference covers too many cases.
- BREAKING: Casework now refuses a result that does not match a `format` its
  `resultSchema` declares, such as a `date` that is not a calendar date
  written as `2026-12-21`. The refusal is `400` `request.invalid` with
  `schema-mismatch` at the field, and the reviewer keeps the task. It also
  refuses `resultConstraints` that offer a choice the declared format
  refuses. Before, Casework recorded such a result and the producer had to
  find the problem. The check applies to the next answer on an open review,
  so correct any client that sends dates in another form before you upgrade.
  An open review that already offers a choice its format refuses stays open
  and can be decided: with another of its choices, or with an outcome that
  needs no result. If neither exists, the producer cancels it.
- An answer can return one file, such as a laboratory report. Mark a
  `resultSchema` property with `x-registry-file` and connect a Document Store
  with the new `documentStore` runtime block. The reviewer attaches the file
  to the task they hold, and the producer opens that exact version with the
  result. The producer can also show the file on a later case, in a
  `displaySchema` property with the same marker, and the person who holds that
  case opens it for as long as the producer can. Nobody else can. Policies
  without a file need no Document Store. Production also needs a content
  verifier, which Registry Stack does not ship. The new routes are
  `/v1/review-tasks/{taskId}/file`, `/v1/review-tasks/{taskId}/file/content`,
  `/v1/review-tasks/{taskId}/context/file` and
  `/v1/review-requests/{requestId}/result/file`, and the Rust, Node.js, Python and
  TypeScript clients cover them. Sending the same file again after a lost
  reply finds the earlier reservation, under a key derived with the
  `audit.hashKeyRef` secret. Casework removes a reservation that a case did not
  take. See `products/casework/examples/laboratory-report`.
- BREAKING: Apply the database changes of this release once, even with an
  unchanged package. Stop the old Casework process first: it cannot create
  review tasks in the new schema. It also does not know the new tables, so it
  cannot erase a case that has a file. If you run `registry-mcp`, stop it before
  Casework. Then run
  `caseworkctl apply --runtime-config FILE`, which runs migrations `0204` to
  `0207` in order, and confirm schema version `207` with
  `caseworkctl status --runtime-config FILE`. Start the new Casework, then the
  new `registry-mcp`. Mixed versions refuse each other's work lists, and an
  earlier `registry-mcp` cannot read a case under a policy of this release or
  the code `source.unavailable`. Migrations `0204` and `0206` build indexes, so choose
  a quiet window. Migration `0207_review_files.sql` adds two empty tables.
- A blocked review takes no new file and answers `409 review.blocked`. Its
  holder can still open or remove the file it has, when the review carries its
  own context. The file is removed when an operator cancels the review. A
  settled result keeps its file, also when this release cannot run its stored
  policy.
- `caseworkctl check` warns with
  `casework.review-policy.undeclared-initiator-exclusion` at each review stage
  that leaves out `excludeInitiator`. Such a stage lets the person who asked
  for a review decide it. Write `excludeInitiator: true` or, when that is
  intended, `excludeInitiator: false`. Writing `false` keeps the policy digest.
  With `true`, every producer of the policy needs a trusted initiator and must
  name the initiator in each request. The runtime default is unchanged, and
  the warning does not stop `caseworkctl package`. It stops a pipeline that
  runs `check` with `--deny-warnings`.
- `caseworkctl provider add` writes deployment paths into
  `runtime.example.yaml` instead of directories of the machine it ran on. With
  `--package-output`, `package.root` still names the directory you chose, and
  the output says to replace it before you commit the file. The generated
  `dev.yaml` now uses the issuer and subject of the producer that
  `casework.yaml` trusts.
- The human output of `caseworkctl provider add` says what each created file
  is for, and which files a run with the Base Registry Engine (BReg) project
  does not need.
- BREAKING: `resubmission: resume-at-returning-stage` now resumes at the
  returning stage, and carries the earlier stages' approvals, only when every
  input the producer names as changed is in the policy's new `correctable`
  list. A change to any other input, a request without `changedInputs`, or a
  policy without `correctable` starts at the first stage. Add `correctable` to
  each policy that resumes, or accept a full restart. A resubmission resumes
  only when its producer sends `changedInputs` and `comparedSubmissionDigest`.
  BReg sends both from this release. Until the producer is upgraded, every
  resubmission starts at the first stage. Upgrade Casework before its producers
  and start it while BReg is stopped: an earlier Casework refuses a request
  that names changed inputs, the compared submission or the first submission
  time, so it refuses every request from a BReg of this release.
  `caseworkctl check` warns about a resuming policy without `correctable`
  (`casework.review-policy.resume-without-correctable`) and refuses
  `correctable` without the resume setting.
- Each carried approval is recorded with the request it was given on, the
  digest approved and the digest carried to. Migration
  `0205_review_carried_approvals.sql` adds the table that records them. A
  returned review resumes only under the policy revision it
  was returned under. Any revision restarts it once, so a tighter rule takes
  effect at once. An approval is not carried to a request its own approver
  initiated on a stage that excludes the initiator: that review starts at
  the first stage.
- Open reviews survive an upgrade, and work that cannot continue is blocked
  one item at a time instead of refusing the deployment. `plan`, `doctor`,
  `apply` and startup warn about it, and startup serves everything else. A
  review blocked only because the runtime configuration in use has no
  `contextProviders` entry for its provider has a warning of its own,
  `casework.open-work.context-provider-unbound`.
- BREAKING: `caseworkctl plan` replaces `effects.pinnedWork` with
  `effects.openWork`: how much continues, and what is blocked for each policy
  version, why, since when and what resolves it. Update scripts that read the
  old member.
- BREAKING: `caseworkctl apply` replaces the `casework.activation.stranded-work`
  refusal with `casework.activation.open-work-blocked`, given only when it
  finds more blocked items than `--accept-blocked COUNT` allows (default `0`).
  `plan` and the refusal print the full command.
- `caseworkctl review-recovery cancel-review` cancels one blocked review with
  the migration credential and a required `--operator-reference`. It refuses
  a review that can continue, and one that only a missing `contextProviders`
  entry blocks. The producer reads `cancelled`, also when it did not ask for
  it. A producer whose issuer or subject changed cannot read it until its old
  identity is back.
- Claiming, deciding or asking on a blocked review answers
  `409 review.blocked`. Update clients that list problem codes.
  `GET /v1/review-tasks/next` passes over blocked reviews. Lists and holdings
  show them, so their holder can release them.
- BREAKING: a policy digest covers only what the policy uses, so adding an
  unrelated queue, team, access profile or `inbox` limit no longer changes it.
  Every policy digest changes once with this release: update producers that
  pin a policy version and digest. A review returned for changes before the
  upgrade restarts at the first stage when it is resubmitted.
- BREAKING: policies and review task contexts carry the policy closure with
  the new member `format`, set to `registry-casework-review-policy/v2`, and
  without `dependencies.inbox`, which is now optional. A closure accepted
  under an earlier release keeps `dependencies.inbox` and has no `format`.
  Update clients that refuse unknown members or require `inbox`.
- BREAKING: `policyClosure` is absent from the review task context of a settled
  review whose stored policy this release cannot run.
- Whether a person may act now is read from the active package. Which profiles
  decide a stage and how many approvals it needs stay as accepted.
- Changing the human principal claim blocks only open reviews. Settled reviews
  no longer hold it back. After the change nobody reads the history of an
  earlier review as its initiator, because a value of the new claim may name
  another person: the read answers not found.
- A completion for a destination that is no longer configured is held and
  reported, and startup goes on.
- Casework reads a BReg of another build when the review contract is the same.
  `source.version-mismatch` and `source.version-unavailable` now mean that
  Casework cannot read the BReg's metadata.
- BREAKING: review tasks carry `receivedAt`, and `firstSubmittedAt` when the
  producer gives the time an application was first submitted. Lists put the
  earliest first. Migration `0206_review_waiting_since.sql` adds the
  columns and rebuilds two indexes. Upgrade clients with the service. The
  typings of the Node.js and Python clients name `firstSubmittedAt` in
  `ReviewCreateRequest`, too.
- `caseworkctl explain` reports each policy's correctable inputs, what a
  change to each does, and the separation of duties it relaxes.
- Review requests accept an optional `changedInputs` list of input names,
  never values. Leaving it out keeps existing submission digests unchanged.
- Review requests accept an optional `comparedSubmissionDigest` beside
  `changedInputs`: the `submissionDigest` Casework returned for the earlier
  submission the producer compared with. A returned review resumes only when
  it equals the submission digest of the round Casework holds as the latest.
  After a database restore that lost a later round, or an earlier policy
  revision restored after the producer's identity changed, the request is
  accepted and starts at the first stage. So does a request without the
  digest. A digest without `changedInputs` is refused as invalid.
- A resubmission now holds the earlier round until it has copied that round's
  approvals and reviewers, so result erasure at the same moment can no longer
  leave a resumed review without them. If erasure comes first, the request
  starts at the first stage.

- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted).

- BREAKING: `Idempotency-Key` now accepts 1 to 256 visible ASCII bytes
  (`0x21..=0x7e`), rejects duplicate headers even when identical, and answers
  `400 idempotency.key-invalid` for missing, repeated, or malformed keys.
  v0.60.0 answered `request.invalid` for a missing or malformed key. Update
  clients that match that code.

- BREAKING: Omitting `authentication.oidc.issuers.<id>.assertionIssuers` now
  refuses exchanged access tokens carrying `registry_assertion_issuer` instead
  of accepting any authority. List each exchange client and its permitted
  assertion authorities under `assertionIssuers`. For separate human source
  credentials, Casework leaves the source token's assertion authority to BReg,
  so list it in BReg's runtime file.

- The runtime request pool now opens at most
  `database.pool.maximumConnections` PostgreSQL connections (`2` to `128`,
  default `10`, was a fixed `32`) and its sessions carry a 30-second `statement_timeout` and
  `idle_in_transaction_session_timeout`. To keep the earlier size set
  `database.pool.maximumConnections: 32`. The session settings are sent as
  startup options, and a value you set in the connection URL's options takes
  precedence. Migration and activation connections keep socket bounds only, a
  pool of `2`, and set a 5-second transaction `lock_timeout` before applying
  schema migrations.
- Migration `0204_performance_indexes.sql` adds indexes for
  review accountability, submission reservations, completion outbox, review
  asks, cursors, clock occurrences, and active/erased requests (with a 5-second
  transaction `lock_timeout`). The 5-second `lock_timeout` bounds the wait for
  each lock, not the upgrade. Writes to these tables wait while the indexes
  build.
- Casework write transactions no longer run a full-table scan of
  `casework_review_history` before commit, and `create_review` scopes its
  history lookup and subject match to existing indexes.
- Casework reads BReg's service binding from a 10-second cache (evicted
  immediately on error or refusal) while keeping caller-scoped human display
  reads uncached.
- `caseworkctl status` refuses with `casework.activation.ledger-unreadable` when the runtime role cannot read the activation ledger, as `plan` does, instead of reporting an activated database as empty. Run `caseworkctl apply --runtime-config FILE` with the migration credential to restore the runtime role's grants (#1728).
- BREAKING: Update alerts to recognise `source-authority` alongside `visibility`. A task the current source refuses or hides for a reviewer is now recorded with `failed_check=source-authority` on the `request refused` log line and the `casework_request_refusals_total` counter, instead of `visibility`, which stays for tasks Casework itself hides. The caller still receives the same `request.not-found` answer (#3135).
- A Casework commit whose acknowledgment was lost is now answered committed only when its transaction reads back committed and a domain event row it wrote is present, since a server promoted after a failover can report another transaction under the same identifier. An operation that writes no domain event is answered unfinished after a lost acknowledgment even when it took effect: an idempotent replay, a holiday or clock change, an accountability read record, a retention erasure, and a package activation (#1604).
- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix instead of only saying the OIDC issuer could not be initialized. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).
- `caseworkctl doctor` lists each development-only setting in the runtime configuration as a warning, such as `platform.posture.insecure-issuer-http` for `allowInsecureHttp`, as `bregctl doctor` does (#2138).
- A caseload move preview no longer holds one database connection while it waits for another. Before, as many previews at once as `database.pool.maximumConnections` could block each other until the 5-second pool wait refused some of them.
- A caseload move preview now checks the supervisor's team before it reads the caseload.
- A Casework commit whose acknowledgment was lost now closes its database connection before it takes another one to read the outcome back. Before, as many such commits at once as `database.pool.maximumConnections` could block each other until the 5-second pool wait failed, and a change that took effect was answered unavailable and audited as unfinished.

## 0.60.0

- Added: `caseworkctl test --format junit` writes a JUnit XML report.

- Casework refuses task grant approval if the signed assertion would exceed
  32768 bytes. HTTP `400` `request.invalid` with `maximum-bytes-exceeded` at
  `$.assertion` leaves no new grant. Choose a smaller eligible template or
  [ask the template owner for a smaller version](../../docs/site/src/content/docs/reference/casework-task-grants.mdx#when-the-signed-assertion-is-too-large).

- `GET /v1/review-tasks/supervision` accepts an optional exact `state` filter
  (`open`, `held`, or `decided`) alongside `queue` and `requestId` before pagination.
  Omit `state` for all states. Pass `nextCursor` unchanged as `cursor` with the
  same filters even after a short or empty partial page. Start without a cursor
  if you change filters.
- BREAKING for Rust callers that list every field of `SupervisoryReviewTaskQuery`
  in a struct literal. Add `state: None` to preserve the unfiltered query.

- BREAKING: Casework runtime checks and `casework serve` startup now refuse
  BReg task templates (`bounds.type: breg`) without a `taskAuthority.statusClients`
  entry matching `taskTemplates.<id>.resource` unless the template grants
  only Record reads (`get`, `lookup`, `list`, `revisions`, `snapshot`).
  Writes and Proposal `get` and `list` require coverage even when combined
  with Record reads. Evidence-only and Scheduling templates stay exempt from
  this check. Per-request status enforcement is unchanged. To resolve
  `casework.runtime.missing-status-client` at `/taskAuthority/statusClients`,
  admit the resource server's service client in its issuer entry's `allowedClients` and
  map it to that exact audience under `taskAuthority.statusClients` (templates
  for one resource share a mapping). See
  [Status clients](../../docs/site/src/content/docs/reference/casework-task-grants.mdx#status-clients).

- BREAKING: `inbox.maximumSourceReads` and `inbox.maximumCandidateScan` in
  `casework.yaml` now require a minimum of `2` (up to `10000`), reserving one
  source read to re-observe a current-source continuation anchor and at least
  one for a candidate. Defaults stay `defaultPageSize: 25` (range `1` to
  `100`), `maximumSourceReads: 25`, and `maximumCandidateScan: 100`, with
  `maximumSourceReads` no higher than `maximumCandidateScan` and
  `defaultPageSize` no higher than `maximumCandidateScan`. `caseworkctl check`
  and `caseworkctl package` now refuse authored projects that set
  `maximumSourceReads: 1` or `maximumCandidateScan: 1`, and `caseworkctl plan`,
  `apply`, `doctor`, and service startup refuse already sealed packages
  (including retained v0.52 packages) that declare either value. Update
  affected projects to a valid combination such as `defaultPageSize: 1`,
  `maximumSourceReads: 2`, and `maximumCandidateScan: 2` (at
  `maximumCandidateScan: 2`, leaving `defaultPageSize` or `maximumSourceReads`
  at the default `25` is invalid), or remove the `inbox` overrides to use the
  compatible defaults, then run `caseworkctl check`, `package`, `plan`, and
  `apply`. If pinned active reviews block activation, keep the previous
  compatible Casework binary and package running to settle them following the
  [pinned-work recovery steps](../../docs/site/src/content/docs/operate/casework.mdx).

- Native Casework clients (`registry-casework-client` and its Node.js and
  Python bindings) now require an explicit boolean `heldByCaller` on every
  decoded `ReviewTask`, matching the Casework OpenAPI schema and the generated
  TypeScript client (`@registrystack/client`), while `title` stays optional.
  Missing, `null`, or non-boolean `heldByCaller` fails with a protocol body
  error (`CaseworkProtocolFailure::Body`) instead of defaulting to `false`. An
  explicit `false` does not imply a colleague holds the task (`open` and
  `decided` tasks also report `false`, so inspect `state`). Run a compatible
  Casework release that emits boolean `heldByCaller`, and update custom HTTP
  test fixtures or mocks to include it. Casework's stored idempotency receipt
  contract is preserved and replays with boolean `heldByCaller`.

- To attribute function calls to Session callers, configure the optional
  `authentication.callContext` verifier alongside `authentication.oidc`.
  The primary bearer still determines access. Casework ignores `Txn-Token`
  without a verifier. With one, `Txn-Token` remains optional. An invalid or
  repeated context returns `400 call-context.invalid` before the party check.
  Either `Registry-Acting-For` or `Registry-Acting-For-Actor` returns
  `403 acting-for.unsupported` even without a verifier. A verified context
  naming a party without either header returns `400 call-context.invalid`.
- Before upgrading, update strict `registry-casework-audit/v1` readers to accept
  `record.traceId` and optional `record.callContext` on HTTP request entries.
  The schema name stays the same. Even direct calls without a verifier
  record the trace ID from the response's `traceparent` when audited.
  Match responses by `correlation`. Neither field appears on responses.
- BREAKING: The optional `--operator-reference` flag on `caseworkctl apply` now
  enforces the shared 1 to 64 character ASCII identifier grammar and exits `2`
  during argument parsing without repeating rejected values. Replace spaced or
  non-conforming values such as `--operator-reference "change 1234"` with an
  identifier such as `--operator-reference CHANGE-1234` and keep descriptions
  in your change record. Existing ledger rows, audit entries, keyed-hash
  storage, and `--backup-reference` rules remain unchanged. See
  [Deploy Registry Casework](../../docs/site/src/content/docs/operate/casework.mdx#plan-apply-and-serve)
  for the full grammar, original-record guidance, and backup limits.

## 0.59.0

- BREAKING: `caseworkctl provider pair` and
  `caseworkctl check --against-breg-package` now refuse when their offline
  inputs identify one reviewer profile and BReg metadata shows it cannot read
  every required review-context field. An upgrade can newly fail this check.
  Grant the approved fields to the reviewer profile, or change the BReg review
  context. Rebuild the BReg package in either case. If the contract changed,
  copy the exported schema into Casework and update its ID, revision and exact
  file digest in each affected policy. Then pair again with `--apply` and
  recompile the review policy. At runtime, Casework
  logs a warning only when it has a candidate task to read and observes this
  metadata mismatch. The warning names the review policy, BReg access profile,
  Action and missing required fields. It includes no field values, task IDs
  or record IDs. Casework logs it once per policy/profile pair per process.
  This warning is a backstop.
  The offline refusal is the guarantee when its inputs identify one reviewer
  profile.

- The `caseworkctl plan` report, and the `activation` member of
  `caseworkctl doctor`, carry `appliesUnattended` and `unattendedReasons`.
  The answer is true only when nothing needs applying. Any other plan names
  `casework.unattended.initial-activation`, `package-changed`,
  `schema-migration-pending`, `apply-refused`, `task-template-change`,
  `effects-unobserved`, `runtime-role-unobserved` or `role-mode-change`.
  `plan` refuses a default TRIGGER privilege that apply refuses, whatever
  role mode it observes. The report schema gains both members.

- BREAKING: Only a delegated staff read admits a token that carries `act`, and
  only when `act` names the actor the reader policy binds to the client. Other
  routes, and a delegated read under an unknown or unconfigured policy, answer
  HTTP 401 at the `delegation` check instead of 403. Any token carrying
  `may_act` or `cnf` is refused with HTTP 401 on every route.

- An exact retry of a review task grant approval (same `Idempotency-Key`, body
  and original `If-Match`) returns the stored grant after a draft save
  advanced the task revision, instead of `412`. A different request under a
  used key answers `409`.

## 0.50.0 to 0.58.0

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- Review stages can require an applicant answer before approval with `asks.requireAnswerBeforeApproval`. Casework returns `review.ask-answer-required` for a waiting or expired ask.

- Current-source bindings can select `humanSourceReads.mode: session` to send
  human BReg reads through a private session gateway. Set its `readUrl` and
  `accessProfile` and omit `humanSourceAuthentication` in this mode.
  Pair mode remains the default for bindings that omit `humanSourceReads`.
  Set `readUrl` to a loopback or private relay URL, or an absolute Unix socket
  with the `unix:` prefix. Casework refuses DNS answers outside private and
  loopback addresses at startup and when connecting.
  Service-identity reads continue to use `baseUrl`.
  A pair binding missing `humanSourceAuthentication` now reports
  `casework.runtime.invalid-context-provider` at
  `/contextProviders/<id>/humanSourceAuthentication`. It previously reported
  `config.missing-key` at `/contextProviders/<id>`.

- BREAKING: Casework project, runtime, and offline fixture files use
  `id.registrystack.org/formats/casework/project/v1`,
  `id.registrystack.org/formats/casework/runtime/v1`, and
  `id.registrystack.org/formats/casework/fixture/v1`, respectively. On
  editable copies from v0.52, replace the `apiVersion` line and use the
  corresponding `.v1.schema.json` editor association. Existing relative
  modelines can keep their paths after refreshing the local schema files
  from a project initialized with the installed `caseworkctl`. Keep policy
  IDs and versions where review semantics are identical.
- BREAKING: Pair each current-source BReg provider again with the matching
  BReg and Casework tools to write the
  `id.registrystack.org/formats/casework/breg-context-export/v1` wrapper.
  Pairing uses the exact compiled BReg context schema, digest, semantic
  revision, and source, Action and context identities. An already sealed
  v0.52 Casework package can be loaded after its checksums and configured
  digest pin verify. Keep that package byte-for-byte for recovery.
- BREAKING: Update JSON consumers to expect
  `id.registrystack.org/formats/casework/report/v1` and the
  `report.v1.schema.json` report schema. Rerun commands with the matching
  `caseworkctl` to obtain reports in the current format.

  On a restored deployment, first use the edited `runtime.yaml` with its
  retained `package.root`, `package.expectedDigest`, and `identity.databaseId`.
  Run `caseworkctl status --runtime-config "$runtime"` and
  `caseworkctl plan --runtime-config "$runtime"` to check the retained
  activation before staging a successor. For a current-source project, pair
  each provider first, then compare each export against its BReg package.
  For a submitted-only project, start at `caseworkctl check --production`.

  ```bash
  caseworkctl provider pair "$project" --provider-id "$provider" \
    --breg-package "$breg_package" --action-id "$action" --bregctl-bin "$bregctl" --apply
  caseworkctl check "$project" --against-breg-package "$breg_package" \
    --provider-id "$provider" --bregctl-bin "$bregctl"
  caseworkctl check "$project" --production
  caseworkctl test "$project"
  caseworkctl package "$project" --dry-run
  caseworkctl --format json package "$project" --output "$successor_package"
  ```

  Use absolute paths for the packages and runtime file. In the runtime
  copy for the successor, set `package.root` to `$successor_package` and
  `package.expectedDigest` to the reported `packageDigest`. Rehearse the
  activation against the restored deployment before applying it elsewhere.

  ```bash
  caseworkctl plan --runtime-config "$successor_runtime"
  caseworkctl apply --runtime-config "$successor_runtime"
  caseworkctl status --runtime-config "$successor_runtime"
  ```

- The Casework OpenAPI document uses the Stack package version in
  `info.version` so clients can identify the release that describes the API.

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: a trusted producer that names human initiators now sets
  `trustedInitiatorPrincipalClaim` beside `trustedInitiatorIssuer`. The claim
  must match every human Casework access profile. Review requests carry that
  claim name in `initiator.principalClaim`. Casework refuses a missing or
  different binding before it creates initiator-excluding work. Casework can
  read a sealed v0.52 package with an issuer-only producer after verifying the
  package pin and checksums. Set both pins in the successor project before that
  producer submits new requests with an initiator. Package activation also
  refuses to change the human principal claim while an
  initiator-bearing review is retained. A retained review admitted before the
  claim pin was recorded blocks activation until Casework's configured
  retention removes it. For a pre-1.0 deployment with such retained reviews,
  keep the prior package until retention completes, or start 1.0 with a fresh
  Casework database.

- BREAKING: Generated Casework clients use lower-camel-case `path` keys.
  Replace `policy_id`, `request_id`, `ask_id`, `task_id`, `grant_id`, `event_id`,
  `team_id`, and `absence_id` with `policyId`, `requestId`, `askId`, `taskId`,
  `grantId`, `eventId`, `teamId`, and `absenceId`, respectively. On the holiday
  revision route, replace `id` and `revision` with `holidayId` and
  `holidayRevision`. Operation names and concrete HTTP URLs stay the same.

- The human routes that accept a separate source credential are listed in
  `contracts/source-pair-routes.json`, generated from the OpenAPI document by
  `scripts/source-pair-routes.py` and checked by `scripts/check-schemas.sh`.
  Casework's admission is tested against that list, and a task path with a
  trailing slash (`/v1/review-tasks/{taskId}/`) no longer admits a source pair.
- A `HEAD` on a route that requires a source credential is refused before
  source I/O with 401 `source-authorization.required`, exactly as its `GET`
  is, when it carries no source credential. A source credential is admitted
  on the `GET` alone.
- The review task list adds `unreadMessages` to a task whose source Proposal thread has party messages no office reader has read. Casework uses the count when the reviewer's own BReg batch display identifies the shared office read position. It clears when the office reads the thread in BReg. The marker is computed for each list response and omitted for zero counts, party-side or unspecified read positions, and delegated institutional reads.
- A review ask can want a form: `{"kind":"form","form":"<formId>"}` asks the applicant for an entry of a form the source declares. Casework confirms the form through the reviewer's own current source authorization before it stores the ask and refuses an undeclared one with `422 review.ask-form-unknown`. The task context lists the forms the source declares under `additionalForms`, so a reviewer can name one. An answer's form entries are read live into the task context and are never stored by Casework.
- The displayed task context carries the source's message thread under `messages`, read live with the reviewer's own token and passed through unchanged, links included. Claim, ask and decision preflight never request it, and Casework stores no message text.

## 0.49.0 - 2026-12-01

- The generated TypeScript client classifies declared, traced empty 404 and 410 responses as `RegistryError` refusals with an HTTP status. This covers Review Ask reads and answers, Decision Draft reads and Review Result reads. Handle these errors by inspecting `kind` and `status` when `problem` is absent.

- BREAKING: Move Casework review-completion destination bindings from `reviewCompletionDestinations.<id>` to `destinations.hooks.<id>` using the shared `UrlHookDestinationConfig` block (honouring `transport` and `allowedPrivateCidrs`, removing `retryDelaySeconds`, changing the default `maximumAttempts` from 12 to 8, and tightening `trustedProducers.<id>.completion.destinationId` in `casework.yaml` to a lowercase local identifier ending with a letter or digit). Migration: rename `reviewCompletionDestinations` to `destinations.hooks`, update any non-local `destinationId` values in `casework.yaml` and `runtime.yaml`, remove `retryDelaySeconds`, keep `attemptTimeoutMilliseconds` within 100..=10000 and `maximumAttempts` within 1..=20, and set `maximumAttempts: 12` explicitly if you rely on the previous default.
  Replace any legacy `bearerTokenRef` or `auth` with `hmacSha256KeyRef` in the new binding.
  Use a file with 32 to 64 exact bytes and a distinct key for each destination. Keys starting with `whsec_` are refused.
  Use a canonical fixed URL path without parser-normalized spelling.
  HTTPS and loopback HTTP accept `127.0.0.0/8`, `::1`, IPv4-mapped forms of
  `127.0.0.0/8` and the exact name `localhost` in either posture. For
  `localhost`, all resolved addresses must be loopback. `localhost.` and
  subdomains of `localhost` are refused.
  Private-network HTTP requires `transport: private-network-plaintext` and
  an explicit `allowedPrivateCidrs` list.

- BREAKING: Access profile selection on every Casework and Review protocol route moves from the `Registry-Casework-Profile` and `Registry-Review-Profile` headers to the optional `accessProfile` query parameter. When `accessProfile` is omitted, Casework selects the sole admitting profile for the route (or the project's `default: true` profile if it is among the admitting profiles) and answers 400 `access-profile.ambiguous` listing the admitting profile ids when several admit without a default. A project may mark at most one profile as the default. Retired profile headers are refused with 400 `request.invalid`. The `CASEWORK_PROFILE_HEADER` and `REVIEW_PROFILE_HEADER` constants are removed, and the Rust, Node.js, Python, and TypeScript clients send `accessProfile` only when the caller names one. Migration: stop sending `Registry-Casework-Profile` and `Registry-Review-Profile` headers, omit the selector when one profile or a default admits the token, or pass `?accessProfile=<id>` (or the optional profile parameter in the Casework and Review clients).
- BREAKING: Casework maps authentication and authorization refusal statuses from the shared `FailedCheck::class()` classification. Valid credentials that Casework does not admit (including identity-only tokens, kind-conflict tokens, unlisted clients, and task assertions missing their scope or sent with an access profile) now answer 403 `profile.not-authorized` without a `WWW-Authenticate` header instead of 401, and unavailable key sources answer 503 `service.unavailable` with `Retry-After: 5`. Failed credentials and production development-marked tokens stay 401 with `WWW-Authenticate: Bearer`, and 404 concealment is unchanged. Migration: handle 403 `profile.not-authorized` for valid credentials that fail admission and 503 with `Retry-After` for transient key-source failures rather than treating them as 401 sign-in expiries.
- Issuer entries in `runtime.yaml` accept an optional `accessProfiles` list restricting which profiles their tokens may reach.
- `caseworkctl generate identity-facts` accepts `--issuer <id>` to select one entry under `authentication.oidc.issuers` (optional with one entry, required with several under `identity.facts.issuer-required`, refusing unknown ids with `identity.facts.unknown-issuer`), emitting only the profiles, clients, and task-authority bindings that the selected entry admits.

- `caseworkctl init`, `caseworkctl provider add`, and `products/casework/examples/canonical-review/runtime.example.yaml` list an explicit OAuth client (`allowedClients: [casework-client]`) instead of `allowedClients: unrestricted`, so the scaffolded `runtime.example.yaml` passes `caseworkctl check --runtime-config` under the default production posture.
- BREAKING: Human reads of a current-source review target now require a separate BReg-audience bearer token in `Registry-Source-Authorization` alongside `Registry-Source-Profile` in both development and production postures, refusing missing headers before source I/O with 401 `source-authorization.required` (while preserving 404 concealment for unknown or invisible single targets and keeping Casework-retained decided task and terminal history reads source-free). Migration: issue a separate scalar-audience source token for the same human and pass it in `Registry-Source-Authorization` (or `HumanSourceCredential` in the Rust, Node, and Python clients) on every current-source human call.
- BREAKING: Every `contextProviders` binding in Casework `runtime.yaml` now requires `humanSourceAuthentication.audience` (distinct from every Casework issuer entry's audience), enforced by `runtime.schema.json`, `caseworkctl check`, and startup. Migration: add `humanSourceAuthentication: {audience: <breg-audience>}` to each binding under `contextProviders` in `runtime.yaml`.
- BREAKING: `products/casework/examples/canonical-review/approve-task.sh` now takes `SOURCE_HEADER_FILE` (containing `Registry-Source-Authorization` and `Registry-Source-Profile`) as its fourth argument instead of a bare source profile name. Migration: pass the `casework-source` companion header file written by `rstack dev token` (or an owner-only file with both headers) as the fourth argument.

- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- The `casework` runtime accepts `--posture` before or after `serve` and refuses repeated declarations.

- BREAKING: Rust client configurations take a peer policy in
  `CaseworkClientConfig::new` and `ReviewClientConfig::new`. Migration: pass
  `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy
  in runtimes.
- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- BREAKING: Under `database.transport: loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works. Migration: remove brackets from IP addresses in keyword `host` values, for example `host=::1`.

- Every `caseworkctl init` template includes a development plan and journey for reading a review policy.

- BREAKING: `authentication.oidc.issuers` lists the issuers whose access tokens
  Casework accepts, keyed by an issuer id you choose, with at least one entry.
  An entry holds `issuer`, `audience`, `jwksSource`, `allowInsecureHttp`,
  `allowedClients`, `accessTokenType`, `scopeClaim`, `actorKind`,
  `clientActorKinds`, `assertionIssuers`, `revokedKeyIds` and
  `maximumTokenLifetimeSeconds`. A token is verified only by the entry whose
  `issuer` it names, with that entry's keys and rules. `delegatedStaffReaders`
  stays beside `issuers`. Startup refuses two entries with the same `issuer`, a
  client that two entries list, and each moved member at its former place,
  naming its place in an entry. Migration: move every member of
  `authentication.oidc` other than `delegatedStaffReaders` under
  `authentication.oidc.issuers.main`.
- BREAKING: `scopeClaim` defaults to `scope`. Migration: an issuer that writes
  scopes in `registry_scopes` needs `scopeClaim: registry_scopes` in its entry.
- BREAKING: `humanIdentity` is removed, and startup refuses it with its
  replacement. A person is a caller whose actor kind resolves to `human`: the
  kind `actorKind` declares for the issuer, or `clientActorKinds` declares for
  the token's client, else the token's `registry_actor_kind` claim. A kind claim
  other than `human`, `agent` or `service`, a claimed kind that differs from the
  declared kind, and a token that grants only OpenID Connect scopes without a
  declared kind fail the `actor-kind` admission check. A non-human caller
  using a human-only profile still receives 403 `profile.not-human`. An
  access profile whose `principalClaim`
  is `registry_actor_kind` is refused. Migration: an issuer that does not write
  `registry_actor_kind: human` for people needs `actorKind: human` in its entry,
  or `clientActorKinds` for the clients people sign in with.
- BREAKING: each `delegatedStaffReaders` binding requires `representedHuman`,
  the claim and value that say the represented person is human, for example
  `representedHuman: {claim: registry_subject_actor_kind, value: human}`. A
  delegated staff read whose token does not carry that value is refused with
  403 `profile.not-human`. The token's own actor kind is the gateway's and is
  not read as the represented person's. Startup refuses a binding without
  `representedHuman`, with an empty claim or value, or with a claim equal to
  the scope claim of the issuer entry that lists the binding's client or to an
  access profile's `principalClaim`. Migration: move the claim and value of
  the removed `humanIdentity` into `representedHuman` on each binding.
- BREAKING: `allowedClients: unrestricted` requires development on every
  listener, under `casework.posture.unrestricted-clients`. With
  `tlsTermination: operator-controlled-upstream`, Casework refuses it in either
  posture with `casework.runtime.allowed-clients-required`. The diagnostic
  points to `/authentication/oidc/issuers/ISSUER_ID/allowedClients`.
  Migration: List the OAuth clients your deployment admits.
- An issuer entry may state `accessTokenType: JWT` to admit access tokens typed
  `JWT` as well as `at+jwt`. An ID token is refused either way.
- Startup logs the posture it runs under, production unless development is
  declared, and one line for each explicit production setting the file
  states (`accessTokenType: JWT`, a `scopeClaim` other than `scope`,
  `actorKind`, `clientActorKinds`), with its code and pointer.
  `caseworkctl check --runtime-config` lists the same settings in
  `explicitProductionSettings`.
- The `request refused` line for a `scope` or `profile` refusal names the issuer
  entry's `scopeClaim`, `actorKind` and `clientActorKinds` in its remedy.
- A human source pair refused for its actor kind names `clientActorKinds` and
  `registry_actor_kind` on the refusal log line.
- The runtime schema declares no empty default for an issuer entry's
  `assertionIssuers`. Omitting the member still means no assertion-issuer rule
  applies.
- Fix a pre-existing application/database clock mismatch that could delay
  immediately due review completion deliveries when the host clock ran ahead.
- Resubmission considers only the latest matching round and records only
  `stageId` in its resume history, without a link to the earlier request.
- Clock recomputation preserves accumulated ask pauses. Pausing requires
  `answerWithin` on the same stage.
- An older ask's answer preserves a newer ask's waiting marker. Closing
  preserves already expired asks. Task contexts expose each ask's `dueAt`.
- Stages can set `asks.answerWithin` and `asks.onDue: return-to-reviewer`.
  Casework expires overdue asks and marks their tasks `expired`. Answers are
  judged by `answeredAt`, including on-time answers delivered after expiry.
- Stages can set `asks.pauseClocks: true`. Clocks read as `paused` until the
  ask is answered, expires, or closes. Pending instants move by the wall-clock
  pause duration for both elapsed-time and working-day clocks. History and
  audit record pause and resume.
- Policies can set `resubmission: resume-at-returning-stage`. New requests
  start at the latest returning stage for the same producer, subject, and
  policy, using the settling decision within result retention, with fresh
  clocks and no carried approvals. Later resubmissions start at the first
  stage. Omission keeps the
  first-stage default and the policy digest. Earlier-round reviewers, up to and
  including the returning stage, stay excluded from the stages above the one
  they decided where a stage sets `excludePreviousStageReviewers`, also after
  the earlier request is erased. A later round erased first stops an older
  round from resuming. Resumption also needs the same stage ids, in the same
  order, up to and including the returning stage.

- A reviewer who holds a task can ask the applicant. A stage opts in with
  `asks: {}` (approval policies only), and a producer declares
  `readsAsks: true`. `POST /v1/review-tasks/{task_id}/asks` opens the ask. The
  producer reads `GET /v1/review-asks` and
  `GET /v1/review-requests/{request_id}/asks/{ask_id}`, and reports the answer
  with `POST /v1/review-requests/{request_id}/asks/{ask_id}/answer`, which
  carries no text. Tasks carry a `marker` (`waiting`, `answered` or `expired`), the task
  context lists the request's `asks`, and `GET /v1/review-tasks` takes a
  `marker` filter. A migration adds the ask tables and the task marker. New
  problem codes: `review.ask-already-open`, `review.ask-answer-time-invalid`,
  `review.ask-limit-reached`, `review.ask-not-offered`, `review.ask-not-open`,
  `review.ask-producer-unsupported` and `review.ask-task-inactive`. A policy
  without `asks` keeps its bytes and digest.

- BREAKING: review completion wakes use Standard Webhooks. Casework signs
  `webhook-id`, `webhook-timestamp` and the exact JSON bytes with
  HMAC-SHA-256. `webhook-id` is the `eventId` and stays the same on every
  retry, and each attempt carries its own timestamp. A wake carries `accept`,
  `content-type`, `registry-recipient-binding`, `webhook-id`,
  `webhook-timestamp` and `webhook-signature`. `Idempotency-Key`,
  `Authorization` and named secret headers are no longer sent. A receiver
  checks a 300-second window in either direction. Migration: update the
  receiver to verify Standard Webhooks and use `registry-recipient-binding`
  to select the key.
- To rotate, set `previousHmacSha256KeyRef` in the destination. Casework signs
  with both keys, current first. It reads the key files at startup, so restart
  the service after a change. Startup refuses a previous key equal to the
  current key.

- Activations record the declared posture, and `caseworkctl` activation
  reports include it.
- BREAKING: An undeclared posture is production. Runtime files that select
  development settings are refused. Migration: Set REGISTRY_STACK_POSTURE=development
  for laptop and test runs. `rstack dev` sets it for you.
- BREAKING: `caseworkctl check` reports development settings as errors under
  the default posture. Migration: Pass --posture development, or set
  REGISTRY_STACK_POSTURE, when checking a laptop file.
- BREAKING: `caseworkctl provider add` accepts `--posture` and validates
  runtime examples under the resolved posture. Migration: Use `--posture development`
  when an existing runtime example keeps development-only settings, or list explicit
  clients for a production check.
- Provider-add JSON reports include the resolved `posture` and its `source`.
  Runtime configuration refusals exit 1 and include diagnostic codes and pointers.
  This includes `casework.posture.unrestricted-clients` for production and
  `casework.runtime.invalid-assertion-issuers` for an invalid assertion-issuer map.
- `caseworkctl init`, `explain`, `test`, `types`, `package` and `provider pair`
  accept `--posture` or `REGISTRY_STACK_POSTURE`. Their JSON reports include
  `posture.value` and `posture.source`. An invalid declaration exits 2
  with `platform.posture.invalid-value`. Conflicting declarations exit 2 with
  `platform.posture.conflict`.
- Production `caseworkctl provider add` refuses runtime check warnings,
  including `platform.runtime-config.check-incomplete`, with exit 1.
  A refusal for a staged runtime example names the destination in `source.file`.
- Casework's BReg context provider follows the deployment's peer policy.
  Development accepts marked development BReg responses, and production refuses them.
- BREAKING: Settings that previously depended on the listener now follow
  the posture. Both `tlsTermination: loopback-plaintext` and
  `tlsTermination: development-loopback` restrict listener placement to
  loopback. Migration: Declare development explicitly when you need its
  settings. Use `tlsTermination: loopback-plaintext` in new files.
- BREAKING: `caseworkctl plan`, `apply`, `status`, `doctor` and
  `generate identity-facts` report all runtime loader diagnostics with JSON
  pointers and source positions. Migration: Update scripts that match
  `runtime.yaml:<pointer>` to read the diagnostic pointer and source position.
- BREAKING: `allowInsecureHttp: true` requires development. Migration: Delete
  allowInsecureHttp where the issuer is on loopback: no setting is needed in
  any posture.
- BREAKING: Plaintext PostgreSQL on a private network requires development.
  The `platform.database.test-only-plaintext` diagnostic replaces
  `casework.runtime.plaintext-database`. Migration: Use database.transport:
  private-network-plaintext for a database container beside the product.
  Update scripts that match the old codes.
- BREAKING: A database activated in the other posture refuses startup,
  `plan` and `apply`. Existing activations read as production. Migration:
  Recreate development databases: a fresh apply is the way.
- BREAKING: Audit lines add `posture`. Migration: Audit readers with a closed
  line parser accept the posture member.
- BREAKING: Development HTTP responses carry `Registry-Posture: development`.
  Migration: Point production runtimes at production peers.
- BREAKING: Development task assertions carry `registry_posture: "development"`.
  Production Casework refuses access tokens carrying that mark, including on task-client,
  delegated-staff and human source paths. The refusal is `401 authentication.refused`.
  A single-target source read conceals a refused source bearer with `404 request.not_found`.
  Submitted-context and terminal metadata reads ignore `Registry-Source-Authorization`, so only the primary bearer governs them.
  Migration: Use production-issued tokens for production Casework. Run local
  services under `REGISTRY_STACK_POSTURE=development` to accept `rstack dev` tokens.
- `--posture` is available on `casework` and on `caseworkctl` commands that
  read runtime files. JSON reports from `check`, `generate identity-facts`,
  `provider add`, `doctor`, `plan`, `apply` and `status` carry the resolved
  posture and its source.

- Casework counts every refused request by the check that refused it, in
  `casework_request_refusals_total{check}` on the metrics listener, published
  at zero for every check. Each refusal writes one `request refused` line with
  `failed_check` and the request's trace id, at most five lines per check per
  minute. That line replaces the authentication refusal line that carried a
  `stage` field. The count covers review, directory, clock and task-grant
  refusals, each under the check its producer names. An absence that conceals
  nothing, such as the task grant key set route when task grants are not
  configured, is not counted. Refusal statuses, headers and production bodies
  are unaffected by the logging change.
- A refusal on the `scope` check also names, in its `request refused` line,
  the claim that carries scopes, the scope the operation needs and the access
  profile, each as the configuration or package declares it. The line never
  names a scope the token held. Refusal statuses, headers and production bodies
  are unchanged.
- BREAKING: A static key set with a private key member is refused at startup under
  `casework.runtime.unreadable-jwks-secret`, with the rule it broke and the key's
  position. A repeated member name uses the same diagnostic without a key
  position, replacing `casework.runtime-dependency.unavailable`.
  Migration: Remove private and repeated members before upgrading and update
  scripts that match the old diagnostic.
- `caseworkctl provision` creates the migration role, the runtime role and the
  database from the two URLs in the runtime file, so each credential is
  written once. It connects with an administrator URL from
  `--admin-url-file` or `--admin-url-env` over verified TLS by default.
  `database.transport: loopback-plaintext` uses the runtime's loopback host
  rule in either posture. Execution refuses `private-network-plaintext`
  with `platform.provision.transport-unsupported`. Use `--print-sql` to
  print the script without connecting. Rerunning creates only what is missing
  and refuses a role with different attributes or a different password.
  It grants the runtime role `USAGE` on the `public` schema and restores that
  grant on a rerun. It loads the whole runtime file and verifies the package
  first.

- BREAKING: `GET /health` answers `{"status":"ok"}` and `GET /ready` answers
  JSON with `status: "ready"`, `posture` and `developmentSettings`. Both
  probes remain unauthenticated, and a service that is not ready still
  answers 503. Migration: Accept the JSON bodies in clients that require an
  empty 200. Status-only probes need no change.

## 0.47.0 - 2026-11-21

- BREAKING: `caseworkctl provider add` prints the BReg project fragments it
  proposes in the id-keyed form the BReg project now reads: `accessProfiles`,
  `reviewAuthorities` and `actions` entries are keyed by id, with no inner
  `id`. Change paths and failure locations in the BReg project name the id as
  a path segment, for example
  `actions/correct-address/execution/proposal/reviewContext` in place of
  `actions[id=correct-address].execution.proposal.reviewContext`. A location
  in `bregctl explain` output, which keeps its list shape, keeps the selector
  form.

- Accept an optional `project.label` and `project.description` in the project
  block, as the shared project block does. They are display text for
  people and change no compiled output.

- BREAKING: in the runtime configuration, `database.trustedRootCertificateRef`
  -> `database.caBundleRef`, as a pre-1.0 cleanup, to match the `caBundleRef`
  the other TLS blocks use. The old key is refused as an unknown key. The value
  is unchanged: a secret reference to the PEM CA bundle the connection trusts.

- Report the review completion backlog as metrics:
  `casework_completion_deliveries` by state, including `dead-lettered`, and
  `casework_completion_oldest_undelivered_age_seconds`. Review counts and the
  backlog are sampled separately, so one failing read does not hide the other
  or set `casework_database_up` to 0. Failed samples are logged and counted in
  `casework_metrics_sample_failures_total`.
- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.
- Every database-sampled gauge is read under one 5 second scrape deadline,
  with a server-side statement timeout set to the time left, so the server
  cancels a slow read. Failed reads are logged by error class.

- BREAKING: Casework refuses a `casework.yaml` whose access profiles for people
  (staff, supervisor, administrator, an initiator profile and any other requester
  profile) name different `principalClaim` values, with
  `casework.access-profile.mixed-principal-claims`. Profiles that a trusted
  producer uses are compared only with each other. Use one claim for every
  person's profile: change the `principalClaim` members to the same claim and issue
  that claim in every person's token.

- BREAKING: a `contextProviders` binding and its `delegatedDisplayExchange`
  require `clientAssertionAudience`, with no default. The client assertion
  carries it as its only audience and has the header
  `typ: client-authentication+jwt` (RFC 10070 section 4). A runtime configuration
  without it fails to load with `config.missing-key` naming the member.
  Migration: set the audience member to the authorization server's issuer
  identifier, exactly as its metadata publishes it.

- `rstack dev` runs Casework projects through the installed `caseworkctl`, so a
  plan with only Casework projects needs no `bregctl`. See
  [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/).
- BREAKING: `caseworkctl dev` and its `dev-clients.yaml` format are removed.
  Run a Casework project, alone or with BReg, with `rstack dev`.
- BREAKING: `caseworkctl api --client` is removed. Pass `--url URL --header
  @FILE` with the header file `rstack dev token RUN --as PERSON` writes, or use
  a saved `--connection`.
- Let a review stage choose a subset of the policy's outcomes with
  `stages[].outcomes`. The runtime enforces the stage's choices, and
  `caseworkctl explain` lists them. A stage that omits the list offers every
  policy outcome.

- `caseworkctl explain` adds a top-level `accessProfiles` list, sorted by `id`,
  with each access profile's `id` and `principalClaim`, so a caller no longer
  reads them from a review policy's `dependencies`. The member is additive.

- `caseworkctl check --runtime-config`, and every other command that loads the
  runtime configuration, refuses a `contextProviders` binding that startup
  would refuse, such as a `resource` that is not an absolute URI
  or a `baseUrl` that is not HTTPS, without resolving a secret. The diagnostic
  `casework.runtime.invalid-context-provider` sits at the member and names the
  rule it breaks.

- A stage can show the applicant a coarse progress code. Set
  `publicProgressCode` (a lowercase local identifier such as `identity-check`)
  on a review stage; the code is part of the frozen policy digest. The admitted
  producer reads it with `GET /v1/review-requests/{requestId}?include=progress`,
  and the response carries `progressCode` only while a reviewing request's
  active stage declares one. Upgrade clients that decode the full policy before
  activating a policy that sets a code, because an older client may reject the
  added stage field. A policy that omits the field keeps its earlier digest.
- A human reviewer's request can carry a separate credential for the
  source registry. Set `humanSourceAuthentication: {audience: ...}` on a
  `contextProviders` binding, with an audience that differs from Casework's own.
  The request then sends exactly one `Registry-Source-Authorization: Bearer ...`
  beside its Casework `Authorization` and `Registry-Source-Profile`. Both tokens
  must be human, scalar-audience tokens with the same issuer and `sub`.
  Casework verifies the source token with its existing issuer trust and creates
  no new trust; the source registry enforces its own client, profile and
  disclosure. Once the header is supplied there is no fallback to the Casework
  token. A task or request under a submitted-context policy reads no source, so
  Casework ignores the pair there: it neither verifies nor forwards the source
  token, and the call is decided as without it when the pair is well formed
  and the caller is staff. A reviewer app can send the pair on every single
  task and request call that accepts it, whatever the policy's context mode.
  A collection call still needs exactly one current-source provider (zero or
  several answer 400), and source-free routes answer 400; see the
  Casework configuration reference. The Rust, Node.js and Python clients take a
  `HumanSourceCredential` per call and report
  `humanSourceCredentialContract()` (Python:
  `human_source_credential_contract`). See
  [Casework configuration](https://docs.registrystack.org/reference/casework-configuration/).
- `caseworkctl check` refuses a review policy in which a stage offers no
  advancing outcome. Every stage must offer an outcome whose settlement is
  `approved` (`answered` for an answer policy), whether it lists `outcomes` or
  inherits all of them. Add an advancing outcome to a stage that narrows
  `outcomes` to others only.

## 0.46.0 - 2026-11-08

- Each access profile may carry an optional `label` and `description`. Neither is matched against a caller, a profile that writes neither reads as before, and rewording them leaves a policy's behavioral binding unchanged. Casework keeps both in the review policy description, which any caller who may read that description, requesters included, can see.

- BREAKING: This release does not read review state stored by 0.45.0 or earlier. A stored review policy that still names `role` on an access profile is refused with a message that says it was stored by an earlier release and names the member, and Casework history stored before the upgrade is not readable after it, and decided reviews still in their result window are not either. Start Casework on a new database when upgrading from 0.45.0 or earlier: activation refuses while any stored review, in any lifecycle, holds the earlier shape.

- BREAKING: The `caseworkctl dev` report names a client's `actsAs` where it named `role`: read `clients[].actsAs`. Values are unchanged.

- BREAKING: A holiday-set file names itself with `id` where it wrote `holidaySet`,
  and may carry an optional `label`, so the file has the shape Scheduling's
  `holidaySets` entries have. A calendar still names its set in
  `calendars.<id>.holidaySet`. Migration: write `id: SET_ID` where the file wrote
  `holidaySet: SET_ID`; the old key is refused with `config.removed-key` naming `id`.

- BREAKING: Casework access profiles rename `role` to `actsAs`; the values are unchanged, and the `AccessProfile` schema in the OpenAPI document and the CLI report schema, and the definition `CaseworkRole`, are now `CaseworkActsAs`. Migration: in each `accessProfiles` entry, write `actsAs: VALUE` where the file wrote `role: VALUE`. A file that still writes `role` is refused with `config.removed-key` naming `actsAs`.
- BREAKING: The diagnostic `casework.access-profile.missing-role` is now `casework.access-profile.missing-acts-as`.

- Adopt the shared platform implementations for the access-token algorithm
  roster (still exactly RS256 and ES256), framework-rejection normalization
  (400, 413, 415 and 422 answer the same `request.*` problem codes) and the
  Prometheus exposition. The `/metrics` scrape keeps its series, values and
  `text/plain; version=0.0.4` content type, with no behavior change.

- Add `caseworkctl generate identity-facts`, which writes a
  `registry.identity-facts/v1` document from the project and runtime
  configuration. `caseworkctl dev` derives its task authority registration and
  admitted clients from the same facts. A profile Casework admits only for a
  person (one that does not act as a requester, or one that initiates reviews)
  requires a human in the facts, so the generator refuses to grant it to a
  machine client. The command refuses an `authentication.oidc.humanIdentity`
  other than the claim `registry_actor_kind` with the value `human`. A project
  profile whose principal claim is not `sub` lists it under `requiredClaims`,
  so the generator refuses a principal granted the profile without it. The
  task status profile requires a service and the task assertion profile an
  agent, the kinds those endpoints admit.

## 0.45.0 - 2026-11-03

- Add default-off delegated staff-reader policies and dedicated assigned-task
  list/context routes. They admit an explicitly trusted gateway and represented
  Staff profile, require the configured read scopes and bounded lifetime, and
  check current assignment. Ordinary producer, decision and administrative
  routes retain their authentication. Current-source reads additionally require
  an independent source exchange and approved disclosure profile.
- Bind delegated paging cursors to their reader policy so a replacement gateway
  can share a Staff profile without accepting another policy's continuation.
  Actor tokens accept `act.sub` with an optional matching issuer; unrelated extra
  scopes grant no additional capability on these read-only routes.

- BREAKING: `caseworkctl` removes the `data` wrapper and adopts the shared
  report envelope. Machine-readable reports open with `ok`, `command`, `status`,
  `apiVersion` and `kind`, command members are flat, and every report carries
  the binary's displayed `version` and a `diagnostics` array. `status` is
  `complete`, `domain-refusal`, `usage-error` or `operational-failure`, matching
  exit codes 0 through 3. Command-specific results such as `declined` or `ready`
  move to `outcome`. An internal failure is reported as
  `caseworkctl.internal-error` and exits 3.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.
- A request body that the closed request type refuses with 422
  `request.unprocessable` now carries the failing JSON path in the
  `Registry-Casework-Validation-Path` header and `schema-mismatch` in the
  `Registry-Casework-Validation-Reason` header (the Review profile uses the
  `Registry-Review-` names), for example `$.decision.reason` for a private
  `reason` sent on an approval. A member name that is not a short identifier is
  not echoed, and no submitted value is ever returned. The README states that
  an approval carries no private reason.
- Once a request has left review, the reviewer who recorded a task's decision
  can read that task's current-source `/context` after the source applies the
  decision and stops calling the subject reviewable, while the source still
  discloses it to that reviewer's own token and source profile. The read covers
  only that task and ends with the result's retention. Casework checks
  authorship, current membership, profile and retention before the provider
  read and re-checks them after it. Any other reviewer, including an earlier
  stage's author while the request is still in review, receives not found, and
  expired results are still refused as expired.

## 0.44.0 - 2026-10-27

- Summarize current-source inbox refusals once per page in operator logs,
  including list and next-task reads. Expected concealment and source
  authorization filtering use informational logging; explicit provider or
  configuration refusals use warnings. Summaries carry fixed refusal classes
  without task counts, identifiers, profile values, or credentials, and the
  caller's task visibility is unchanged.
- `caseworkctl check` reads an optional project `check-acceptances.yaml`, keeps
  exactly matched warnings visible with their reasons, and excludes only those
  accepted warnings from `--deny-warnings`.
- Split-mode refusals for a runtime role that owns Casework objects name an
  exact `ALTER ... OWNER TO` statement for each Casework schema object, run as
  a database administrator, then `caseworkctl apply`, in place of
  `REASSIGN OWNED BY`, which also moves the role's objects outside the
  Casework schema. A runtime role that is a member of the schema owner is now
  refused with the schema correction.
- Startup reports an unreadable activation ledger before attempting schema
  reads, matching the existing plan/status diagnostic for a runtime role that
  lost schema usage or ledger read access.
- `caseworkctl dev` retains redacted one-shot issuer setup logs in its private
  log directory and includes that directory in failed-start guidance.

- BREAKING: `caseworkctl --format json` reports now use
  `id.registrystack.org/formats/casework/report/v1alpha2`. Successful `explain`
  reports require the new per-policy usage and dependency-scope members and
  the project-level clock, calendar, and trusted-producer members.
- Add optional presentation labels to review policies, stages, and routing
  rules without changing policy binding digests. `caseworkctl explain` now
  reports those labels, per-policy queue/profile usage, eligible deciding
  profiles, and project-level clocks, calendars, and trusted producers while
  preserving the whole-project authority closure.
- Refuse tabs, line feeds, and carriage returns in queue labels, aligning
  queue, team, outcome, policy, stage, and routing labels as bounded
  single-line display text. Warn when new peer labels are visually equivalent.
- Add shared approval templates for one reviewer, two independent peers, and
  a technical check followed by authorization. `caseworkctl provider add`
  prepares the matching Casework project from a BReg Action, prints missing
  BReg configuration for review, and verifies native package agreement.
- Allow a non-final stage to opt into `negativeDecisions: advise`. Negative
  findings count toward that stage's completed-decision threshold without
  settling the review; only the settling outcome and public reason reach the
  producer. The default preserves immediate negative settlement.
- Allow distinct local clients to share an access profile, so development
  sessions can exercise independent reviewers without changing the policy.
- Correct the peer version-mismatch remedy to name `--bregctl-bin`.
- Make `caseworkctl check --production` validate the exact package input
  closure offline, with an authored `provider pair` recovery for unpaired
  context providers. Complete runtime-schema secret-provider parity for every
  secret reference, and describe the bodyless pending, concealed-or-unknown,
  and expired review-result responses in OpenAPI.

- BREAKING: Casework installs its schema as a new baseline numbered version
  200, and later migrations take 201, 202, and onward. A database whose
  ledger holds any version below 200, including the version 100 that
  v0.42.0 and v0.43.0 recorded, is refused by name as a pre-1.0 schema:
  `caseworkctl plan` and `apply` report `casework.activation.beta-schema`,
  and readiness and startup refuse with the same message. Recovery: keep the
  old database with the release that wrote it, create a fresh database, and
  apply the package. Queued completion deliveries in the old database are not
  carried forward.

- `casework_review_completion_outbox` refuses a `leased` row without a
  `lease_expires_at`, through the corrected shared dispatch job shape. Apply
  this release to a fresh database.

- BREAKING: review completion delivery runs on the shared dispatch core.
  `casework_review_completion_outbox` takes the dispatch job table shape: the
  attempt count is `attempt`, a lease carries `lease_token`, and a row that
  stops without delivery ends `dead-lettered` when its attempts run out or
  `expired` when its result window closes, instead of `exhausted`. A lapsed
  lease counts as a failed attempt and waits `retryDelaySeconds`. A row whose
  destination is no longer configured stops without a send. A database
  created by an earlier release must be recreated, not upgraded: apply this
  release to a fresh database.

- Support BReg's distinct, field-limited Proposal task-grant context profile
  for current-source template subjects. Provider pairing, runtime configuration,
  and development integration require the exact authored profile and do not
  fall back to human display or review status.

## 0.43.0 - 2026-10-21

- BREAKING: checked project, runtime, and dev-client definition namespaces reject
  identifiers differing only by `-` versus `_`. Human-visible fields using the
  shared display-text contract reject prohibited Unicode controls, and
  equivalent queue and team labels produce warnings. Run the applicable checks
  before upgrading; see [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).

- Report routing errors at the authored rule or stage, without duplicate
  findings for the derived field projection or stage queue. The projection's
  field-count limit points at the policy's `routing` list.

## 0.42.0 - 2026-10-20

- Return the admitted producer ID as bounded Review acceptance metadata on
  creation and recovery, preserving the accepted JSON envelope.
- Preserve the specific provider-pair refusal and configuration path for contract,
  capability and release mismatches, with actionable diagnostics.

- Apply this release to a fresh database. Casework installs its complete
  schema as one baseline numbered version 100, above every version a pre-1.0
  release applied, and later migrations take 101, 102, and onward. A database
  whose ledger holds any version below 100 is refused by name as a pre-1.0
  schema: `caseworkctl plan` and `apply` report
  `casework.activation.beta-schema`, and readiness and startup refuse with the
  same message. A pre-1.0 binary pointed at a database this release installed
  sees version 100 and refuses it as newer than that release knows.
- A task template with `subjects` bound to a BReg-backed review policy is
  refused by name. BReg does not serve task-grant context yet
  ([#2062](https://github.com/registrystack/registry-stack/issues/2062)).
  `caseworkctl check` reports `casework.task-template.unserved-capability` at
  the template's `subjects`, and
  `casework.context-provider.unserved-capability` when the provider declares
  a capability BReg does not serve; when the provider does not declare
  task-grant context at all, the core check reports
  `casework.task-template.provider-capability` at the template's `subjects`.
  The runtime refuses to start with the same messages and fixes instead of
  a generic provider configuration error.
- A decided review task no longer disappears from
  `GET /v1/review-tasks/own-decisions` and `/v1/review-tasks/supervision`
  when its current source stops reporting the subject as reviewable, which a
  BReg Proposal does as soon as it is decided. Decided rows still require
  current source visibility. A decided task read and the history, including
  existing notes, of a settled request remain available under current Casework
  authority and retention after the source conceals its context; the task
  context route stays not found, and adding a new note still requires current
  source visibility. Claim, decide, `next`, and reads of open work still require
  the subject to be reviewable
  ([#2074](https://github.com/registrystack/registry-stack/issues/2074)).
- BREAKING: every `ReviewDecisionReceipt` names the policy `outcome` its
  decision selected; the field is required in the OpenAPI document and the
  Rust, Node.js and Python clients, and a client refuses a receipt without
  one. `outcomeLabel` stays optional.
- BREAKING: the Casework project format aligns with the cross-product
  configuration conventions. `caseworkctl check` and the runtime refuse every
  old spelling at its path, name the replacement, and point at its row in the
  format table below; there is no migration command. The served review
  policy takes the same names: `ReviewPolicy`, `ReviewPolicyClosure`, the
  served clocks and routing, and the trusted producer in its dependencies.
  The identifier-keyed maps of row F4 are a configuration shape only: served
  policies keep arrays, listed in identifier order, and reordering a map
  changes neither the served policy nor its digest. Outcomes, clock
  reminders, review policies, context providers and task templates are
  therefore listed in identifier order rather than authored order. Stages,
  routing rules and clock steps stay lists.

  | Row | Before | After |
  | --- | --- | --- |
  | F1 | subject clock `after: {elapsed: PT48H}` | `after: {hours: 48}`; exactly one of `minutes`, `hours` or `days` (24 hours) |
  | F2 | `retention: {terminalDays, accountabilityDays}` on a review policy | `retention: {terminalRetentionDays, accountabilityRetentionDays}` |
  | F3 | trusted producer `recoveryDays: N` | `retention: {receiptRetentionDays: N}`, at most 365 |
  | F4 | `accessProfiles`, `queues`, `teams`, `trustedProducers`, `calendars`, `clocks`, `reviewPolicies`, `contextProviders`, `taskTemplates`, a policy's `outcomes` and a clock's `reminders` as lists of `{id: ..., ...}` | mappings from each id to the rest of its entry, `queues: {QUEUE_ID: {label: ...}}` |
  | F5 | `type: activity` | `type: stage` |
  | F6 | `anchor: request-accepted-at`, `anchor: stage-entered-at` | `anchor: {type: request-accepted}`, `anchor: {type: stage-entered}` |
  | F7 | subject clock `completeOn: result-terminal` | removed; a subject clock completes when the result is terminal |
  | F8 | `atRisk: {workingDaysBefore: N}`, reminder `workingDaysBefore: N` | `atRisk: {before: {workingDays: N}}`, `reminders: {REMINDER_ID: {before: {workingDays: N}}}` |
  | F9 | routing `when: {activity: review}` | removed; a rule applies whenever a task is created, and one naming a `stage` matches only that stage's tasks |

  Rows F1, F2, F3, F5, F6, F7, F8 and F9 also change the served policy in
  the OpenAPI document and the Node.js and Python client types: served
  clocks carry `anchor: {type}`, `after: {hours}` or `{workingDays}`,
  `atRisk.before.workingDays` and `reminders[].before.workingDays`, no
  `completeOn`; routing conditions carry no `activity`; policy retention
  carries `terminalRetentionDays` and `accountabilityRetentionDays`; a served
  producer carries `retention.receiptRetentionDays` instead of
  `recoveryDays`. Use a fresh Casework database: pinned policy closures
  stored in the old shape are not converted.
- Correction to the v0.34.0 entry on review retention: a subject clock
  never paused across a changes-requested round. It covers one request, and
  a resubmission starts a new budget. The unused pause fields
  (`pausedMilliseconds`, `pauseStartedAt`), the `paused` clock state and its
  evaluation branch are removed, and `ElapsedBudget.dueAt` is always present.
  Use a fresh Casework database: the clock occurrence table drops `paused_at`
  and `paused_seconds`.
- BREAKING: the trusted producer's review policy list findings read
  `casework.review-producer.no-policies`, `too-many-policies`,
  `invalid-policy` and `duplicate-policy` instead of `no-kinds`,
  `too-many-kinds`, `invalid-kind` and `duplicate-kind`, and the refusal of
  a missing initiator reads "the review policy excludes its initiator". Its
  receipt retention findings read
  `casework.review-producer.receipt-retention-out-of-range` and
  `receipt-retention-exceeds-result-retention` instead of
  `recovery-days-out-of-range` and `recovery-exceeds-retention`.
- A repeated stage id or routing rule id within one review policy is
  refused by the reader as `config.duplicate-id` at the `id` of the second
  item (CFG-ID-5), before the semantic checks run. The product codes
  `casework.review-policy.duplicate-stage-id` and
  `casework.routing.duplicate-rule-id` no longer appear for a project read
  from a file. Stages and routing rules stay ordered lists. Migration: no
  file changes; a script that matches either product code must match
  `config.duplicate-id`.
- The runtime's readiness check refuses a database holding a retired
  Casework schema with the same fresh-database instruction that `migrate`
  gives, instead of reporting its migration ledger as newer than the binary.
- A stage clock whose due time falls inside a daylight-saving gap on a
  given date is due at the first instant after the gap, and one inside a
  fold at the earlier instant, so a due time that passes `check` evaluates on
  every date instead of failing at runtime.
- BREAKING: `registry_casework_core::ClockPolicyError` gains
  `Calendar { at, reason }`, which keeps the calendar's refusal and the clock
  field it concerns (such as `/reminders/due-soon/before/workingDays`) instead of
  reporting `Value`, and is no longer `Copy`. The runtime logs that reason
  before refusing a stored clock it cannot evaluate. `ClockPolicyError::Value`
  now covers only the wrong clock kind.
- `caseworkctl dev` pulls the same pinned PostgreSQL image from Docker Hub
  after ECR Public throttled hosted development journeys. Existing owned
  containers at the prior exact ECR reference remain valid.
- Review fixture display preserves JSON null where a policy permits it, such
  as optional document context fields. Configuration validation stays strict.
- BREAKING: replace source-owned WorkItems, prepared attempts and source actions
  with one ReviewPolicy/ReviewRequest/ReviewTask/Decision/ReviewResult model.
  Requests select a policy by ID, with an optional exact version and digest;
  accepted requests retain the provider's concrete binding. Context uses `mode`
  `submitted` or `current-source`. There is no source mutation authority or
  retired HTTP/CLI compatibility surface. Use a fresh Casework database;
  retained legacy schemas are refused before mutation, not converted or erased.
- Keep multi-stage review, independent reviewer thresholds, staffing, bounded
  task grants, pinned clocks, audited recovery and retention on ReviewTask.
  Current-source providers expose only purpose-specific read capabilities.
- Pair native BReg Proposal context through `caseworkctl provider pair`. BReg
  consumes the correlated result and applies under its own current authority.
- Refresh canonical, standalone and advanced examples, typed CLI reports,
  generated contracts and adopter/operator documentation.
- Export the shared review submission digest helper through Node and Python
  clients so producers can use exact admission and recovery without implementing
  the protocol canonicalizer.
- BREAKING: task list, next-task and holdings reads complete their bounded scan
  before sorting and paging, including unfiltered queues. They refuse an
  exhausted candidate or source-read budget with `review.query-too-broad`
  instead of returning a partial page. Defaults are 100 candidates, 25 source
  reads and 2000 ms. Page size and reference filtering do not reduce the scan;
  size the policy for the expected query or narrow its queue or exact subject.
  Supervision and own decisions retain their partial-page contract.
- Caseload preview and apply intentionally move the complete claimed set for
  one officer, optionally in one queue, with a cap of 100 tasks. They accept no
  subset or continuation. Individual task assignments remain separate operations.
  Supervisory discovery intentionally omits holder identities and due dates;
  it does not replace a team holdings board.
- A caseload or clock recompute preview must be applied within 15 minutes.
  An applied preview answers the same result to a retry with the same preview
  for 24 hours, even after a Directory change, so a lost apply response is
  recoverable.
- Authorized ReviewTask reads and supervisory rows expose optional
  `staffingDiagnostic: no-cover-available` after an assignment or absence
  recompute finds no eligible cover. Responsibility changes and task closure
  clear the notice. Remove the unused `AssignmentContext` client export.
- BREAKING: every decided ReviewResult names the policy outcome it settled
  on. `outcome` is required on approved, rejected, changes-requested and
  answered results and absent on cancelled and superseded ones, and approval
  decision receipts carry the selected outcome. Upgrade Casework and every
  review producer, including BReg, in the same release: a 0.41 producer
  refuses approved results that name an outcome, and a current producer
  refuses a 0.41 approved result that names none.
- BREAKING: clients sending an approve without an outcome
  (`{"type":"approve"}`) are refused with 400 `request.invalid`, validation
  path `$.outcome`, reason `outcome-not-declared`, and the
  `Registry-Casework-Validation-Allowed` header listing the policy's approval
  outcomes. Send one of those identifiers, for example
  `{"type":"approve","outcome":"approved"}`. Policies with
  `purpose: approval` must declare their approval outcomes (`settlement:
  approved`); `caseworkctl check` refuses one that declares none.
- BREAKING: every review policy outcome declares `publicReason: required`,
  `optional` or `none`, with no default. A decision may carry a bounded
  `publicReason` (at most 2000 UTF-8 bytes), which the producer receives on
  the ReviewResult for release to the subject's owner. The private `reason`
  stays in the accountability record, and the audit journal records only
  `publicReasonGiven`. A missing required reason is refused with
  `public-reason-required`, one an outcome does not accept with
  `public-reason-not-declared`, one over the bound with
  `maximum-bytes-exceeded` and a blank or control-character one with
  `text-invalid` at `$.publicReason`; the OpenAPI schema publishes the
  2000-byte bound.
- BREAKING: every approval in one stage names the same outcome. An approval
  naming another outcome than an earlier approval in its stage is refused
  with 400 `request.invalid`, validation path `$.outcome`, reason
  `approval-outcome-differs`, and the `Registry-Casework-Validation-Allowed`
  header naming the outcome already chosen: approve with that outcome, or
  request changes or reject. The final stage settles the request with that
  outcome and the public reason of the approval that meets its threshold;
  earlier stages' outcomes and reasons, and other approvers' public reasons,
  are kept for accountability and not released.
- BREAKING: a private `reason` over its 2000-byte bound is refused with
  `maximum-bytes-exceeded` at `$.reason` instead of `text-invalid`, so the
  refusal names the bound; a blank or control-character reason still answers
  `text-invalid`.
- The Rust client refuses a review-task, holdings, own-decision, supervisory
  or directory-target page whose `status` is `budget-exhausted` or
  `source-unavailable` but which carries no `nextCursor`, as a malformed
  response. The runtime always sends a continuation with a page that stopped
  early; without one a caller could only restart and repeat the same partial
  page.

- `authentication.oidc.revokedKeyIds` lists up to 128 key identifiers Casework
  refuses immediately, even while the key stays in the issuer's key set; the
  list refuses them locally and does not revoke them at the issuer.
  `authentication.oidc.maximumTokenLifetimeSeconds` bounds a token's `iat` to
  `exp` interval to 1 through 7200 seconds. Omitting either keeps the existing
  acceptance rule.

## 0.41.0 - 2026-10-13

- BREAKING: the published `registry-stack-client` Python package, which carries
  the Registry Casework client, requires Python 3.11 or later: its
  `Requires-Python` is `>=3.11` (was `>=3.10`), and its wheels are built
  against the Python 3.11 stable ABI and named `cp311-abi3` (was `cp310-abi3`).
  Python 3.10 is no longer supported. Migration: run Python 3.11 or later.

- BREAKING: the published `@registrystack/client` Node.js package, which
  carries the Registry Casework client, requires Node.js 24.11.0 or later: its
  `engines.node` is `>=24.11.0` (was `>=22.12.0`). Node.js 22 is no longer
  supported. Migration: run Node.js 24.11.0 or later.
- BREAKING: `casework migrate` and `caseworkctl db` are no longer subcommands.
  Each is refused as an unrecognized subcommand with exit 2, without the
  sentence naming its replacement, and `caseworkctl --format json` reports
  `usage.invalid` where it reported `usage.removed-command`. Migration: apply
  database changes with `caseworkctl plan --runtime-config FILE` then
  `caseworkctl apply --runtime-config FILE`.
- BREAKING: the refusal code `casework.package.retired-manifest` is removed. A
  package root that holds `casework.package.json` is refused as any file the
  package does not list: `casework.package.invalid` names it as an extra file,
  or `casework.package.unexpected-contents` when `SHA256SUMS` lists it. A
  `package.expectedDigest` that pins another digest is checked before the
  contents and is reported first, as `casework.package.digest-mismatch`.
  Migration: rebuild the package with `caseworkctl package`.
- BREAKING: `caseworkctl dev` removes a database volume only when the volume
  carries the session's ownership label. A volume with no label is refused
  even when the session's own container mounts it. Every session v0.40.0
  started labels its volume. Migration: remove an unlabeled
  `casework-dev-<identifier>` volume with `docker volume rm`.
- BREAKING: the Base Registry Engine source adapter refuses a stored discovery
  cursor that is a bare continuation naming no request entity, as it refuses
  any malformed cursor. A source with one request entity resumed from one
  before. Every cursor v0.40.0 stored names its entity. Migration: none for a
  database v0.40.0 created.
- `caseworkctl source add` preserves exact `testBindings` claim variants when
  adding a default BReg local client for the same profile. Automatic executor
  inference selects only the default service client; explicit executor bindings
  may still name a test-bound variant. Duplicate defaults and duplicate
  journey-step bindings are refused before any file is written.
- Source pairing accepts authority endpoint spellings that join to the same
  Casework review API, including equivalent trailing slashes, while preserving
  the authored spelling. Different destinations and authority bindings still
  require explicit correction.
- `caseworkctl source add` also drives the same-version `bregctl explain
  access` and writes the generated `casework-reader` access profile with the
  BReg project's one compiled `principalClaim`, where it always wrote
  `registry_principal`. For `sub`, the generated local reader client declares
  no subject claim, because the issuer supplies the verified subject. A
  project with no authenticated grant keeps `registry_principal`. Before it
  reads or writes the registry file, `source add` refuses a project whose
  grants name more than one `principalClaim`, and an access report that
  carries a `claimContractError` or a malformed `principalClaims` list. A
  registry with mixed principal claims was already refused when its BReg
  runtime started, so no pairing that ran before is refused now. If affected,
  align every entity profile and action grant, including a `casework-reader`
  profile an earlier `source add` wrote with `registry_principal`, to one
  `principalClaim`, then repeat `source add`. The local human reviewer bridge
  is unchanged: a reviewer profile still authenticates its principal through
  `registry_principal`.
- Task templates may opt into `authorizationMode: deferred` for delayed
  work, with a `lifetimeSeconds` of at most 604800 (seven days). An omitted
  mode stays `immediate`, with its 900-second ceiling. The preview, the
  grant view, the Rust client (`TaskAuthorizationMode`), and the Node.js and
  Python clients (`authorizationMode`) carry the mode, which they omit for an
  immediate grant; approval still names only the template id and version. A
  deferred review grant pins the task's assignment generation, so a release,
  reassignment, queue move, absence-cover change, decision, or completion
  ends it and a later reclaim does not revive it; a draft revision does not.
  Deferred grants cannot carry Evidence bounds: `caseworkctl check` reports a
  deferred template with bounds of type `evidence` as
  `casework.task-template.deferred-evidence`, the project schema refuses it,
  and the task authority signs no assertion for such a grant. A deferred
  grant reaches the Base Registry Engine, which checks fresh grant status
  before it writes, or a Scheduling deployment that configures
  `taskGrantStatus`. See `products/casework/TASK_GRANTS.md`.
- Migration 0022 replaces the check constraints `casework_task_grants_check`
  and `casework_review_task_grants_check` with
  `casework_task_grants_authorization_window` and
  `casework_review_task_grants_authorization_window`, which bound a grant's
  expiry by its template's mode: 900 seconds immediate, 604800 seconds
  deferred. It adds `casework_review_tasks.assignment_generation` and the
  `BEFORE UPDATE` trigger `casework_review_assignment_generation`, which
  increments it when the state, queue, holder, assignment owner, assignment
  kind, or absence ids of a review task change. The migration scans the
  three tables under an exclusive lock to validate the constraints and
  rewrites none of them. The trigger then runs on every update of a review
  task, draft revisions included: it writes no extra row version and adds
  eight bytes to each row.
- BREAKING: `caseworkctl dev` reports five configuration refusals by their
  own codes and exits with status 1, where it reported each as
  `caseworkctl.operational-failure` and exited with status 3:
  `caseworkctl.dev.integrations-invalid` at
  `dev-clients.yaml:/integrations`, `caseworkctl.dev.shared-client-mismatch`
  at `dev-clients.yaml:/clients`,
  `caseworkctl.dev.shared-task-authority-mismatch` at
  `dev-clients.yaml:/integrations/taskAuthority`,
  `caseworkctl.dev.source-binding-invalid` at
  `dev-clients.yaml:/integrations/sources`, and
  `caseworkctl.dev.borrowed-principal-invalid` at
  `casework.yaml:/accessProfiles/principalClaim`. Each suggests the
  correction and keeps the underlying cause out of the report. Migration: a
  script that read exit status 3 for these refusals reads status 1 and the
  code.
- BREAKING: `caseworkctl dev` refuses a session that borrows another
  project's issuer when a Casework access profile uses `principalClaim: sub`,
  as `caseworkctl.dev.borrowed-principal-invalid`: in a borrowed session
  `sub` names the issuer owner's subject, not the Casework principal.
  Migration: use a stable claim such as `registry_principal` in every access
  profile and register it for each client in both projects'
  `dev-clients.yaml`.
- BREAKING: `CaseworkTaskAssertionSource` in the Rust client, which
  `registry-stack-client` re-exports, reports a Casework 4xx answer to an
  assertion request other than 408 and 429 as an invalid credential
  (`TokenError::Invalid`, kind `invalid-credential`) with fixed text, where
  it reported every failure as `unavailable`. An expired, revoked, or absent
  grant is such a refusal, even when its problem body is malformed. A 408,
  429, or 5xx answer stays `unavailable`, a transport failure keeps its
  transport kind, and the source still sends the assertion request once.
  Migration: treat `invalid-credential` as a refusal that needs a new
  approval, and stop retrying it.
- `caseworkctl dev start` pulls its PostgreSQL image from the Docker
  Official Images mirror `public.ecr.aws/docker/library/postgres` at the
  same digest, and its help names that reference. An egress allowlist for
  local development must admit `public.ecr.aws`. A retained session
  container on the Docker Hub `postgres:17.11` reference at that digest is
  still accepted.

## v0.40.0 - 2026-10-11

- Reviewers can filter active review tasks with
  `ownership=assigned-to-me` or `ownership=unclaimed`. The filter runs before
  pagination and grants no authority: current membership, queue service,
  pinned deciding profile, and source visibility still control each row.
- A decided single-task read carries `decidedByCaller` and, for the current
  decision author's exact issuer-qualified principal, a minimal
  `decisionReceipt`. The receipt retains the pinned policy, decision type,
  selected outcome and its decision-time label where required, and time. It
  excludes the private reason and structured producer result.
- `GET /v1/review-tasks/own-decisions` lets an eligible human reviewer discover
  their retained decisions after sign-in, optionally filtered by queue.
  Discovery and own receipts end at terminal result expiry or erasure.
- `GET /v1/review-tasks/supervision` lets current Supervisors discover active
  and retained terminal tasks in supervised queues, including exact
  `requestId` lookup. Its holder-free rows grant no deciding authority and
  release no submitted context, private reason, or producer result.
- Review accountability retains the exact configured outcome and its pinned
  decision-time label through the accountability window, independently of
  terminal result retention. Reading it keeps the existing audited Supervisor
  authority boundary.
- Reviewer, own-decision, and Supervisor continuations bind the caller,
  profiles, view, filters, and current authority. Expiring opaque checkpoints
  preserve bounded scan progress past undisclosed candidates. An expired,
  erased, mismatched, or unauthorized anchor answers
  `410 review.result-expired`; restart without a cursor.

- Execution attempts reserve and release their leases on the PostgreSQL
  clock used by recovery and settlement. Host clock skew no longer leaves a
  finished attempt's lease temporarily live or changes its reservation length.

v0.40.0 does not upgrade v0.39.0 state in place; apply to a new database.
Fresh installation creates the current schema directly, without conversion
or discard of earlier rows.

- Runtime file flags use the help text "Runtime configuration file" and
  show `ABSOLUTE_FILE` wherever an absolute input path is required.

- BREAKING: `caseworkctl simulate` takes its file as `--simulation FILE`
  (was `--fixture FILE`): the command reads a `CaseworkSimulation`, and a
  fixture is the other file kind `caseworkctl test` runs. There is no alias,
  so `--fixture` is a usage error. Migration: replace `--fixture` with
  `--simulation` in every script that runs `caseworkctl simulate`.
- BREAKING: the Node.js and Python clients write five error words in
  kebab-case (CFG-NAME-2): kind `invalid-request` (was `invalid_request`);
  the protocol failures `header-bounds`, `trace-context`, and `media-type`
  (were `header_bounds`, `trace_context`, `media_type`); and the transport
  kind `response-too-large` (was `response_too_large`). Migration: change
  what a consumer of a client error compares. No file an adopter writes
  changes.
- BREAKING: the lifecycle hook `caseworkctl source add` writes into a Base
  Registry Engine project tags its handler by `type`:
  `handler: {type: url, destinationId: casework}` (was `kind: url`), because
  the Base Registry Engine of this release refuses `kind` there by name. In a
  project an earlier release paired, rename `kind` to `type` in the handler
  of each `casework-lifecycle-v1-<entity>` hook, or repeat `caseworkctl
  source add --apply`, then build the registry package again.
- BREAKING: the source action that sends a subject back for correction is
  named `request-correction` where it was `request_correction`
  (CFG-NAME-2). It is the one action name Casework gives a meaning of its
  own: when it completes, the officer's reason and flagged fields are
  retained as the correction context of the work item. The name appears as
  `actions[].operation` of a work item, the `operation` of a decision and
  of its attempt, and `detail.operation` of an item history entry. There is
  no alias: `request_correction` is still a valid action name and is
  executed as an ordinary action that retains no correction context. The
  Base Registry Engine adapter does not offer the action, so a deployment
  that uses no other adapter is unaffected; another adapter names it with
  `OperationName::REQUEST_CORRECTION`. No schema migration rewrites a stored
  action name: v0.40.0 does not upgrade v0.39.0 state in place; apply to a
  new database. Audit records are not rewritten. Migration: update the
  adapter and its callers. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- The name of a source action follows the local identifier grammar
  (CFG-ID-1): a lowercase letter, then at most 63 lowercase letters,
  digits, underscores, or hyphens. A hyphen is the one character newly
  admitted, so a source adapter may offer a kebab-case operation and a
  caller may send one as the `operation` of a decision. Every name that was
  accepted is still accepted, and a name outside the grammar is still
  refused as `request.unprocessable`. The `OperationName` pattern in the
  OpenAPI document is `^[a-z][a-z0-9_-]{0,63}$`.
- BREAKING: a registry operation a task template lists under
  `bounds.permissions[].operations` is a local identifier (CFG-ID-1): a
  lowercase letter, then at most 63 lowercase letters, digits, underscores,
  or hyphens, where it was any run of lowercase letters and underscores. A
  kebab-case operation such as `apply-request` is accepted, and so is every
  snake_case name that starts with a letter. A name that starts with an
  underscore or is longer than 64 characters, which was accepted, is refused
  as `casework.task-template.invalid-operation` at its own pointer, as every
  other value outside the grammar still is. Casework copies the listed
  operations into the task assertion unchanged; the registry still decides
  what each one permits. Migration: none for a template whose operations
  start with a letter and fit in 64 characters; otherwise write the name the
  registry declares. See [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: the clock, staffing, inbox, paging, and caseload words are
  kebab-case (CFG-NAME-2). The `state` of a clock occurrence is
  `verification-pending` or `source-facts-missing` where it was
  `verification_pending` or `source_facts_missing`;
  `assignment.staffingDiagnostic` is `no-cover-available`; the
  `assignmentKind` of a review assignment entry is `absence-cover`; the
  `status` of a page is `budget-exhausted` or `source-unavailable`; the
  `result` of an item of a caseload move is `not-visible`, `not-eligible`,
  or `attempt-in-progress`; the `view` of `GET /v1/work-items` is
  `my-teams`, `team-holdings`, or `completed-by-me`; and the `purpose` of
  `GET /v1/directory/targets` is `absence-person` or `absence-cover`. A
  request naming a view or a purpose in the old spelling is refused. The
  OpenAPI document, the Rust client, and the Node.js and Python
  declarations carry the new values. Fresh creation defines the constraints
  and partial indexes with the new words; no stored clock, staffing, history,
  replay, or cursor value is rewritten. v0.40.0 does not upgrade v0.39.0
  state in place; apply to a new database. Update callers that send or compare
  these values. See [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md),
  "Protocol words".
- BREAKING: the history, event, and audit words are kebab-case (CFG-NAME-2).
  The `kind` of a work item history entry (`caseload-moved`, `draft-saved`,
  `task-approved`, `task-revoked`, `task-invalidated`, `attempt-reserved`,
  `attempt-uncertain`, `action-completed`, `attempt-settled`,
  `clock-reminder`, `clock-step-applied`, `clock-recomputed`), the `kind` of
  a review history entry (`request-created`, `review-created`,
  `review-decided`, `review-settled`, `review-cancelled`,
  `review-superseded`, `stage-advanced`, `task-assigned`, `task-claimed`,
  `task-delegated`, `task-released`, `task-draft-saved`,
  `task-absence-reconciled`, `task-grant-approved`, `task-grant-revoked`,
  `task-grant-invalidated`), the directory event kinds
  (`directory-bootstrapped`, `team-updated`, `absence-created`,
  `absence-updated`, `absence-deleted`), and every audit event name built
  from one of them (`casework.review-decided`) were spelled with
  underscores, as were the audit events `casework.holiday-revision-created`,
  `casework.review-accountability-read`, `casework.review-note-added`,
  `casework.source-retention-erased`, and `casework.package-activated`. The
  `outcome` of a settled attempt is `not-applied` in its history entry and
  in the `caseworkctl attempt settle` report, and a release Casework records
  during reconciliation gives its `reason` as `source-observation` or
  `directory-membership-changed`. The OpenAPI document, the Rust client, and
  the Node.js and Python declarations carry the new values. Fresh creation
  defines the task invalidation function and its index with the new word;
  no stored history, event, or replay response is rewritten. Audit records
  already written keep their spelling. v0.40.0 does not upgrade v0.39.0 state
  in place; apply to a new database. Update callers that compare a history
  `kind` or select audit records by event name. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md), "Protocol words".
- BREAKING: the validation reason of a refused review submission is
  kebab-case (CFG-NAME-2). The `Registry-Casework-Validation-Reason`
  response header, the `validation.reason` member the Rust, Node.js, and
  Python clients expose, and the reason `registry-review-client` reads carry
  `schema-mismatch` where they carried `schema_mismatch`, and the other
  thirteen reasons the same way. A client of the previous release does not
  know the new words and reports a refused submission as a protocol failure,
  so upgrade the client with the runtime. Nothing stored holds a reason, so
  nothing is migrated. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md), "Protocol words".
- BREAKING: the words `caseworkctl` prints in its JSON reports are
  kebab-case (CFG-NAME-2). `caseworkctl lifecycle` respells nine event ids
  (`attempt_reserved` is `attempt-reserved`, `observe_waiting_applicant` is
  `observe-waiting-applicant`, `record_decision` is `record-decision`,
  `advance_stage` is `advance-stage`, and the other five the same way) and
  the review state id `changes-requested`, in the transition table and in
  every layer's `events` list. `caseworkctl check` reports `queueMode` as
  `first-match` and `sourceDescription` as `pending-source-add`;
  `caseworkctl source add` reports a planned change's `operation` as
  `ensure-exact`; and a diagnostic about something that is not a document
  names its `artifact` as `runtime-dependency`, `runtime-configuration`,
  `authoring-input`, `operator-action`, `command-arguments`, or
  `dev-session`. No file, HTTP response, or stored row carries one of these
  words, so nothing is migrated: update a script that compares one. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md), "Protocol words".
- BREAKING: the review protocol words are kebab-case (CFG-NAME-2), in every
  place Casework writes one. `changes_requested` is `changes-requested` as
  the `lifecycle` of a review request, the `status` of a review result, and
  the `type` of a reviewer's decision; `already_terminal` is
  `already-terminal` as the `outcome` of a cancel response;
  `binding_changed` is `binding-changed` as the `bindingStatus` of a review
  task context; and the `transition` in the `detail` of a `review-decided`
  history entry is `changes-requested` or `stage-advanced`. A request that
  sends the decision type in the old spelling is refused as
  `request.unprocessable`: there is no alias. The OpenAPI document, the Rust
  clients, and the Node.js and Python declarations carry the new values.
  Fresh creation defines the constraints with the new words. No stored
  request, decision, result, accountability, history, or replay response is
  rewritten. Audit records already written keep their spelling. v0.40.0 does
  not upgrade v0.39.0 state in place; apply to a new database. Update callers
  that compare these values. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md), "Protocol words".
- BREAKING: `caseworkctl lifecycle` spells the `id` of every enforcement
  layer in lowercase kebab-case, as `bregctl explain lifecycle` spells its
  own: every underscore became a hyphen, so `caller_authentication` is
  `caller-authentication` and `lifecycle_transition` is
  `lifecycle-transition`. All 21 ids changed, 11 on the `occurrence`
  lifecycle and 11 on `review-request`, which share
  `caller-authentication`; the release note lists each one. The ids are
  printed by this command alone: no authored file, HTTP response, or stored
  row carries one. The event ids under `events` and the review state id
  `changes-requested` are respelled by the report words entry above.
- BREAKING: `caseworkctl check` and `caseworkctl init` no longer print every
  member of their report in the human format. A clean `check` prints its
  outcome line, `project:`, `runtime config:` when a runtime file was given,
  `profile:`, each warning, and the summary line `N errors, M warnings in K
  files`; the `status:`, `effective:`, `networkAccess:`, and
  `databaseAccess:` lines are gone. `init` prints `created:` with the
  project directory, one indented line for each entry it wrote, and a
  `next:` line; the `init succeeded.` line and the `template:`, `project:`,
  `created:` list, and `next:` list lines are gone. `--format json` is
  unchanged and carries every member. A script that read one of the removed
  lines reads the same member from `--format json`.
- `caseworkctl check` and `caseworkctl test` tell a file under `fixtures/`,
  `simulations/`, or `simulations/holiday-sets/` that lacks its envelope the
  header its directory holds: the suggested action of
  `config.missing-envelope` reads, for a simulation, "Start the file with
  `apiVersion: id.registrystack.org/formats/casework/simulation/v1alpha1` and
  `kind: CaseworkSimulation`." It named the three kinds and no `apiVersion`.
  The code, the pointer, and the exit status are unchanged.
- BREAKING: the source description `caseworkctl source add` writes under
  `sources/` carries `apiVersion:
  id.registrystack.org/formats/casework/breg-source-description/v1alpha1` and
  `kind: CaseworkBregSourceDescription` (CFG-ENV-2, CFG-ENV-3), and lists
  every paired entity in `requests`, one entry for a source with one entity.
  It carried `registry.registrystack.org/casework-source-description/v1alpha1`
  with a single `request` member, or `.../v1alpha2` with `requests`, under
  `kind: BRegCaseworkSourceDescription`. A description under either earlier
  `apiVersion` is refused: `caseworkctl check` and `caseworkctl package`
  report `config.retired-api-version` at the source's `description`, and the
  runtime refuses a package that carries one as
  `casework.package.source-description-mismatch`. No reader accepts the
  earlier shape. Import each source again: move `sources/SOURCE_ID.json`
  aside, run `caseworkctl source add BREG_PROJECT --project DIR --source-id
  SOURCE_ID --apply`, then `caseworkctl package`, `caseworkctl plan`, and
  `caseworkctl apply`. The description's digest is part of the source binding
  generation, so plan reports the source's generation as changed and apply
  rebinds its stored state; plan refuses while a source attempt is pending or
  uncertain under the previous generation. No HTTP response member changes.
  A related pointer into a one-entity description now reads `/requests/0/...`
  where it read `/request/...`.
- BREAKING: `accessProfiles[].id`, `queues[].id`, `reviewProducers[].id`, and
  `taskTemplates[].id` in `casework.yaml` are local identifiers (CFG-ID-1,
  `^[a-z][a-z0-9_-]{0,63}$`). An access profile id and a review producer id
  accepted letters, digits, `-`, `_`, `.`, and `:` up to 128 bytes; a queue
  id and a task template id accepted letters, digits, `-`, `_`, and `.` up to
  128 bytes. An id outside the grammar is refused by the reader as
  `config.invalid-value` at the id's own pointer. The HTTP bounds on the
  `Registry-Casework-Profile` header and on a queue id in a directory request
  are unchanged; a name outside the grammar now selects nothing. Stored rows
  keep the id they were written under and no migration respells them.
  Migration: an id inside the grammar needs no change. To rename one, let the
  work stored under it finish, rename it and every reference to it, then
  package, plan, and apply; `caseworkctl plan` refuses a package that would
  strand in-flight work under a queue, an access profile, or a review
  producer it no longer declares. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: activation refuses a policy package that no longer declares the
  review producer of an in-flight review. A review request keeps the id of
  the producer that submitted it, and that producer reads, cancels, and
  receives the result of it only under that id, so a package that removed or
  renamed the producer left those reviews with no caller. `caseworkctl plan`
  and `caseworkctl apply` refuse it as `casework.activation.stranded-work`
  at `runtime.yaml:/package/acknowledgeStrandedWork`, naming the producer id
  and the number of in-flight reviews, never a subject; the runtime repeats
  the refusal before it listens and `caseworkctl doctor` reports it under its
  `pinnedWork` check. A review is in flight while it is under review; one
  that reached a result or was cancelled or superseded is not counted. The
  closed `reason` of a conflict in the `PlanReport`, `ApplyReport`, and
  `DoctorReport` contracts gains `producer-removed`, with the `producer` and
  `reviews` members. Migration: let the reviews the producer submitted reach
  a result under the earlier package before removing or renaming it, or set
  `package.acknowledgeStrandedWork` to the digest the refusal names.
- BREAKING: the settlement of a review outcome that asks for changes is
  `changes-requested` (CFG-NAME-2), where it was `changes_requested`. The
  old value under `reviewKinds[].outcomes[].settlement` in `casework.yaml` is
  refused as `config.unknown-variant`. The same spelling is the digest input
  of the review kind's policy and is returned in `outcomes[].settlement` by
  `GET /v1/review-kinds`, `GET /v1/review-kinds/{kind_id}`, and the
  `policySnapshot` of `GET /v1/review-tasks/{task_id}/context`; the client
  types follow. The policy digest of a review kind that declares such an
  outcome changes. A stored policy snapshot in the old spelling is not
  read: v0.40.0 does not upgrade v0.39.0 state in place; apply to a new
  database. The request lifecycle, the result status, and the
  decision type are respelled by the review protocol words entry above.
  Migration: respell the
  value in `casework.yaml` without changing the review kind's `version`,
  then package, plan, and apply. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: the two waiting states of a work item are kebab-case
  (CFG-NAME-2): `waiting-applicant` (was `waiting_applicant`) and
  `waiting-application` (was `waiting_application`). An old value under
  `taskTemplates[].itemStates` in `casework.yaml` is refused as
  `config.unknown-variant`. The same spelling is stored and returned as the
  `state` of a work item in every response that carries one, printed as
  `itemState` by `caseworkctl attempt`, and listed by `caseworkctl
  lifecycle`; the client types follow. Fresh creation defines the new values
  directly. No stored work item, template, or grant is rewritten. v0.40.0
  does not upgrade v0.39.0 state in place; apply to a new database. Respell
  the two values in `casework.yaml` without changing a template's `version`,
  then package, plan, and apply. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: a clock in `casework.yaml` is tagged by `type` (CFG-ID-7), where
  the member was `scope`, and its four values are kebab-case (CFG-NAME-2):
  `first-submitted-at` (was `firstSubmittedAt`), `review-completed` (was
  `reviewCompleted`), `awaiting-applicant` (was `awaitingApplicant`), and
  `stage-entered-at` (was `stageEnteredAt`). `scope` is refused as
  `config.removed-key` at `/clocks/N/scope`, naming `type`, and each old
  value as `config.unknown-variant`. The same spelling is stored, digested,
  and returned in the `clocks` member of `GET /v1/casework`; the client
  types follow. A stored clock in the old spelling is not read: v0.40.0
  does not upgrade v0.39.0 state in place; apply to a new database.
  Migration: rename `scope` to `type` and respell the four
  values in `casework.yaml`, then package, plan, and apply. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `authentication.oidc.allowedClients` in `runtime.yaml` is
  required (CFG-EMPTY-2) and takes `unrestricted` or a list of at least one
  client, none repeated (CFG-ID-6). On development loopback an omitted member
  or `[]` admitted every client; both are now refused when the file is read,
  as `config.missing-key` at `/authentication/oidc` and `config.invalid-value`
  at `/authentication/oidc/allowedClients`, and a repeated client is refused
  as `config.duplicate-item` at the repeated item.
  `casework.runtime.allowed-clients-required` now answers `unrestricted`
  outside development loopback or beside a `taskAuthority`. `caseworkctl
  init` and the maintained examples write `allowedClients: unrestricted`.
  Migration: list the clients that call the deployment, or write
  `allowedClients: unrestricted` on development loopback, and write a
  repeated client once. See [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `casework.yaml` names the project in a top-level `project`
  block (CFG-ENV-6), where the block was called `casework`, and `project.id`
  is a local identifier (CFG-ID-1), where it was any non-empty text. The old
  key is refused as `config.removed-key` at `/casework`, naming `project`.
  Migration: rename `casework` to `project`, rewrite `project.id` if it is
  not a lowercase letter followed by at most 63 lowercase letters, digits,
  underscores, or hyphens, then package, plan, and apply. See
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: five `caseworkctl` reports respell values in kebab-case
  (CFG-NAME-2) and type their identifiers (CFG-ID-1). `plan` writes
  `databaseIdCheck: not-recorded` (was `notRecorded`); `lifecycle` names the
  review machine `review-request` (was `review_request`); `simulate` writes
  the source record identifier as `subject.recordId` (was `subject.id`);
  `source add` writes `activation: not-performed` (was `not_performed`);
  `test` writes `proofBoundary: offline-synthetic` (was `offline_synthetic`).
  `PlanReport.schema.json` has one refusal variant, which carries the plan
  when `status` is `refused` (CFG-ID-7); the report shape is unchanged.
  Migration: a script that reads one of these values or `.subject.id` reads
  the new spelling; no file an operator writes changes.
- BREAKING: `authentication.oidc.assertionIssuers` in the runtime file
  refuses a client written with an empty issuer list (CFG-EMPTY-2), as
  `config.invalid-value` at `/authentication/oidc/assertionIssuers/<client>`;
  the runtime schema declares `minItems: 1` on the list. Migration: remove
  the client from `assertionIssuers`, or list its issuers. A client that is
  not listed may exchange from no authority, which is what the empty list
  meant.
- BREAKING: `accessProfiles[].requiredScopes` in `casework.yaml` is a set
  (CFG-ID-6). A scope listed twice in one profile, which was accepted, is
  refused by the reader as `config.duplicate-item` at the second occurrence,
  and the project schema declares `uniqueItems`. Migration: delete the
  repeated scope.
- A repeated id in one of the eight named lists of `casework.yaml`
  (`accessProfiles`, `queues`, `sources`, `reviewKinds`, `reviewProducers`,
  `calendars`, `clocks`, `taskTemplates`) is refused by the reader as
  `config.duplicate-id` at the `id` of the second item (CFG-ID-5), before the
  semantic checks run. The product codes (`casework.queue.duplicate-id` and
  its seven siblings) no longer appear for a project read from a file.
  Migration: no file changes; a script that matches the product code must
  match `config.duplicate-id`.
- BREAKING: the identifiers `casework.yaml` declares are local identifiers
  (CFG-ID-1, `^[a-z][a-z0-9_-]{0,63}$`). The id of a calendar, a clock, a
  clock reminder, a clock step, a review kind, a review stage, a review
  outcome, and a routing rule, and a routing field name under
  `when.fields`, now also accept `_`. A source `id` and a request
  `target.id`, which accepted any non-empty string, are held to the same
  grammar, the one `runtime.yaml` holds a `sources` key to. A claim name
  under `taskTemplates[].subjects` is typed as an external identifier and
  keeps its bound of letters, digits, `-`, `_`, and `.` up to 128 bytes. A
  malformed id is refused by the reader as `config.invalid-value` at the
  id's own pointer. The published HTTP contract follows: the identifier
  pattern of the OpenAPI document accepts `_`. Migration: rewrite a source
  id or a target id that is not a local identifier, then package, plan, and
  apply; no other file changes. The step is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under "Stable move".
- BREAKING: `casework.yaml` carries the format identifier as its
  `apiVersion` (CFG-ENV-2):
  `id.registrystack.org/formats/casework/project/v1alpha1`, where it was
  `registry.registrystack.org/casework/v1alpha1`. `kind` and every other
  member are unchanged. The old value is refused as
  `config.retired-api-version` at `/apiVersion`, and the diagnostic names
  the new one. Migration: write the new `apiVersion`, then run
  `caseworkctl package`, `caseworkctl plan`, and `caseworkctl apply`,
  because the header is part of the packaged policy. The step is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under "Stable move".
- BREAKING: each `caseworkctl --format json` report names its own format
  (CFG-ENV-2, CFG-ENV-3). `apiVersion` is
  `id.registrystack.org/formats/casework/<report>/v1alpha3`, such as
  `.../casework/check-report/v1alpha3`, where every report carried
  `registry.registrystack.org/caseworkctl/v1alpha3`, and `kind` carries the
  product's name: `CheckReport` is `CaseworkCheckReport`, and so on for all
  21 reports. Every other member, the schema file names, and the schema
  `$id` values are unchanged. Migration: a script that selects a report by
  `kind` or checks `apiVersion` matches the new values; the table is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under "Stable move".
- BREAKING: the keys of three id-keyed `runtime.yaml` maps are typed
  (CFG-ID-1, CFG-ID-2). A key under `sources` is a local identifier
  (`^[a-z][a-z0-9_-]{0,63}$`), the grammar `casework.yaml` already holds a
  source id to. A key under `reviewCompletionDestinations` or
  `taskAuthority.statusClients` is kept as written and is 1 to 512
  characters without control characters. A malformed key is refused as
  `config.invalid-value` at the key's own pointer. Migration: none for a
  file the runtime started with; rewrite an empty, over-long, or
  control-character key. The step is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under "Stable move".
- BREAKING: four `runtime.yaml` keys take the names the conventions give a
  retention period, an attempt timeout, and a retry delay (CFG-NAME-5):
  `audit.retainDays` is `audit.retentionDays`,
  `sources.<id>.requestTimeoutMilliseconds` is
  `sources.<id>.attemptTimeoutMilliseconds`, and under
  `reviewCompletionDestinations.<id>`, `timeoutMilliseconds` is
  `attemptTimeoutMilliseconds` and `retrySeconds` is `retryDelaySeconds`.
  Values, units, defaults, and bounds are unchanged. Each old key is refused
  as `config.removed-key`, naming its replacement. Migration: rename the
  keys; the step is in [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under
  "Stable move".
- BREAKING: `runtime.yaml` carries `apiVersion:
  id.registrystack.org/formats/casework/runtime/v1alpha1`, the format
  identifier every other Registry Stack file uses, where it carried
  `registry.registrystack.org/casework-runtime/v1alpha1`. The old value is
  refused as `config.retired-api-version` at `/apiVersion`, naming the new
  one; `kind: CaseworkRuntimeConfig` is unchanged. Migration: replace the
  `apiVersion` line; the step is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under "Stable move".
- BREAKING: `authentication.oidc.jwksSource` in `runtime.yaml` is tagged by
  `type`, where it was tagged by `kind`: `jwksSource: {kind: static, ...}`
  becomes `jwksSource: {type: static, ...}`. The values `discovery`, `uri`,
  and `static` are unchanged. `kind` is refused as `config.removed-key` at
  `/authentication/oidc/jwksSource/kind`, naming `type`. Migration: rename the
  key and keep its value; the step is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md) under "Stable move".
- `caseworkctl simulate --format json` carries `diagnostics`, the warnings the
  readers reported for `casework.yaml`, the simulation, and its holiday sets.
- `caseworkctl dev grant --format json` carries `diagnostics`, an empty list,
  like every other Casework report.
- BREAKING: `authentication.oidc.assertionIssuers: {}` is refused: delete the
  member to apply no assertion-issuer rule. The generated runtime schema types
  the client keys as `ExternalId` and requires at least one client.
- BREAKING: `caseworkctl` and the `casework` runtime read `casework.yaml`
  through the shared configuration reader. Every problem is reported at its
  line and column with its own code, `casework.project.invalid` is retired,
  and `null`, anchors, aliases, tags, and numbers or booleans written where
  text is expected are refused. Migration steps and the code table are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `casework.yaml` has a published JSON Schema, which
  `caseworkctl init` copies into the project and names in a modeline. The
  reader refuses an out-of-range number, a repeated item in a set, and an
  issuer that is not an `http` or `https` URL at its position, with
  `config.out-of-range`, `config.duplicate-item`, and `config.invalid-value`.
  Migration steps and the code table are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: the `casework` runtime and `caseworkctl` refuse a `runtime.yaml`
  member written as `null`, `~`, or an empty value, where it read as absent;
  omit the key instead. A malformed secret reference, URL, or digest is
  refused by the reader at its position with `config.invalid-value`, and an
  out-of-range BReg binding timeout or reconciliation interval or audit
  rotation bound with `config.out-of-range`. `taskAuthority.issuer` must be an
  absolute `http` or `https` URL. Migration steps are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: a refused `runtime.yaml` is reported in full: `casework serve`
  prints every problem in the file at its line and column after one
  sentence, and `caseworkctl plan`, `apply`, `status`, `doctor`, and `dev`
  report one positioned diagnostic per problem, each with its own code,
  where they reported `casework.runtime-configuration.invalid` for the first
  problem alone. A runtime file that cannot be read is
  `platform.runtime-config.unavailable`, where it was
  `caseworkctl.io-failure`. `caseworkctl check PROJECT --runtime-config FILE`
  checks a runtime file offline against the project, and `--environment`
  checks the values its `${NAME}` expressions take from the current
  environment. Migration steps and the code table are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `caseworkctl check` and `caseworkctl test` report a
  `diagnostics` list in the shared diagnostic shape, where they reported
  `findings`, and count the files they read in `filesChecked`. A missing
  imported source description is a `warning` at its line and column, with
  the JSON pointer `/sources/N/description`, and an `error` under
  `--production`. `--deny-warnings` replaces `--deny-findings`. Migration
  steps and the old-to-new table are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: every refusal `caseworkctl check`, `explain`, `simulate`, and
  `package` make of a project against its imported source descriptions is
  its own diagnostic, placed at the line and column of `casework.yaml` it
  concerns, with its own `casework.<area>.<condition>` code, where each was
  the first problem alone under `caseworkctl.refused` at path `authoring`.
  The `--against-breg-package` refusals keep their codes and are placed at
  `/sources` or `/sources/N/description`; the stale pin no longer repeats
  either revision. Migration steps and the old-to-new table are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: fixtures, simulations, and holiday sets are read through the
  shared configuration reader and have published JSON Schemas. A fixture
  declares `apiVersion: id.registrystack.org/formats/casework/fixture/v1alpha1`,
  names itself with `id`, writes its request as `request: {source, entity}`,
  and states its target as `target: {elapsedMinutes: N}` or `target: none`.
  A simulation declares `kind: CaseworkSimulation`, names its record
  `subject.recordId` and its rule `expect.rule` (or `rule: none`), writes
  `dueState: at-risk`, and omits a routing field the record does not carry,
  since `subject.fields` holds only a boolean, a number, or text; a holiday
  set declares `kind: CaseworkHolidaySet`. `caseworkctl check` reads every
  file under `fixtures/` and `simulations/` and refuses an undeclared
  reference or a review display its kind's display schema rejects,
  `caseworkctl test` also runs simulations, and each failure is its own
  positioned diagnostic.
  Migration steps and the code table are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: a project declares at most 64 sources (`casework.source.too-many`
  at `/sources`), and `caseworkctl check` and `test` refuse a `fixtures/`,
  `simulations/`, or `simulations/holiday-sets/` directory holding more than
  1024 YAML files (`casework.project.too-many-files`), so `filesChecked`
  states its maximum. Migration steps are in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `caseworkctl source add` reports its warnings in `diagnostics`,
  where it reported them in `findings`. Each is a `warning` placed at the
  JSON pointer of the BReg `registry.yaml` member it concerns, with that
  file's line and column under `source`; `artifact` is gone and the message
  names no value. `source add` reads `casework.yaml` through the project
  reader, so an invalid project is refused with positioned diagnostics.
  Migration steps are in [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `dev-clients.yaml` declares
  `apiVersion: id.registrystack.org/formats/casework/dev-clients/v1alpha1`
  and `kind: CaseworkDevClients` in place of `version: 1`, is read through
  the shared configuration reader, and has a published JSON Schema that
  `caseworkctl init` copies into the project and names in a modeline.
  `caseworkctl check` reads it beside `casework.yaml`, counts it in
  `filesChecked`, and reports each problem at its line
  and column with a `casework.dev-clients.*` code, where `caseworkctl dev`
  reported the first problem alone as one sentence. A `${...}` expression
  is refused, and `integrations.taskAuthority.jwksPort` must be 1 to 65535.
  Client and service client IDs and the keys of `integrations.sources`,
  `secretFiles`, and `taskAuthority.statusClients` are local identifiers (a
  leading digit is refused, `_` is accepted), claim names are external
  identifiers, a service client's claim values are text,
  `taskAuthority.issuer` is an absolute URL, and a source binding no longer
  takes its timeouts or reconciliation interval.
  Migration steps are in [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- BREAKING: `.casework/dev/state.json`, the session state `caseworkctl dev`
  retains, declares
  `apiVersion: id.registrystack.org/formats/casework/dev-state/v1alpha1`
  and `kind: CaseworkDevState` in place of `version: 2`, and is read through
  the shared configuration reader. `caseworkctl dev` refuses a session an
  earlier `caseworkctl` started, without changing it. `caseworkctl check`
  reads the file when the project has one, counts it in `filesChecked` (now
  at most 3140), and reports a problem at its line and column, or with
  `casework.dev-state.invalid-ownership` for an owner, port, or container
  `caseworkctl` never writes. Migration: run `caseworkctl dev stop --remove`
  with the earlier `caseworkctl`, remove `.casework/dev`, and start again.
- BREAKING: the 21 `caseworkctl --format json` report schemas are published
  in the identifier catalog, `CheckReport` as
  `https://id.registrystack.org/schemas/casework/check-report/check-report.v1alpha3.schema.json`
  where it was `https://registrystack.org/caseworkctl/v1alpha3/CheckReport.schema.json`,
  and declare their `apiVersion` and `kind` beside their variants. The members
  they left open (attempt, retention, check, doctor, explain, package,
  simulation, source add, plan, and apply detail) are now typed and closed,
  and every count states its maximum. `ExplainReport` and `CheckReport` refer
  to the project schema for the policy they carry. The reports themselves are
  unchanged. Migration: load the schemas by their new identifiers, and give a
  validator the project schema beside those two; the table is in
  [`release/notes/config-conventions/casework.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/casework.md).
- `registry-casework-client`, which never resent a mutation, now resends an
  idempotency-keyed mutation whose outcome is unknown (a timeout or broken
  exchange after the request was sent, or a 5xx answer) byte for byte under
  the same key, through the bounded loop the BReg, Messaging, and Scheduling
  clients share. It resends at most 2 times, only while the outcome is
  unknown, and never after any 4xx answer, waiting 250 ms then 500 ms, or a
  server `Retry-After` of at most 5 seconds; a longer one ends the retries.
  Opt out with `CaseworkClientConfig::with_max_mutation_retries(0)` (Node.js
  `maxMutationRetries`, Python `max_mutation_retries`; 0 to 2). Reads,
  unkeyed operations (task grant revocations, task assertions, decision
  recovery, and previews), and review request create and cancel are never
  resent. One keyed mutation can now take up to three request timeouts (30
  seconds each by default) plus the waits between attempts (#1913).
- `CaseworkClientError::is_outcome_unknown()` (Node.js `outcomeUnknown`,
  Python `outcome_unknown`) reports a failure after which the mutation may
  have taken effect, including an answer a binding cannot represent; recover
  it with the same request under the same key, never a new key.
  `CaseworkClientError::mutation_class()` now agrees with it: a connection
  that was never established, a connect timeout included, is
  `Deterministic`, where it was `Ambiguous`.
- The Node.js client reports a rejected constructor setting (an unsafe
  integer, an undefined member, or a value of the wrong type) as kind
  `configuration`, where it reported `invalid_request`. Code that branches on
  `kind` sees the change.

## v0.39.0 - 2026-10-06

- BREAKING: `caseworkctl dev` takes PostgreSQL loopback port 15433 on a first
  start, where it took 55433. On Linux an outgoing loopback connection could
  take 55433 as its own source port, and a first start then refused the port as
  occupied although nothing listened on it. A session that already started
  keeps the port it retained. Anything that connects to a new session's
  database by the old default needs the new port, or `--database-port 55433`
  (or `CASEWORKCTL_DEV_DATABASE_PORT`) on the first start.

- BREAKING: before 1.0, a release reads only the state its immediate
  predecessor wrote. This release reads state written by v0.38.0 and nothing
  older. If you run an older release, upgrade one release at a time and finish
  each release's upgrade steps before starting the next. The entries below
  remove what served only releases before v0.38.0.
  - `release/scripts/rehearse-upgrade.py` rehearses a Casework upgrade only
    from state v0.38.0 wrote. It no longer starts from a release without
    `caseworkctl plan` and `apply`, adopts a database that records no
    activation, repackages a package that carries no `SHA256SUMS`, or waits
    for the audit outbox table that v0.38.0 no longer has.
  - Building the Registry Casework release image fails when no `caseworkctl`
    is staged beside the runtime.
  - Recovery of a prepared BReg source action refuses saved attempt evidence
    that carries no `version`, before any source request, where it read such
    evidence as an earlier format. Every release has written `version` 1, so
    no retained attempt is affected.
  - `caseworkctl dev` refuses retained dev state from a Mint-era session as
    invalid retained state, without the Mint guidance, and leaves it
    untouched. Stop that session with the release that wrote it, or move
    `.casework/dev` aside, then start a fresh session.
  - Dev state that lacks `binaries`, `sources`, or `borrowedScopes` is refused
    as invalid. Start a fresh session.
  - `caseworkctl dev start --clients` is no longer accepted. Use
    `--clients-file`.
  - `caseworkctl source add` no longer refuses a BReg `registry.yaml` by name
    for carrying the bare `casework-lifecycle-v1` hook that releases before
    v0.34.0 wrote. v0.38.0 refused that hook, so no project it paired carries
    one. A project that still does keeps it as an authored hook beside the
    per-entity hook `source add` writes: `bregctl check` refuses it on a
    second entity, and Casework still refuses the events it emits. Remove it
    from `registry.yaml` by hand.

- Empty source-backed inbox views over a source reconciled within the larger
  of twice its `reconciliationIntervalMilliseconds` and 2 minutes return
  `complete` without requeueing subjects or clearing source completeness. A
  source reconciled less often than once a minute keeps that status for its
  whole window rather than for a fixed 2 minutes. Callers serving
  no queue receive `complete` regardless of discovery state. Pages waiting only
  for source discovery no longer issue a cursor that repeats the same position;
  retry those `budget_exhausted` pages without a cursor after reconciliation.
  The retried walk starts from the first position and can return items earlier
  pages already returned: deduplicate work items by `itemId`, and replace
  holdings totals instead of adding to them (#1838).

- `caseworkctl source add --casework-endpoint URL` sets the Casework endpoint
  of the local BReg review authority it writes, for a Casework session on a
  port other than the default 8092. Without the option the output is
  unchanged. The option accepts only an exact loopback HTTP URL and refuses
  anything else without repeating the value; an existing authority that
  differs only in its endpoint is refused with a message naming the option
  (#1435).

- `caseworkctl dev start` and `dev stop` name the cause of a local session
  failure instead of a generic filesystem or runtime dependency failure
  (`caseworkctl.io-failure` or `caseworkctl.operational-failure`), still
  exiting 3; scripts matching those codes for these failures see the
  `caseworkctl.dev.*` codes instead. The report names an occupied port
  (`caseworkctl.dev.port-occupied`), authored inputs that differ from a
  session retaining records (`caseworkctl.dev.inputs-changed`, with
  `caseworkctl dev stop --remove`), a retained `.casework/dev/audit` stream
  an earlier release wrote (`caseworkctl.dev.audit-format-unsupported`,
  refused before the supervisor starts), an audit directory the runtime
  cannot open (`caseworkctl.dev.audit-unavailable`), and a supervised start
  that failed, pointing at `.casework/dev/logs`
  (`caseworkctl.dev.start-failed`). Each message is fixed text with a port
  number or a project-relative path; no absolute path, credential, or
  supervisor cause is reported (#1433).
- `caseworkctl dev stop --remove` also empties the project's retained
  `.casework/dev/audit` directory, since the audit there describes the
  records the removal discards; a stream an earlier release wrote no longer
  outlives the session it described. Only an owner-only tree of ordinary
  files is removed, a symlink is refused rather than followed, and the audit
  hash key and other session state are kept. A plain `dev stop` keeps the
  audit directory.

## v0.38.0 - 2026-10-01

- BREAKING: package activation (`caseworkctl plan`, `apply`, and `status`) and
  `casework serve` startup refuse a PostgreSQL server older than 17 with an
  upgrade instruction, before any migration or activation write. Operators
  on PostgreSQL 16 or older must upgrade the database server before
  upgrading Casework.
- Share activation ledger and runtime privilege checks with Scheduling and
  Messaging. Activation now detects the loss of any required table DML
  privilege, including when other required privileges remain granted (#1731).

- `caseworkctl source add` keeps an automatic executor's service apply profile
  separate from human source-context profiles. Staff and supervisors receive
  no executor scopes. `check` and fixture `test` report each request's
  application mode from its imported source description, or `null` before
  that description exists.

## v0.37.0 - 2026-09-29

- BREAKING: the `Registry-Source-Profile` header is the only input that
  selects the source profile on `POST /v1/work-items/{itemId}/decisions` and
  both attempt recovery routes, as on every other source-backed route.
  `DecideRequest` no longer carries `sourceProfileId`, and
  `RecoverAttemptRequest` is a closed empty object (`{}`); a body that still
  sends `sourceProfileId` is refused with 422 `request.unprocessable`. The
  Rust client, the Node and Python bindings, and the unified clients follow.
  Callers, App Kit included, that send `sourceProfileId` in a decision or
  recovery body must drop it and send the value in `Registry-Source-Profile`
  (#1443).
- `GET /v1/review-tasks` sent without `Registry-Source-Profile` answers 400
  `source-profile.required` when the page would be empty, has no
  `nextCursor`, and at least one candidate was skipped only because that
  header is absent, instead of a silent empty page. A page that lists
  anything, such as submitted-context tasks, is unchanged, and an empty page
  cut short by the source-read budget, candidate scan, or page deadline
  keeps its `nextCursor` and `status` (#1443).
- `caseworkctl dev token` writes the client's `Registry-Casework-Profile`
  line beneath `Authorization` in `secrets/<client>.header` for a client
  bound to a Casework access profile, so the file is usable as-is with
  `curl --header @file`; an integration client's file keeps only
  `Authorization`. A caller that also passes that
  header itself sends it twice (#1443).
- New closed problem code `request.limit-out-of-range` (400) for a zero or
  over-maximum `limit` on a paged route. Its detail names the parameter and
  the accepted ranges, 1 to 100, and 1 to 1000 on the directory absence
  list. It was `request.invalid`. The review result feed and review history
  default to the inbox policy's `defaultPageSize` instead of 25 (#1467).
- `ReviewTaskPage` gains a required `status`, the `PageStatus` the work-item
  page already reports: `complete`; `budget_exhausted` when the source-read
  budget, candidate scan, or page deadline stopped the page before it
  filled; or `source_unavailable` when a bound source did not answer in
  time. Either of the last two comes with a `nextCursor`. Review cursors are
  unchanged (#1467).
- A plain `GET /v1/work-items/{itemId}`, its history, and its clocks return
  the retained item without actions or routing copy when the source's
  binding generation moved or the adapter refused the caller read as a moved
  binding; without a caller view the display reference is withheld too. They
  answered 409 `work-item.proposal-changed`. In those two cases a superseded
  item answers 409 `work-item.superseded`; a superseded item read within one
  binding generation still returns its historical record without actions.
  Mutations still refuse a moved binding.
  Current source visibility still gates every read (#1467).
- A runtime source binding that breaks an adapter rule is refused at load
  with the member's key path, `sources.<id>.<member>`, and a static reason
  naming the rule and its bound, instead of "the binding does not meet the
  source adapter's accepted range". The configured value is never repeated.
  The timeout-ordering refusal now names
  `sources.<id>.requestTimeoutMilliseconds` (#1467).
- `caseworkctl check`, `explain`, `simulate`, and `package` no longer tell you
  to repeat `source add` when `casework.yaml` names a `projection`,
  `contextProjection`, or `displayReference` field the source description
  does not publish; the refusal names the policy key path and the field. A
  description that drifted from the adapter contract keeps the existing
  refusal (#1467).
- BREAKING: every mutating route parses its JSON body with the workspace's
  strict parser, so a duplicate object member at any depth, including inside
  free-form members such as a review draft body or a decision result, is
  refused with 422 `request.unprocessable` instead of the last occurrence
  winning. The same parser refuses, with 422 `request.unprocessable`, a
  well-formed raw JSON integer that IEEE 754 binary64 cannot represent
  exactly, such as `9007199254740993` (above 2^53); send such a value as a
  string. Media-type parsing is stricter: the whole `Content-Type` value must
  parse as `application/json` or `application/*+json` with every parameter a
  `name=token` or `name="quoted-string"` pair, so a value such as
  `application/json; charset` is refused with 415
  `request.unsupported-media-type`. The rejection classes are otherwise
  those of the previous extractor: 413 over the body limit, 400
  `request.invalid` for malformed JSON, and 422 for a document that does not
  match the request type (#1209).
- Each review-producer operation lists only the problems it can return: the
  reads no longer list initiator or idempotency codes, and every producer
  operation lists `profile.not-human` (#1340).
- `caseworkctl attempt mark-uncertain` refuses an item that is not awaiting
  its source outcome with its own sentence instead of settle's, and the Node
  `AttemptUncertainHistoryEntry` detail types the operator marking and
  definitive-refusal keys (#1367).

## v0.36.0 - 2026-09-29

- BREAKING: a Casework package is activated in the database by
  `caseworkctl apply --runtime-config FILE`, and `casework serve` only reads
  that activation. `caseworkctl plan` reports, with the runtime credential and
  in a read-only transaction, what an apply would change: the pending schema
  versions, the source generations and task templates it would register or
  activate, work still pinned to a policy the candidate drops, the runtime
  role's mode, and `changesPending`. `caseworkctl apply` uses the migration
  credential and, in one transaction under the migration advisory lock,
  migrates the schema, registers source generations, activates task
  templates, refuses stranded pinned work, grants the runtime role its
  privileges when the two credentials name different roles, and records one
  row in a new activation ledger (schema migration 19). `--operator-reference`
  is recorded and audited only as a keyed hash scoped to the activation, and
  `--backup REF` may be given up to 16 times. Each apply writes a
  `casework-activation-audit/v1` request entry before any database work and a
  response entry after the commit; an audit destination that refuses the
  request entry leaves the database untouched. `caseworkctl status` shows the
  activation history and the role mode, and `caseworkctl doctor` gives the
  plan or apply next step. Exit codes are 0 for success, 1 for a refusal, 2
  for a usage error, and 3 for an operational failure, including an audit
  destination that refused an entry; an apply that committed but whose
  response entry was refused reports `casework.activation.applied-unaudited`
  and must not be repeated. Re-applying the active package with nothing to
  change is refused and names its digest.
- BREAKING: `runtime.yaml` requires `identity.databaseId`, an operator-chosen
  logical name for the deployment's database. The first apply records it, and
  every later apply and every startup refuses a database that recorded
  another one without naming either value.
- BREAKING: the runtime no longer migrates, registers source generations, or
  activates task templates at startup. It repeats the stranded pinned work
  comparison read-only, since a process on the earlier package can admit work
  after the apply, and it refuses a database with no activation, a schema
  other than its own, an active package other than the one it loaded, an
  unregistered source generation, a database identity other than its own, or
  a split-role activation whose runtime credential can now write the
  activation ledger, and each refusal names `caseworkctl plan` then
  `caseworkctl apply`.
- BREAKING: in split-role mode, `caseworkctl plan`, `caseworkctl apply`, and
  startup refuse a runtime role that owns a Casework object, holds CREATE on
  the schema, or holds TRIGGER on a Casework table, and a database where a
  trigger no Casework migration creates is attached to a Casework table. The
  refusal names the `REASSIGN OWNED BY`, `REVOKE CREATE ON SCHEMA`, `REVOKE
  TRIGGER`, or `DROP TRIGGER` statement to run, `FROM PUBLIC` when that is how
  the runtime role holds the privilege, then the command to run next. Apply
  never revokes TRIGGER or drops a trigger itself: before any migration it
  refuses a default privilege of the migration role that would grant the
  runtime role TRIGGER on the tables it creates, naming `ALTER DEFAULT
  PRIVILEGES ... REVOKE TRIGGER ON TABLES FROM <grantee>`.
- BREAKING: startup refuses a BReg source whose imported description pins a
  `sourceRevision` other than the registry revision the source serves, naming
  `caseworkctl check PROJECT --against-breg-package DIR --source-id ID`, the
  `caseworkctl source add BREG_PROJECT --project PROJECT --source-id ID
  --apply` repin, then package, plan, and apply. A source that cannot be read
  at startup is not refused there; its reads refuse the same drift.
- `caseworkctl check PROJECT --against-breg-package DIR [--source-id ID]
  [--bregctl-bin PATH]` verifies a closed BReg package through the `bregctl` of
  the same release, compares the registry revision it rederives with the
  source's pinned `sourceRevision`, and adds `bregPackage` to the check report
  on a match. A mismatch is refused with `casework.source-revision.stale`;
  a project with several BReg sources needs `--source-id`
  (`casework.source.ambiguous`), and an unknown or missing source or source
  description is refused with `casework.source.none`,
  `casework.source.unknown`, or `casework.source-description.missing`.
- `caseworkctl plan` refuses a runtime role that cannot read an existing
  activation ledger with `casework.activation.ledger-unreadable`, naming
  `caseworkctl apply --runtime-config FILE` with the migration credential to
  grant it, then `caseworkctl plan --runtime-config FILE`.
- `caseworkctl plan` names `casework.activation.hosted-work-would-be-dropped`
  and `casework.activation.unpublished-audit-would-be-dropped` when schema
  migration 15 or 17 is pending and the table it drops still holds rows,
  counted without a lock; apply counts them again under an exclusive lock and
  refuses the same.
- `caseworkctl package --help` says that its package is the unit `caseworkctl
  plan` and `apply` activate, and that `bregctl package` is a different verb
  that builds a BReg registry package.
- BREAKING: `casework migrate` and `caseworkctl db migrate` are removed. Each
  still parses only to refuse with exit 2 and name `caseworkctl plan
  --runtime-config FILE` then `caseworkctl apply --runtime-config FILE`; the
  `DatabaseMigrationReport` kind is gone, and the `caseworkctl/v1alpha3` wire
  contract adds `PlanReport`, `ApplyReport`, and `StatusReport` and the
  `DoctorReport` `roleMode` and `singleRoleStatement` fields.
- BREAKING: every `caseworkctl --format json` report opens with `ok`,
  `command`, and `status`, in that order, as `evidencectl` and
  `schedulingctl` reports do, under `caseworkctl/v1alpha3`. `ok` is true
  exactly when the exit code is 0, and `command` is present on every report,
  failures included. `status` keeps a report's own status where it has one,
  and is otherwise `passed` for a successful `test`, `complete` for another
  success, `refused` for a plan that names its refusals, and `domain-refusal`,
  `usage-error`, or `operational-failure` by exit class for a failure without
  a report of its own.
- Upgrade: add `identity.databaseId` to `runtime.yaml`, then run
  `caseworkctl plan` and `caseworkctl apply` once with the new binaries
  before starting the runtime. The first apply on a database an earlier
  release migrated adopts it: it applies the pending migrations and records
  the first activation. With split roles, a trigger an operator added to a
  Casework table blocks apply and startup until it is dropped. A BReg source
  description imported from an earlier release pins a registry revision this
  release's BReg no longer serves: after upgrading BReg, run `caseworkctl
  check --against-breg-package`, repin with `caseworkctl source add --apply`,
  and package the project again before plan and apply.
  Stop every runtime serving the earlier package before `caseworkctl apply`
  of a package that changes a source's binding generation. A runtime left
  running can reserve a source attempt under the earlier binding while or
  after apply rebinds the source, and the new runtime cannot execute or
  recover it (#1723). No `status` or `doctor` report lists such an attempt:
  its work item stays fenced, the holder's next call receives the recovery
  problem naming it, and the operator clears it with `caseworkctl attempt
  mark-uncertain` then `caseworkctl attempt settle` once the source owner
  confirms the outcome.
  `caseworkctl dev` applies in-process on every start, after it rewrites the
  session's operator configuration, so a session retained from an earlier
  release starts with its database in place. Ctrl+C stops a start whose
  apply waits on a database lock.
  A session it creates connects the runtime and apply with one database role;
  a session retained from an earlier release keeps its split runtime and
  migration roles, and apply alone grants that runtime role, so both
  activation ledgers stay read-only to it.
- A command line `caseworkctl` refuses is described by the kind of error and
  the argument name, such as `unexpected argument --operator-reference`, or
  by the argument's own validation reason, such as `--backup must not be
  empty`, and names `caseworkctl --help` as the next step. The refused value
  is never repeated on standard output or standard error.
- The Casework image carries `caseworkctl` at `/usr/local/bin/caseworkctl`
  beside the runtime. The entrypoint stays `casework`; run `plan`, `apply`,
  and `status` from the image by overriding the entrypoint.

## v0.35.0 - 2026-09-28

- BREAKING: Casework reads `runtime.yaml` through the shared Registry Stack
  runtime configuration loader and declares its secret providers, database,
  listener bind, OpenID Connect issuer and clients, and audit key through the
  shared blocks. The runtime file may not pass through a symbolic link and is
  at most 1 MiB. `${VAR}`, `${VAR:-default}`, and `${VAR:?message}` are
  substituted in string values after parsing, so a substituted value is
  always text; an expression in a field ending in `Ref` or under
  `secretProviders` is refused, and one in `casework.yaml` is refused by the
  runtime and by `caseworkctl check` with the path of the field that holds it.
- BREAKING: `listener.bind` is required; the `127.0.0.1:8100` default is
  removed.
- BREAKING: `authentication.oidc.issuer` must be an absolute `https` URL
  without credentials, query, or fragment, or IPv4-loopback `http` under
  `development-loopback`, and `authentication.oidc.audience` is at most 512
  characters.
- BREAKING: under `operator-controlled-upstream`,
  `authentication.oidc.allowedClients` must name at least one client; an
  empty list admitted every client the issuer verifies and is now refused at
  that field. `development-loopback` still accepts an empty list, and a
  configured `taskAuthority` still requires a non-empty list in either mode.
- BREAKING: `authentication.oidc.jwksUri` is removed. Declare
  `jwksSource` with `kind: uri` and the same `https` URL as `uri`; that
  source fetches the key set from the fixed address without reading the
  discovery document. The removed key is refused with the replacement named,
  and `caseworkctl` reports it at `runtime.yaml:/authentication/oidc/jwksUri`.
- BREAKING: `audit.hashKeyRef` must be an exact secret reference when the
  document is read. A refused `authentication.oidc.assertionIssuers` map is
  reported at that field; its bounds are unchanged.
- BREAKING: a Casework package is the shared Registry Stack package format.
  `caseworkctl package` writes `SHA256SUMS`, one `sha256sum` line per file
  sorted by path, in place of `casework.package.json`, and reports
  `packageDigest`, the SHA-256 digest of `SHA256SUMS`, in place of
  `policyDigest`. `--revision TEXT` records one free-text line in a
  `REVISION` file the digest covers. At startup the runtime refuses a changed,
  missing, or extra file by name, and refuses a `package.root` that still
  holds `casework.package.json`, naming `caseworkctl package`; rebuild every
  deployed package with it.
- BREAKING: `package.expectedPolicyDigest` is renamed `package.expectedDigest`
  and pins the package digest. The retired key is refused with its
  replacement named, and a mismatch is refused in the shape every Registry
  Stack runtime shares:
  `package.expectedDigest is <pin> but the package at package.root is <found>`.
- BREAKING: the runtime verifies `package.root` as a package in every listener
  mode, with or without `package.expectedDigest`. A local
  `development-loopback` runtime no longer serves an authored project: a
  directory without `SHA256SUMS` is refused naming `caseworkctl package`.
  `caseworkctl dev` packages the authored project under `.casework/dev/package`
  on every start and serves that package, and the `runtime.example.yaml`
  `caseworkctl init` writes serves `.casework/package`. The doctor
  `pinnedWork` verdict `development` is removed, and `/version` and doctor
  always report `packageDigest` as a digest, never `null`.
- The metrics listener no longer lets the scrape rate set the database load.
  Scrapes within five seconds of a database reading reuse it, concurrent
  scrapes wait for the one reading in flight, and a reading that takes longer
  than five seconds reports `casework_database_up 0`.

- Casework database connections now use `connect_timeout=5`,
  `keepalives_idle=15`, `keepalives_interval=5`, `keepalives_retries=3`, and
  `tcp_user_timeout=30`, all in seconds, unless the database URL sets them,
  so a connection to a server that stopped answering fails within seconds
  instead of the operating system's hours.

- Answer every audited request entry. An operation whose change is not
  known to have committed (a refusal, a failure, a canceled request, or a
  commit whose acknowledgment was lost and whose outcome could not be read
  back) writes `{event, outcome: "unfinished"}` as its response under the
  same correlation. A commit whose acknowledgment was lost is read back
  first, and one that took effect is answered and recorded like any other.
  A committed operation writes all of its response entries even when its
  caller disconnects while they are written. Adding a review note is audited
  as `casework.review_note_added`, naming the review request by its keyed
  pseudonym and the note's history event, but never the note's text or
  audience.

- BREAKING: write audit through the shared platform audit writer instead of
  a hash-chained journal published from a PostgreSQL outbox.
  - The `audit` block takes `hashKeyRef`, `destination` (`file`, the
    default, or `stdout`), and, for `file` only, the absolute `path`,
    `rotateBytes` (default 104857600, at least 1048576), and `retainDays`
    (default 90, at most 36500). An existing `{path, hashKeyRef}` block keeps
    working as a `file` destination.
  - Every entry carries the schema `registry-casework-audit/v1`, a `request`
    or `response` phase, and a correlation shared by an operation's request
    and response entries. The runtime writes the request entry before it
    opens the operation's transaction and the response entries after that
    transaction commits. A destination that refuses either fails the call
    with `service.unavailable`; a refused response leaves the committed
    change in place. An accountability read returns protected fields only
    after its response entry is accepted. A requested operation that records
    no domain event, such as an idempotent replay or a request whose state
    already held, writes one response entry whose `outcome` is `replayed` or
    `unchanged` and returns its result only after that entry is accepted.
  - Entries are no longer hash-chained, and the runtime keeps no audit state
    in PostgreSQL. Schema version 17 drops `casework_audit_outbox`; `migrate`
    refuses with `casework.migration.refused` while the outbox still holds
    unpublished records, so run the previous release until its publisher has
    drained the outbox, then migrate.
  - The review database trigger no longer writes audit; the runtime writes
    the invalidation entries it caused after the transaction commits.
  - Before starting the upgraded runtime, archive the old active audit file
    and every numbered sibling separately, then use a fresh `audit.path`.
    Retention now deletes aged sealed files under that path. Update log
    consumers to the new envelope and ship entries to append-only storage
    when tamper evidence is required.
  - `/ready` reports ready only while the audit writer is ready, and
    `caseworkctl doctor` reports an `audit` check.
  - A `caseworkctl` command that writes audit, such as an applied erasure or
    settlement, writes to a sibling file named for its role beside
    `audit.path` (`audit.caseworkctl.ndjson` beside `audit.ndjson`).
  - The retention report no longer carries an `auditRecords` count.

- The optional `metricsListener.bind` runtime setting serves `/metrics`
  (Prometheus text: build and package digest, database reachability, and
  per-source reconciliation failures and last-success age) and `/version` (running version and package digest) on a second,
  operator-private address. It must be loopback or private, never a wildcard,
  and never the API listener's address and port. Without it no telemetry
  socket opens, and the API listener is unchanged.
- BREAKING: Casework and its BReg sources run in lock-step. BReg now names its
  release in a `Registry-Engine-Version` header on `GET /v1/registry`, and the
  Casework BReg adapter refuses a source whose engine reports another release,
  or no release, as a source outage. One trailing `-dev`, which a build
  without the release marker appends, is set aside on each side, so a release
  build matches a development build of the same version (with a warning);
  every other part of the version, a prerelease tag included, must match. The runtime log names the source and both
  versions, and `caseworkctl doctor` refuses at `sourceConnections` with the
  same message and the upgrade step. Upgrade each BReg source first, then
  Casework, to the same release; reads resume on the next matching contract
  read. The adapter logs the engine version once when it first reads it, and
  a caller's read of a registry contract that does not decode is now logged
  with its route and metadata error kind instead of passing silently.
- BREAKING: the runtime refuses to activate a policy package that would strand
  in-flight work pinned under an earlier package, and names each conflict with
  its counts: a queue or access profile that pinned reviews or open work items
  still need, a pinned review kind version declared with different content, a
  removed source that source-context reviews or open work items still need,
  or a source read the pinned display schema would refuse. Let that work finish, or set the new
  `package.acknowledgeStrandedWork` to the exact package digest the refusal
  names. `caseworkctl doctor` runs the same comparison as its `pinnedWork`
  check and reports the conflicts under `pinnedWork`, so it previews the
  refusal against the next package before a restart.
- BREAKING: `caseworkctl doctor` names the check that failed instead of
  reporting every dependency failure as "A Casework runtime dependency check
  failed." A refusal carries the code `casework.doctor.check-failed`, names the
  check in its `path` (`doctor:/checks/database`, `sourceConnections`,
  `directory`, `reconciliation`, `audit`, and so on), says what failed
  without echoing a connection string or a source response, and suggests the
  next step. `doctor` also checks each source's reconciliation health, and
  its report adds `packageDigest`, the `reconciliation` readiness key, and
  each source's reconciliation health. Because pinned
  objects gained fields, the `caseworkctl --format json` wire contract moves
  from `caseworkctl/v1alpha1` to `caseworkctl/v1alpha2`; a consumer that
  matches the version must accept the new one.
- BREAKING: `GET /ready` answers `503` once a source's reconciliation has
  failed five consecutive passes, and until one pass for that source succeeds.
  Schema migration 18 records each pass's outcome, so every replica and
  `doctor` see the same health; `caseworkctl apply` applies it. A database
  whose schema is not the runtime's own is refused at startup with the
  `caseworkctl plan` then `caseworkctl apply` instruction, instead of as
  invalid stored data.
- One item a reconciliation or event-synchronization pass cannot apply no
  longer stops the rest of the pass. The pass applies every other claimed
  item, logs how many it could not apply, and retries each after its claim
  lapses.

## v0.34.0 - 2026-09-25

- BREAKING: give each paired BReg request entity its own lifecycle hook, so
  a pairing of several request entities in one registry passes `bregctl
  check`. BReg requires a hook id to be unique across the registry, and
  `caseworkctl source add --apply` used to write `casework-lifecycle-v1` on
  every paired entity, which BReg refused as `event.id.registry_duplicate`.
  - The hook on request entity `<entity>` is now
    `casework-lifecycle-v1-<entity>`, for one paired entity or several.
    `source add` refuses, before writing, an entity whose id would push the
    hook id past BReg's 64-byte identifier limit (entity ids of at most 42
    bytes fit), naming the entity and the limit.
  - The BReg source binding no longer accepts `eventType`. The adapter
    derives the expected `ce-type` from each paired request entity, refuses
    an event whose type no paired entity derives before verifying its
    signature, and refuses an event whose type is not the one derived from
    the request entity its body names.
  - To migrate, remove `eventType` from each `*.breg-runtime.yaml` binding,
    which is otherwise refused at startup. Remove every
    `casework-lifecycle-v1` hook from the BReg `registry.yaml` (and the
    `hooks` key where it was the only hook), then repeat `caseworkctl source
    add --apply` to write the per-entity hooks. `source add` refuses a
    `registry.yaml` that still carries the bare hook and names each entity
    that carries it. Deliveries BReg queued under the bare hook id before the
    change are refused by the updated adapter; the runtime's reconciliation
    readback observes the same work from the source.
- `caseworkctl source add --apply` compares the source description and the
  runtime binding before refusing either, and the refusal now says how to
  recover. It names each file that differs from what the run would write and
  why:
  - the description pins another `sourceRevision`;
  - `casework.yaml` pairs a different set of request entities, for example
    one becoming two, which moves `v1alpha1` to `v1alpha2`;
  - the binding was hand edited.

  It prints the exact recovery commands: move each file to a `.previous`
  copy, then repeat the same `source add --apply`. A lifecycle hook or
  `casework-reader` permission in the BReg `registry.yaml` that differs from
  the regenerated one is refused with the entity named. The refusal says to
  remove that fragment and repeat `source add --apply`. Nothing is replaced
  automatically. When `casework.yaml` drops a request entity from the paired
  set, the same conflict message now also names that entity's
  `casework-lifecycle-v1-<entity>` hook and `casework-reader` permission as fragments
  to remove from `registry.yaml`, since `source add` never removes a
  generated fragment on its own. `source add` also refuses, before preview or
  apply, whenever `registry.yaml` still carries a lifecycle hook or
  `casework-reader` permission for a request entity the current pairing does
  not include, whatever left it there, naming the entity and the exact
  fragment to remove; leaving it in place would keep BReg emitting that
  entity's lifecycle events and keep the reader credential's read access to
  it after Casework stopped coordinating it.
- `caseworkctl check` and `caseworkctl source add` refuse a source-context
  review kind whose `displaySchema` the imported source description proves
  would reject what the source discloses, which hides the review task from
  every reviewer at runtime. They refuse three cases:
  - A projected field the closed schema does not declare.
  - A declared property whose `type` shares no JSON type with the source
    field.
  - A value the source schema itself names that the property rejects. That
    value is an `enum` or `const` member, `null`, or a Boolean, alone or as
    an array item.

  The refusal names the review kind, the property, and each rejected value.
  A property a root `allOf` branch declares, instead of the root
  `properties` map, is checked against the same first two cases, since
  `allOf` requires every branch to validate the whole disclosure; the
  refusal names the branch (`allOf branch 1`, and so on). `anyOf`, `oneOf`,
  `not`, `if`/`then`/`else`, and `$ref` are not provable this way and are
  left to the runtime check.
  `source add` refuses before preview, so nothing is written. Constraints
  that only an invented value could violate, and properties that use `$ref`,
  are left to the runtime check. The professional-review template now marks
  its display properties and `licensedActivities` enum as the starter
  registry's vocabulary, to be replaced from `bregctl explain
  change-requests`.
- The review retention pass deletes a review's clock occurrences at
  `terminalDays` instead of at `accountabilityDays`. Each occurrence carries
  the subject source, type, and identifier, the pinned clock policy, and its
  evaluated effects, so a review kind with `terminalDays` shorter than
  `accountabilityDays` kept that source-linked data long after the request
  context it came from was erased. Every clock occurrence now expires with
  the request context of the round it is bound to, including a subject clock
  a changes-requested round paused. A later round of the same review kind
  continues that clock only inside the result window; a resubmission after
  it starts a fresh subject clock with a full deadline. A request whose result
  an earlier pass already erased is picked up again while a clock occurrence
  remains, so existing rows are removed too. The same expiry check now also
  runs atomically when the next round is created, so a paused or running
  subject clock still bound to an already-expired round is erased and
  restarted there too, rather than depending on the asynchronous retention
  pass to catch up first.
- Casework keeps every sealed audit file instead of rotating and deleting the
  oldest. Before the first `serve` of v0.34.0, stop every earlier `casework`
  process, and if a numbered file such as `casework.ndjson.1` sits beside the
  audit file, move the audit file and its numbered siblings to an archive
  directory, as the Casework operate guide describes. The audit directory must
  be mode `0700`. Casework refuses to start until both hold.
- Casework reads its log level from `CASEWORK_LOG` (`error`, `warn`, or `info`,
  default `info`) and writes structured JSON. `RUST_LOG` no longer has any
  effect on the `casework` process.
- The BReg source adapter projects a request whose approval expired before it
  was applied (BReg application state `expired`) as a waiting application
  occurrence instead of refusing the source read. The professional-review
  journey follows the `rebase` value BReg's `revise_request` action carries
  after a send-back, and asserts that BReg records a revision.
- `caseworkctl source add` no longer refuses the whole pairing when the BReg
  registry declares another change-request entity, besides the ones being
  paired, that names one of this Casework project's review authorities with a
  `policyId` no `reviewKinds` entry matches. BReg's own compile check only
  validates that `review.authority` and `review.policyId` are well-formed
  identifiers, so such an entity previously passed unnoticed until something
  tried to submit a change request against it. Refusing the pairing over it
  blocked incremental authoring (pairing this entity before that other
  entity's review kind exists) and was wrong whenever several Casework
  projects share the same authority id, since the other entity's policy may
  legitimately live in one of them. The command now reports a finding
  instead, naming the entity, the declared `policyId`, and that no
  `reviewKinds[].id` matches it (a missing or non-string `policyId` still
  fails `bregctl check` first). Preview
  and apply report the same findings. The entities actually being paired
  are unaffected: an unresolved `policyId` on any of them is still refused. A `policyId`
  edited in the BReg project after pairing is not caught: nothing
  `source add` writes records the BReg project's location or content, and
  the existing pinned-description re-check is deliberately scoped to the
  casework.yaml on disk now, not a re-derived BReg source.
- `caseworkctl source add` no longer refuses the whole pairing when a
  selected request's review or apply access profile declares a `rowBoundaries`
  claim using operator `equals` over a string-shaped field. It writes the
  source description and runtime binding as before, and the local BReg
  dev-client export still grants the profile, since BReg's runtime keeps
  enforcing the boundary and refuses a token that lacks the claim. What
  changes is that the command now reports a finding naming the profile and
  the boundary claim(s), so an operator knows a local Casework reviewer
  client needs that claim added by hand, as a string equal to the field's
  stored value, to exercise the profile. Preview and apply report the same
  finding. A `rowBoundaries` claim using operator `in`, or `equals` over a
  non-string-shaped field (for example Boolean or Int64), still refuses the
  pairing: the local Casework dev-client claim model holds only strings, and
  neither pairing can be represented that way.
- The BReg source adapter refuses a source request reported as `superseded`,
  a state BReg no longer defines. A BReg draft still projects as a superseded
  application occurrence.
- Add `package.expectedPolicyDigest` to the Casework runtime configuration.
  When set, `casework` refuses to start unless the package under
  `package.root` is a package with exactly that policy digest. The refusal
  names the expected digest and the digest it found, or that it found no
  package. Set it to the digest `caseworkctl
  package` reported for the reviewed package. The field is optional; a runtime
  configuration without it starts as before.
- Add `caseworkctl attempt mark-uncertain` for a pending source attempt the
  actor who started it can no longer recover. Only that actor may call the
  recover route, so such an attempt used to stay pending and hold its work item
  in synchronizing with no way to settle it. The command connects with the
  migration database credential, previews by default, and refuses an attempt
  whose execution lease is still live or that is not pending. Apply moves the
  attempt to uncertain, fences the original executor with a fresh execution
  token, and records an `attempt_uncertain` history event naming the operator's
  `decidedBy`, `operatorReason`, and the attempt's `originalActor` and
  `originalProfileId`. Settle the attempt afterwards with `caseworkctl attempt
  settle`. Its JSON report kind is `AttemptUncertainMarkingReport`.
- BREAKING: fix credential rotation and transport tuning superseding
  in-flight human work. The BReg source binding generation hashed the base
  URL, reader profile, token authority, client credentials, trust reference,
  timeouts, and presentation settings, so changing any of them re-keyed every
  source-backed work item. The generation now covers only the source id, the
  binding's `eventSource`, and the imported source description digest.
  Upgrading from v0.33.0 or earlier supersedes open work items from BReg
  sources once, because their stored generation differs from the new formula;
  claims, drafts, and pending attempts on them do not carry over. Finish or
  settle source-backed work before upgrading.
- Fix inbox reference lookup missing a work item after the binding's
  `displayReference` changed. Changing it keeps the binding generation, so the
  item kept the reference stored when it was first observed and a lookup by
  the reference the source now discloses did not find it. Reconciliation now
  refreshes the stored reference of open work items even when the source
  revision is unchanged, without changing the item revision or history.
- Fix `casework migrate` silently dropping hosted work. Migration 15, which
  replaces the hosted work tables with unified reviews, dropped them even
  when they still held in-flight items or retained accountability records.
  `migrate` now refuses before applying anything, names each hosted table
  that holds rows with its row count, and writes nothing. Keep that database
  with the release that wrote it until its work is exported, then migrate a
  fresh Casework database. Empty hosted tables are still replaced.
- Fix reconciliation failing on every pass after a package or source binding
  was rolled back to a value the deployment had already used (A, then B, then
  A). The returned-to binding derives the occurrence key of the item it left
  behind, and that superseded item still held the key's uniqueness, so every
  pass stopped on a duplicate key. Migration
  `0016_occurrence_identity_excludes_superseded.sql` limits the occurrence
  identity index to items that are not superseded: the superseded item stays
  terminal and readable, and the observation opens a fresh item beside it. Two
  live items for one occurrence are still refused. A failed database operation
  now names the constraint it violated, and nothing from the row.
- Fix an older `casework` binary against a database a newer release migrated.
  `casework migrate` used to report success without changing anything, and
  `casework serve` refused to start with a corruption error. Both now refuse
  with `the Casework database schema version N is newer than this binary
  supports (M); run a casework release that supports it`, and `migrate` writes
  nothing.
- Fix `caseworkctl db migrate` reducing a migration refusal to `A Casework
  runtime dependency check failed.` The schema-newer-than-binary refusal and
  the refusal to drop retained hosted work now reach the operator with the
  message `casework migrate` prints, under the code
  `casework.migration.refused`, the path `database`, and exit status 1. A
  database that cannot be reached is still reported as an operational failure
  with exit status 3.
- `caseworkctl attempt settle` now names the recovery step when it refuses a
  pending attempt: once the execution lease expires, the actor who started the
  attempt calls `POST /v1/work-items/{itemId}/attempts/{attemptId}/recover`
  while the source is reachable, and the attempt is settled only if recovery
  leaves it uncertain. Who may recover or settle is unchanged.
- Pair several request entities of one BReg register with one Casework
  source. A source declares up to 32 request entities; `caseworkctl source add`
  pairs them in one pass, the imported description lists them under
  `casework-source-description/v1alpha2`, and discovery pages through each
  entity in declaration order. A source with one entity keeps its `v1alpha1`
  description and its binding generation, so existing bindings do not change.
- Fix the professional-review starter hiding every source-backed review task.
  Its `scope-correction` `displaySchema` described `record` as an object, but
  the professional-licences source discloses it as a UUID string, so every
  preflight failed and the inbox dropped the task. The schema now restates each
  projected field's schema as `bregctl explain change-requests` reports it. The
  kind also gains a `changes-requested` outcome, so a reviewer can send a
  request back for its submitter to revise and resubmit. The starter and the
  example project change together.
- Log a warning when a source-context review is refused for a configuration
  defect: the source's disclosure fails the kind's `displaySchema`
  (`display_schema_rejected`, with the validation reason and path) or the
  source no longer returns the pinned binding (`binding_mismatch`). The
  entry names the review kind and carries no subject data. The reviewer's
  response is unchanged, so the inbox still leaves the task out silently.
- `caseworkctl doctor` now checks the secret each review completion
  destination names (`bearerTokenRef` or `auth.secretRef`) alongside the
  database, audit, and source secrets, so an unreadable destination secret is
  reported before the runtime first tries to deliver a completion.
- Name the two initiator refusals. A person a stage excludes as the request's
  initiator is refused at claim and decision with
  `403 review.initiator-excluded` instead of `operation.not-authorized`, and
  a request for an `excludeInitiator` kind that names no initiator is refused
  with `422 review.initiator-required` instead of `request.invalid`. Assigning
  or delegating to the initiator still answers `operation.not-authorized`, so
  a supervisor learns nothing about who submitted the request.
- Admit a request from a producer without `trustedInitiatorIssuer` when it
  names an initiator, without recording that initiator. Such a producer only
  submits kinds that exclude nobody, and it was refused with
  `request.invalid`, which broke every human-submitted BReg request to it.
- Let a review completion destination present its secret in a named header.
  `reviewCompletionDestinations.<id>.auth: {header, secretRef}` sends the raw
  secret in that header with no `Authorization` header; without `header`, or
  with the existing `bearerTokenRef`, the secret is sent as
  `Authorization: Bearer` as before. Reserved header names are refused when the
  runtime configuration loads.
- Add `decidedByCaller` to `GET /v1/review-tasks/{taskId}` for a decided task.
  It is true only when the current caller recorded the decision, so a reviewer
  whose decide response was lost can confirm the outcome. It names no other
  reviewer.
- Fix initiator exclusion for BReg-sourced reviews. BReg now names a review's
  initiator by the value of its configured principal claim rather than `sub`,
  so a stage with `excludeInitiator` refuses the submitter when the Casework
  profiles read that same claim. The professional-review starter and example
  now exclude the submitter from the review stage and set
  `trustedInitiatorIssuer` on the BReg producer. The paired
  professional-licences BReg starter's `editor` client is now a human teaching
  client, because BReg names an initiator only for a human caller and Casework
  refuses a request for an `excludeInitiator` kind that names none.
- Add an optional `initiatorProfile` on a review producer. The person a request
  names as its initiator reads that request's requester-visible history through
  `GET /v1/review-requests/{requestId}/history`, and nothing else. The initiator
  profile authenticates a person as strictly as a reviewer profile: it refuses
  delegated (`act`), grant-bearing, and non-human tokens. Retention now
  keeps the initiator identity as a request-bound sha256 tombstone instead of clearing
  it, so the initiator receives the same `410` as the producer after expiry.
  A request erased by an earlier release kept no initiator identity, so its
  initiator receives `404`.

## v0.33.0 - 2026-09-22

- BREAKING: replace hosted decisions with unified reviews. Remove `hosted.rs`
  and its routes: `POST /v1/hosted-items` and the paired
  `GET /v1/hosted-items/terminal`, `GET /v1/hosted-items/{itemId}`,
  `GET`/`POST /v1/hosted-items/{itemId}/notes`,
  `POST /v1/hosted-items/{itemId}/cancel`,
  `GET /v1/hosted-accountability/{eventId}`,
  `POST /v1/work-items/{itemId}/hosted-decisions`, and
  `GET /v1/work-items/{itemId}/hosted-history`. Add `review.rs` and its routes:
  `POST /v1/review-requests`, `GET /v1/review-kinds` and
  `/v1/review-kinds/{kindId}`, `GET /v1/review-results`,
  `GET /v1/review-tasks` and `/v1/review-tasks/{taskId}` with `context`,
  `claim`, `assign`, `delegate`, `release`, `draft`, and `decisions`,
  `GET /v1/review-requests/{requestId}` with `result`, `cancel`, `history`,
  `clocks`, and `notes`, and `GET /v1/review-accountability/{eventId}`.
  Casework now owns approval for BReg change requests through the
  source-neutral producer contract (`registry-review-protocol`,
  `registry-review-client`) instead of BReg holding review state itself. A
  single `0015_unified_reviews.sql` migration creates the review schema and
  drops the experimental `casework_hosted_*` tables; no hosted data is carried
  over.
- Review decisions can carry a structured result. A review kind declares an optional closed
  `resultSchema` beside its display schema, and an outcome may set `resultRequired`. A Requester may
  narrow declared top-level fields per request with `resultConstraints` at create time; the constraints
  are stored verbatim, count in the create idempotency hash, and are refused unless every value they
  admit is already inside the kind schema. The deciding person submits a `result` with the outcome,
  which Casework validates against the schema and then the constraints, and the Requester reads it
  back on the terminal request. Results and their constraints erase with the display payload at
  `terminalDays`; the accountability record keeps only a sha256 digest of the result until its own
  `accountabilityDays` closes.
- Allow governed Casework task templates to approve exact Scheduling service,
  location, and commitment-action bounds. The existing generic ThunderID
  exchange carries them to Scheduling without a product crate dependency.
- The inbox, the next-item result, holdings, the item view, history, and clocks
  stay readable while a subject's source binding has moved within its source
  generation but reconciliation has not applied it yet. The retained occurrence
  is returned without actions. One such item no longer refuses the caller's
  inbox, next item, or holdings. Operations that act on the item or its tasks,
  including claims, drafts, decisions, assignment, and caseload moves, still
  refuse with `work-item.proposal-changed`, and a caseload move preview that
  reads such an item still refuses as a whole.
- The BReg source adapter logs the cause of a source reader failure, such as
  the refusal status and problem code or the token request failure, when it
  first appears or changes, and logs when a reader request next succeeds. A
  missing record is not logged. Caller-facing problem codes are unchanged.

## v0.32.0 - 2026-09-15

- Pair each Casework client with the assertion issuers it may present through
  `assertionIssuers`. A token exchanged through any other assertion authority
  is refused; without the setting no pairing rule applies.
- The Rust Casework client adds `CaseworkTaskAssertionSource` for
  task-grant-bound token exchange. The Node.js client exposes
  `taskAssertionEndpoint()` and the Python client `task_assertion_endpoint()`.
- Borrowed local development sessions admit only the clients they declare.
  `caseworkctl` no longer admits every client of a shared issuer when a session
  declares none.

## v0.31.0 - 2026-09-13

- Add institutional task grants. An officer approves a governed task template,
  and an agent exchanges a short-lived Casework assertion for access bounded to
  the approved client, resource, purpose, subjects, permissions, and deadline.
- Sign explicit requester context for Evidence reads and retain the approved
  source and deadline across restart and token re-exchange. Evidence and BReg
  continue to enforce their own local policy and current grant status.
- Expose task approval, exchange, status, and Evidence context through the
  maintained Rust, Node.js, and Python clients and local development commands.
- Add a source-backed development journey that reviews BReg changes through
  Casework, and preflight every configured source credential before starting a
  multi-source local project.
- BREAKING: remove `taskAuthority.id` and the
  `registry_grant_authority` claim. Task-grant source identity now comes from
  the verified assertion issuer. Reset local development databases containing
  pre-v0.31.0 task grants or drafts, then rebuild source configuration and
  generated clients.

## v0.30.0 - 2026-09-12

- Document the secret reference grammar, the owner-only file rules, and the
  requirement that every resolved secret value be non-empty NUL-free text of at
  most 64 KiB, with a command that generates the audit journal secret.
- Document the static `authentication.oidc.jwksSource` alternative to issuer
  discovery, when to prefer it, and that it performs no rotation of its own.
- Name `GET /v1/work-items/{itemId}/hosted-history` as the staff hosted
  lifecycle history read, and say that `GET /v1/work-items/{itemId}/history` is
  the source-scoped variant that requires a `Registry-Source-Profile` header.
- Name the failing secret reference and the rule it broke when the database
  connection, the audit journal, or a static OIDC JWKS document cannot resolve
  its secret at startup, and name the source whose binding was refused. The
  refusal never carries the resolved secret value.
- Version the runtime configuration as `casework-runtime/v1alpha1`, select the
  fixed `casework.yaml` through an absolute `package.root`, move listener fields
  under `listener` with port 8100, require explicit secret providers, adopt
  `audit.hashKeyRef`, and generate its JSON Schema from the owning Rust types.
- Remove the unused runtime OIDC `principalClaim` and direct operators to the
  enforced `accessProfiles[].principalClaim`; add field paths for invalid
  routing, queue, clock, and hosted-kind references.
- Add an explicit source-owned display reference for exact, case-sensitive
  inbox lookup, current-caller disclosure rechecks, and `due`, `age`, or `type`
  inbox ordering with cursor context bound to the selected lookup and sort.
- Return `/v1/work-items/next` as a bounded `WorkItemPage`, including empty
  successful pages and a continuation when caller-visible scanning exhausts
  its per-request budget.
- Persist source-reconciliation progress across bounded passes and apply the
  configured concurrency limit to caller-scoped source reads while preserving
  deterministic response order.
- Add directory-scoped absence cover, explicit assignment and delegation for
  hosted or source-backed work, and bounded review-then-apply caseload moves
  with per-item visibility, eligibility, attempt, and revision results. Add
  Administrator-managed team membership and served-queue replacement with
  immediate authority changes and bounded ineligible-holding release.
- Add bounded, source-validated routing projections and ordered queue rules,
  plus named subject and working-day activity clock policies with revisioned
  external holiday-set inputs, immutable Administrator-published holiday
  revisions, bounded occurrence reads, and reviewed atomic deadline
  recomputation.
- Add source-free hosted decisions with declared bounded display schemas and
  outcomes, Requester-owned create/read/notes/cancel/terminal polling, human
  decisions under a configured profile, pinned kind policy, opaque actor references,
  audited Supervisor accountability resolution, separate terminal and
  accountability retention, payload-free idempotency tombstones for
  expired-response recovery, and the `standalone-decision` starter.
- Add the first checkpoint runtime and `caseworkctl` authoring and local operator
  commands, with separate PostgreSQL storage for team membership, work items,
  private drafts, attempts, history and durable events.
- Connect one governed BReg request source through the maintained client.
  Signed event hints and periodic readback discover current work and repair
  missed events. Decisions retain the acting human's token and source profile.
- Add caller-visible inbox views, claim and release, officer-private drafts,
  correction requests, approval and separate application, supervisor holdings,
  per-item accountability and a passive elapsed queue target.
- Preserve original attempts through uncertain source responses and expose
  distinct refusal and recovery codes to the maintained Rust and Node clients.
- Add `caseworkctl attempt settle`, a preview-by-default operator command that
  settles an uncertain source attempt whose execution lease has expired as
  applied or not applied, and records the outcome, reason, and decider as an
  `attempt_settled` history event in the same transaction as the state change.
- Require an explicit trusted-issuer human identity assertion in addition to
  token verification, selected profile scopes and current directory membership.
- Publish per-operation OpenAPI responses from the maintained Rust problem
  contract, including bounded framework rejections, request tracing, recovery
  headers, and current DTO shapes.
- Require an explicit local-development or upstream-TLS mode, reject public
  listeners, and document the private server-to-server, no-CORS boundary.
- Add a reproducible combined demo with Registry App Kit and the existing-kit
  comparison.

This checkpoint does not include bulk decisions, consultation, automatic
outcomes, or outbound delivery. Clock policies compute due reminder and
escalation occurrences. When one falls due, the runtime confirms the item with a
fresh source read, then records the reminder in the item's history or, for a
due step, releases the holder and moves the item to the queue the step names,
under the `system:clock` actor. A clock decides no outcome, changes nothing at
the source, and sends nothing outward; an Administrator applies a reviewed
recompute after a policy change.

The unified Registry Stack Node.js and Python client packages include Casework
in this release. The demo builds a matching local candidate from the selected
source trees.
