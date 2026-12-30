# Registry Flow changelog

## Unreleased

- BREAKING: `flow check` refuses a document or message of format v1alpha2 that
  the host cannot install, and names the step and the remedy. This covers other
  settings, results or outcomes than the closed ones and a timer on the step.
  The setting `template` of `render-document` can be left out, because
  `documentType` already names it. `store-document`, `grant-document-access` and
  `notify-a-system` are refused in this format for now. The host refused all of
  these before, at installation and without a reason.
- A document and a message of format v1alpha2 need no `recovery` and no `outputs`.
  Flow tries up to 10 times, 2 minutes apart, within one hour, and prints the
  values in the review. After a lost answer it asks with the first key. Only an
  answer without a receipt permits the same request again. Cancelling closes
  the key, so a late request cannot arrive.
- An office question, a decision and a register action of format v1alpha2 need no
  `recovery` either. Flow tries them up to 3 times, 5 seconds apart, within one
  hour, asks an office for the answer every 30 seconds, and prints the values in
  the summary.
- `flow check` warns with `flow.operation.sent-once` when a step may leave only
  once, although its owner recognises a repeated request by its key. The sentence
  says what to change. A warning refuses nothing. With `--deny-warnings` it does,
  unless `check-acceptances.yaml` gives a reason for it.
- BREAKING: A message of format v1alpha2 takes its address from its input `to`,
  which can come from any earlier value of the flow or be written in the step:
  an email address, a telephone number in international form, or the name of an
  office from the operator's list. The setting `selector` and the input
  `application` are gone, except for the SMS about a formal return or an applied
  change. That SMS follows the same retries as every other message.
  The list of recipients in the installation is needed for office names only.
- A message whose address or office name is written in the step tells
  Notifications so with `fixedRecipient`. The daily limit of Notifications for one
  address does not count it. An address from a value of the run is counted.
  Upgrade Notifications before Flow, because an earlier service refuses the
  member.
- The host writes one log line when it holds a step for an operator, with the
  run, the step and the reason. It has no address and no value.
- Without an address, or with one that is none, a message ends with the status
  `no-recipient` and nothing is sent. Draw a path for it. Its result `reason` is
  `no-address` or `invalid-address`.
- `flow check` refuses an address in the step that is no address, and the host
  refuses one that its transport cannot reach.
- Every flow can make a document and send a message, whether a person, another
  system, an event or a date started it. The template takes up to 128 values:
  fixed, perhaps missing, lists, and texts that a person wrote.
- A contract can add the outcome `refused` to a message or `failed` to a
  document. A clear refusal of the first request then takes the path that the
  process draws for it. An unclear answer still waits.
- The host installs an email that Notifications can settle by its key, and a
  rendered document. `data` in the installation can be left out when the step and the
  template use the same names.
- `flow-host` says why it refuses an installation: which step or setting, what
  does not fit and what to do. `flow.deployment.incompatible` alone said none
  of this.
- A run stops with the reason `not-sent` when the owner refused the first
  request before it took anything. Cancelling it asks nobody. A refusal of a
  later try stays `unknown`, because the first one may have arrived.
- BREAKING: For the delivery and issuance journeys, supply
  `registry-document-generation`, `notifications` and `notificationsctl`
  from the same release as Flow. Use `RSTACK_DOCUMENT_GENERATION_BIN`,
  `RSTACK_NOTIFICATIONS_BIN` and `RSTACK_NOTIFICATIONSCTL_BIN` for source
  overrides. Review scopes before issuing credentials. Keep existing
  provider IDs, verified contract digests, message IDs and retry keys.
  `bookingId` continues to identify a reservation. The office protocol at
  `/v1/notifications` remains separate from the sender's `/v1/messages`.
- The planned `flow` component installs `flow`, `flow-host` and `flow-runtime`
  together. Check the release manifest before using `rstack install flow`.
  The checker and both hosts now report the same build identity.
- In a `v1alpha2` provider contract, an input with `basis: proposed` no longer
  needs an origin to take an answer from outside. A later request can use the
  reply of an earlier one. `flow check` names the files that must accept it.
- A call that certainly never left the host uses up no attempt. The next try
  follows after a pause. Before, such a call counted, so an operation with one
  attempt was never made. In format v1alpha2, an answer to a message or
  a document that asks to wait (429) costs no attempt either, and its wait is
  not taken from the recovery time. The same request follows under the same key
  after the wait it asked for, up to the deadline of the run. Meanwhile the
  reason is `owner-busy`, and `checkExpectedAt` says when it goes on. Stopping
  the run still asks the receiver. A 429 of Notifications without its typed
  problem can come from a gateway, so Flow looks before it sends again.
- A message that waits for a limit of Notifications says so. For a caller with
  `read-all` its occurrence has `limit` with a `name` (`recipient-limit`,
  `daily-limit` or `rate-limit`) and `until`, the time of the next try. When a
  wait is longer than an hour, the host writes one log line with the run, the
  step and the next check. It has no address and no value.
- An owner that gives no answer to the check before a call holds no run. The
  check is repeated after a pause, uses up no attempt and leaves other
  branches free. Meanwhile the status is `waiting` with the reason
  `owner-unavailable`. A caller with `read-all` also sees the connection and
  since when in `occurrences.unanswered`. A refusal still holds at once.
- The recovery time of a call begins with the first request that its owner may
  have taken. A call that never left, or that was only refused, goes on until
  the run ends, however long its owner is away, and needs no operator. The pause grows with the absence up to
  five minutes, and a random part keeps the runs apart. A wait for a proposal
  keeps the limit that its author set.
- `reconcile` no longer stops a retry that goes on by itself. If the owner does
  not know the key and every request was refused, `reconcile` sends the same
  request again. If one may have arrived, it only asks the owner. The status
  then offers `sendAgain` with the risk, the connection and the time of the
  first request. A second `reconcile` with `"sendAgain": true` asks the owner
  once more and sends the same request under the same key, with the approved
  attempts and recovery time. It never sends after a cancel or the deadline, or
  without a key that the owner protects. For a partner outside the products it
  is offered only within `evidenceSeconds` of the first request. The audit
  entry `send-again` names the person and the number of the order.
- The status of a run names an accepted `cancel` or `withdraw` in `stopping`,
  also while the run is still blocked.
- A document or a message that its owner refused because of the token, with a
  typed 401 or 403, was not sent. After the token is repaired, `reconcile`
  sends the same request.
- Work that an owner accepted is asked for once more before it is held as
  `recovery-expired`. An answer given while the host was stopped is found.
- A token issuer that answers 408, 429 or 5xx counts as absent, like one that
  gives no answer. Its refusal holds at once, also for a proposal command.
- A function gateway without a connection, or without a token for it, uses up
  no attempt. A register action without a token is treated the same.
- Flow defaults to production. [Prepare a fresh database](../../crates/registry-flow/README.md#prepare-a-production-database)
  with distinct migration and serving logins. Existing preview ledgers stay
  in development. Keep using `--posture development` for those ledgers.
  Use the private `/health` and `/ready` probes to check a running host.
- BREAKING: Stop writers, run `migrate` and check `plan` before serving.
  Review any listed prior bindings and unavailable returns. One `reconcile` checks
  each eligible held request. Verified late results can settle the original
  request. A message's send deadline no longer ends delivery tracking.
- For a [corrected filing](activities.md#return-a-filing-for-correction), review
  `reviewReturns` and any `unavailableReviewReturns` in the operator plan.
  Flow can verify a return after the original payload is erased if Casework
  still retains the result and the link remains eligible.
- Update both ends of the optional [Evidence operations binding](integration/evidence_journey/README.md)
  together. They now check the installed generation on every request and reply.
- Both installation formats use the same structural checks offline and at
  startup. A [date wait](procedures.md#wait-before-asking-an-office) can
  precede an office question. Check repeated questions for routes that reach
  the repeat outcome without an answer.
- BREAKING: `call lookup` and `POST /v1/runs/lookup` require `read-own` or `read-all`.
  Complete arrays are limited to 64 visible runs and 1,048,576 bytes. For
  `flow.lookup.page-required`, [request a page of status links](../../crates/registry-flow/README.md#list-runs-for-a-reference).
  The migration builds both lookup indexes. Confirm with `call lookup`
  using the same reference and `"page": {}` on standard input.
- `flow-runtime check` now refuses every runtime file setting that startup
  refuses without opening a secret, package or service file: an empty client
  or scope list, a secret reference that is malformed or names a provider the
  file does not enable, a key source other than `static`, a database transport
  Flow does not serve, a listener that is not on loopback, and a
  `maximumDelaySeconds` not above `sweepSeconds`. Each finding has a
  `flow.runtime.*` code and names its member. `capabilities` and `serve` now
  also refuse a wrong `database.migrationUrlRef`, which only `migrate` used
  to report.
- The project schema states the form of a process `file`:
  `processes/<name>.bpmn`.
- `POST /v1/flows/{flow}/runs` now returns HTTP 400 with
  `idempotency.key-invalid` for a missing or invalid `Idempotency-Key`.
  Send the header once with 1 to 256 visible ASCII characters and no spaces.
  Malformed JSON still returns `flow.request.malformed`. The Rust client
  distinguishes invalid keys with `Error::IdempotencyKeyInvalid`.
- BREAKING: Rebuild projects with a collection map and update the nested installation types before replacing an earlier Flow source preview.
  Work on a copy. In affected installation variants, rename `kind` to `type`
  inside `delivery`, `register.collection.request` and `register.proposal.request`.
  Keep the top-level `kind: FlowInstallation`. The installation digest changes.
  Check access durations against the owner's policy. Grants can last at most
  8760 hours, or 720 hours when linked to a notice. Check the [message retention requirements](activities.md).
  Run `flow-host --posture development --installation "$FLOW_INSTALLATION" check`.
  For a collection map, reports and compiled plans now use `maximumItems`,
  `maximumBytes` and the input key `$items`. Keep the original BPMN.
  Run `flow test "$PROJECT"`, then `flow build "$PROJECT" --output "$NEW_PACKAGE"`
  with a new directory. Review the package digest independently and run
  `flow verify "$NEW_PACKAGE" --digest "$APPROVED_DIGEST"`.
  Set `package.root` and `package.expectedDigest` in the runtime configuration
  to the new path and approved digest.
  Pause admissions, finish open runs and reconcile outstanding deliveries
  on the active version before stopping its workers if a prior package
  or binding is incompatible. Follow the [host upgrade steps](README.md#operate-a-development-host)
  to migrate, review and approve a fresh plan before applying it.
  Keep the old packages and receipts with their original digests.
- Capability version 2 binds provider operations by checked activity,
  complete settings, producer and installed grants. The checker accepts
  bounded collections, local preparation and iteration. The host supports
  independent office, register, notification, rendering, storage, access
  and message operations. See the [activity guide](activities.md).
- For new signed URL deliveries, bind BReg to
  `/v1/triggers/{trigger}/hooks` for an empty success answer. The
  `/events` endpoint still returns the JSON admission receipt. Reconcile
  older pending deliveries with the original Flow run and owner before
  rotating any destination. Keep the prior configuration and signing
  keys available through its replay window.
- Stop admissions and workers before upgrading an existing deployment.
  Pending work requires the original binding. Review fresh native exports
  after owner updates. See the [upgrade guide](../../crates/registry-flow/README.md#upgrading-an-installation).

- BREAKING: Upgrades with open runs or cancelled runs awaiting delivery
  reconciliation now require the same prior runtimes at `plan` and `apply`
  as at `serve`. Repeat `--prior` for each required runtime.
  Run `flow-host --posture development --runtime "$FLOW_RUNTIME" --installation "$FLOW_INSTALLATION" plan --prior "$PRIOR_RUNTIME"`
  and check that `inventory.incompatible` is empty before approving the new
  digest. If bindings have changed, finish open runs and reconcile unknown
  deliveries on the active version first. Embedded hosts pass verified plans
  to `Database::activate_with_priors`.
