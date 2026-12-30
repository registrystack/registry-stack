# Registry Flow changelog

## Unreleased

- BREAKING: `flow check` refuses a document or message of format v1alpha2 that
  the host cannot install, and names the step and the remedy. This covers other
  settings, results or outcomes than the closed ones, fixed or optional values,
  a timer on the step, a flow that only a schedule starts, and words of a returned decision that could reach
  somebody else. The setting `template` of `render-document` is gone, because
  `documentType` already names it. `store-document`, `grant-document-access` and
  `notify-a-system` are refused in this format for now. The host refused all of
  these before, at installation and without a reason.
- A document and a message of format v1alpha2 need no `recovery` and no `outputs`.
  Flow tries up to 10 times, 2 minutes apart, within one hour, and prints the
  values in the review. After a lost answer it asks with the first key. Only an
  answer without a receipt permits the same request again. Cancelling closes
  the key, so a late request cannot arrive.
- The host installs an email that Notifications can settle by its key, and a
  rendered document. `data` in the installation can be left out when the step and the
  template use the same names.
- `flow-host` says why it refuses an installation: which step or setting, what
  does not fit and what to do. `flow.deployment.incompatible` alone said none
  of this.
- The page of a proxy in front of a service decides nothing, whatever its status
  and also if the proxy adds a trace. A PDF and a read simply go again. After a
  write Flow first asks the service by the key of the request. Only a problem
  with a code of the service refuses for good. Before, such a page could stop a
  run with `invalid-evidence` or `authority-denied`. A `404` of a proxy in front
  of an adapter counted as an unknown key, and Flow sent the order again.
- An HTTP read of a partner believes an answer only in the approved form. An HTML
  page, a redirect, or a compressed or oversized body is read again. Before, it
  stopped the run with `invalid-evidence`, which `reconcile` cannot lift.
- A fixed read can compare a fact in the answer with `when`, like a direct read.
  It also accepts `application/problem+json`. `flow check` warns with
  `flow.external.unproven-refusal` about a mapped 4xx that nothing in the answer
  proves. The mapping stays allowed.
- `flow check` ends with 0 when it finds only warnings, and with 1 when
  `--deny-warnings` is given. Before, every finding ended it with 1.
- BREAKING: A partner of a direct HTTP write that Flow can look up must repeat
  the `requestKey` in a `401`, `403` or `451` too. Without the key, Flow asks
  again later. A `407` never refuses, because only a proxy answers it.
- A function is refused only by an answer of Session, with the call number or
  with the marker that Session puts on its own answers.
- BREAKING: A manual HTTP write that gets an answer outside its mapping is
  `unknown`. Before, a `401` or `403` said `authority-denied` and other answers
  said `invalid-evidence`, although the request may have arrived.
- A limit (`429`) in a permit or certificate step means later. Before, it stopped
  the run with `invalid-evidence`.
- A token issuer refuses only with an OAuth error code. While it restarts, the
  permit, certificate and partner steps wait too.
- The log of the host shows `foreign answer` with the HTTP status, the connection,
  the operation and the run when an answer did not have the form of the owner. A
  read that ends as `not-checked` after its attempts has a line of its own.
- BREAKING: A partner of a direct HTTP write that does not know a key must repeat the
  `requestKey` in its `404` answer. Any other `404` decides nothing, and Flow
  asks again.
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
  a document that asks to wait (429) costs no attempt either. The same request
  follows under the same key after the wait it asked for. Stopping the run still
  asks the receiver.
- An owner that gives no answer to the check before a call holds no run. The
  check is repeated after a pause, uses up no attempt and leaves other
  branches free. Meanwhile the status is `waiting` with the reason
  `owner-unavailable`. A caller with `read-all` also sees the connection and
  since when in `occurrences.unanswered`. A refusal still holds at once.
- The recovery time of a call begins when something of it may have left the
  host. A call that never left goes on until the run ends, however long its
  owner is away, and needs no operator. The pause grows with the absence up to
  five minutes, and a random part keeps the runs apart. A wait for a proposal
  keeps the limit that its author set.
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
