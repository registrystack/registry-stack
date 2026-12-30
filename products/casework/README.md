# Registry Casework

Registry Casework is a bounded human review service. A trusted producer asks for
review under a compiled `ReviewPolicy`; Casework admits a `ReviewRequest`,
assigns one or more `ReviewTask`s, records human `Decision`s, and returns an
immutable `ReviewResult`. The producer owns the subject and any later business
mutation. Casework has no source write or apply authority. PostgreSQL 17 or
newer is required for activation and runtime startup.

Start with the [standalone decision project](examples/standalone-decision/casework.yaml)
for a submitted snapshot. The [canonical review project](examples/canonical-review/README.md)
adds a BReg Proposal with current-source context. The [runtime configuration
reference](https://docs.registrystack.org/reference/casework-configuration/) and [current-source pairing guide](https://docs.registrystack.org/configure/casework/#pair-a-current-source-provider)
cover deployment bindings. The [task grant reference](https://docs.registrystack.org/reference/casework-task-grants/) covers bounded
institutional agents. The generated [OpenAPI contract](generated/registry-casework.openapi.json)
and [CLI report contract](contracts/cli/README.md) own exact wire shapes.

When moving task grants to Booking, stop issuing grants under the old
template and account for any unexpired grants. Keep stored grants and their
template digests intact. A listed grant can still report `type: scheduling`.
Casework refuses to sign a new assertion for that grant. Give the replacement
template a new version, set `type: booking`, and review the Booking scopes,
audience and permissions before activation. Revoke or let outstanding grants
expire, then issue fresh grants after activation.

The [stage outcomes example](examples/stage-outcomes/README.md) keeps one review
history while offering different decisions at local and final review.
The [applicant asks example](examples/applicant-asks/README.md) shows how stages
offer asks with and without an answer deadline, and how a stage can require an
answer before approval.
The [laboratory results example](examples/laboratory-results/README.md) returns
findings, a measurement and a date with an answer.
The [laboratory report example](examples/laboratory-report/README.md) also
returns the report file, which needs a Document Store.
The [office question example](examples/office-question/README.md) is one general
policy for every question a procedure asks an office.
The [permit review example](examples/municipal-review-cross-office/README.md)
requires two independent office answers before approval.

## Start a development run

The starter needs no BReg service. It declares a `decision` policy with
`purpose: answer`, `context: {mode: submitted}`, a bounded `displaySchema`,
configured outcomes, a queue, access profiles, and a trusted requester.

```sh
caseworkctl init ./casework --template standalone-decision
caseworkctl check ./casework
caseworkctl explain ./casework
caseworkctl test ./casework
caseworkctl types ./casework --output ./casework-types
rstack dev start ./casework
```

`check` compiles the policy and local schema closure offline. `explain` reports
the policy binding, context custody, stages, outcomes, routing, clocks,
staffing, refusals, and recovery. `test` exercises only local synthetic
fixtures; its `offline-synthetic` boundary does not prove a deployed service.
`types` writes TypeScript and Python types for policy bindings and review
contracts. `rstack dev` runs the project with its own PostgreSQL server and a local
issuer, from a plan file. The
[standalone decision example](examples/standalone-decision/dev.yaml) has the plan and a journey
for this starter. `rstack dev token RUN --as staff` writes an owner-only header file for a person the
plan names. Managed development data survives a stop. Use `rstack dev stop RUN --clean` to remove it or `rstack dev start PROJECT --clean` to start fresh. See
[Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#the-managed-postgresql-server) for the database image and recovery.

Policy, stage, routing-rule, queue, team, and outcome labels are presentation
text for people. They are single-line values: tabs, line feeds, carriage
returns, and other control characters are refused. Stable references continue
to use ids, and labels do not change a policy's behavioral binding digest.
`explain` reports the queues a policy uses, including clock reassignment
queues, the union of its deciding profiles, and every staff or supervisor
profile eligible to be selected.

A policy binding deliberately closes over every access profile, queue, team,
and the project inbox, even when one policy does not currently name them. It
also closes over that policy's referenced clocks and calendars, context
provider, task templates, and trusted producers. This whole-project staffing
closure means adding an otherwise unused queue or team changes every policy
binding. `explain` keeps that closure in `dependencies` and reports narrower
usage separately; it also lists all project clocks, calendars, and trusted
producers at project level.

Each protected API call authenticates with `Authorization: Bearer ...` and
resolves one declared access profile. Callers may omit the selector when one
profile admits the token on that route (or when a `default: true` profile is
among those that admit); otherwise pass `?accessProfile=<id>` to select one
explicitly, or Casework answers 400 `access-profile.ambiguous` naming the
admitting profiles. The producer's Requester profile is separate from the human
Staff or Supervisor profile. Bootstrap a team serving the policy's queue through
the authenticated Directory API before expecting reviewers to see work.

The producer normally submits `policy: {"id":"decision"}`. Casework selects
and freezes its current compiled policy at first acceptance. This delegates
policy-version governance to the trusted Casework administrator. A producer
that must approve every policy change instead submits the exact
`{id, version, digest}` binding. Both pin fields are required together.
For strict mode, read `policyBindings[]` from the checked project's flat report:

```sh
caseworkctl --format json check ./casework
```

For a deployed service, the authenticated
`GET /v1/review-policies/decision` returns a policy closure whose `identity`
is the exact binding for strict mode. Use that identity, or the generated typed
client, rather than inventing a digest. A request to
`POST /v1/review-requests` carries `policy`, an immutable `subject` with
`source`, `type`, `id`, `version`, and a real content `digest`, an opaque
`requesterReference`, and `context: {"mode":"submitted","snapshot":{...}}`
that validates against the pinned display schema. An optional qualified
`initiator` carries its issuer, principal claim name, and value. A producer
whose policy excludes its initiator pins the same issuer and claim name under
`trustedProducers`; that claim must also be the one every human Casework
profile reads. Send `Idempotency-Key`; a retry with
the same key and original body recovers the accepted request before consulting
current policy, even after policy updates. Acceptance, polling and results retain
the concrete accepted policy; never fill that binding into the original selector
or change its submission digest. New review work requires a new submission.
Current producer authority and context compatibility remain required. The admitted producer
identity, namespace, policy, subject binding, and submission digest govern
later cancellation and result access. Creation and recovery responses include
`Registry-Review-Producer`, naming the admitted producer explicitly so a source
can diagnose a producer-ID configuration mismatch without guessing from a digest.

### Read a lost acceptance

If the create response is lost, use `CaseworkClient::lookup_review_acceptance`
or `lookup_timed_review_acceptance` with the original key, request and digest.
The client sends only a `GET /v1/review-submissions/acceptance` with the
original access profile, `Idempotency-Key` and
`Registry-Review-Submission-Digest`. It checks the admitted producer and
recomputes the digest locally, including any deadline. The request body
stays with the caller. The read cannot create a task or settle an overdue review.

Keep the submission unresolved after a missing response or a refusal. After a
missing receipt (404 `request.not-found`) a concurrent create might still
commit. Send the same submission again under its original key and digest. Never
send it under a new one. Casework returns the first request, or refuses when the
receipt was only hidden or the key was closed. A request with a work ID keeps
this protection for good. Any other request loses it when
`accountabilityRetentionDays` after its result are over, so stop repeating it
before then. Use a successful receipt to
read the exact result by request ID. A 410 reports lost evidence.

### Ask for independent reviews of the same filing

Use `CaseworkClient::work_review_policy` to check the pinned policy and its
`Registry-Review-Work: registry.review.work.v1` capability. Approvals with
`requiredAnswers` accept independent work. Office corrections require the
separate correction contract.

Create a `ReviewWorkSubmission` for each request. Keep the official filing
in the subject and supply the actual procedure and step with round 1. Choose
a fresh opaque UUID in `workId` and a fresh random creation key. The optional
`expiresAfterSeconds` starts at owner admission. Compute `work_submission_digest`
over the whole submission, including the ID and any deadline. Supply it
in `Registry-Review-Submission-Digest` with the original `Idempotency-Key`.
Casework checks the digest before admission. Independent requests for the
same filing version, policy and step must carry the same subject digest.

For an approval with `requiredAnswers`, use a `ReviewAnswerSubmission` as
the submitted snapshot. Put the visible fields in `display`. In `answers`,
give each role its own `requestId`, `resultId` and `submissionDigest` from
independent work on that filing. Casework checks these at admission and at
each approval. For one producer, record and policy, a newer filing revision
displaces all older answers. On the same filing a fresh question displaces
only the answer for its procedure and step, even while the new task is open.
Replaying the original submission recovers its receipt without changing this order.

Pause submissions while applying migration 0218 and upgrading every replica.
Ask again for any independent answers admitted before the upgrade that you
need as proof. Their original tasks and receipts keep working, but Casework
cannot establish their order through prior erasures.

Call `create_or_recover_review_work` with that submission, key and digest.
The route `POST /v1/review-submissions/work` returns the admission and
recovery window. Use `lookup_review_work_acceptance` to read it without
redelivery. Use `close_review_work` with the original producer and inputs to
withdraw. The same key and work ID stay reserved after erasure, so do not
put personal data in either one. Before submitting independent work, [provision a fresh Casework database](#package-activate-and-recover)
with migration 0214 and run the same release on every replica.

### Decide from a complete set of findings

An approval can depend on a single finding and a finding for every member
of a relationship. Check that the fresh database includes migration 0215. Use
`CaseworkClient::group_review_policy` to check for
`Registry-Review-Group` with value `registry.review.group.v1` on each
authenticated policy response.

1. Add `answerRoles` to a submitted approval. Give each role a pinned
   `policy` with the exact `id`, `version` and `digest` from
   `caseworkctl check`, a distinct `procedure` and `step`, and the set of
   final `outcomes`. Exclude the initiator at every stage. Use
   `cardinality: one` for one answer. For `cardinality: each`, set
   `relationship` to the BReg read path ID and `maximumItems` to the
   maximum number of active members, from 1 to 64.
2. Map required answer display fields to approval display fields in
   `question`. Casework checks those values for equality. In `result`, map
   only the required fields a decision holder may see under the role's
   `findings`. Keep that name out of the submitted display. The owner
   supplies the outcome and member key and version separately for each item.
3. In the runtime file, configure `groupSources` under the approval policy ID.
   Set `baseUrl`, `tokenRef`, `profile`, `source`, `registryRevision` and
   `recordType` for the register. Pin the approval's `procedure` and `step`.
   Use the same `subjectFields`, `issuerField`, `claimField`, `subjectField`
   and `firstSubmittedAt` as the trusted filing. Give the profile complete
   access to the intended membership through each read path, with one
   non-sensitive readable scalar on its target. Casework uses the record
   IDs and revisions. It refuses an empty, unordered or paginated answer.
4. Send a `ReviewGroupSnapshot` as the work request's submitted snapshot.
   Include `display`, the pinned `decisionPolicy` and `work`. For an
   `answer`, name the role and supply an `item` with its exact `key` and
   `version` for an each role. For a `decision`, supply `answers` by role.
   Include the relationship for each role that has one and the exact
   `entries` in ascending member key order. Each entry holds the same
   item and the final `proof` containing the work ID, round, request ID,
   result ID and submission digest.

A role can also allow a `revisit`. Set its `outcome` separately from the
final outcomes and set `maximumPasses` from 2 to 64, including the first
pass. Only the latest eligible result can authorize one successor. Put
that exact proof in `previous` and use a fresh work ID and creation key
with round 1. Recover a lost reply using the original submission. An
unavailable answer or changed membership blocks approval. The register
must recheck the membership at commit because it can change after signing.

### Stop a submission whose acceptance may be lost

Before sending new work, use `CaseworkClient::closable_review_policy` to verify
`Registry-Review-Close: registry.review.close.v1` on the authenticated policy
read. Keep the original request, producer ID, key and digest. Choose a random
opaque key and never reuse it for another submission.

If you decide to withdraw, call `close_review_submission` or
`close_timed_review_submission` with that producer ID and those original
values. The client checks the digest locally. It sends the producer, source
namespace and policy selector to `POST /v1/review-submissions/close` with the
original key and digest headers. No snapshot or subject identifier is sent.

- `prevented` seals this producer's key against delayed creation. It makes no
  task and supplies no decision.
- `cancelled` closes the open request and returns its acceptance and cancellation.
- `already-terminal` returns the existing winner, including an expiry when
  Casework's deadline won. Do not treat a human decision as withdrawn.

Keep the closure receipt. If you lose the response, repeat the same close.
A refusal, an unavailable owner or missing evidence leaves the outcome
unresolved. HTTP 410 cannot prove cancellation. Close only within the
original receipt and evidence windows. A legacy key whose entire history
was erased before the first close cannot establish what happened earlier.
This operation requires migration 0213 on the fresh database and the same
Casework release on every serving replica. After a restore, reconcile closes made since the backup
before admitting new work.

### Limit a public refusal reason

The [certificate review example](examples/certificate-review/casework.yaml)
shows the officer only the applicant's name. Approval releases no text.
Refusal requires a public reason. The outcome sets
`maximumPublicReasonLength` to 128 Unicode scalar values so the receiving
service can use the whole reason. The protocol also limits the text to
2,000 UTF-8 bytes. Casework refuses a decision that exceeds either limit.
Omit the character bound to keep just the protocol limit. A private note
stays in Casework.

### Optional review deadline

An ordinary review has no elapsed deadline. For a timed approval or office
answer, first check for `Registry-Review-Expiry: registry.review.expiry.v1` on
the authenticated single-policy response. Use the reviewed policy binding
and the original trusted initiator. Send an idempotency key and the whole
submission to `POST /v1/review-requests/timed`. Its body has two members,
`request` (the ordinary submission) and `expiresAfterSeconds` (a positive
32-bit unsigned integer). Use `timed_submission_digest` over that envelope.
A retry must keep both members unchanged. Sending an ordinary request to
an older provider would lose the deadline.

Persist the returned `accepted` binding, `createdAt` and `dueAt` together.
The interval starts at admission on Casework's database clock. A producer
timestamp, assignment change, paused policy clock or new stage cannot move it.
The task shows the earliest of its policy deadlines and the request deadline.
The [municipal review example](examples/municipal-review/casework.yaml) has
separate approval and answer policies. The answer policy can return a single
structured assessment or an explicit inability to answer. Neither approves a
request.

The producer may repeat `POST /v1/review-requests/{requestId}/expire` with
the complete original timed acceptance. Casework checks its clock while
holding the same request lock used for decisions. An early check returns
202 while work remains open. A decision made strictly before the deadline
wins even if read later. At equality or later an open request settles as
`expired`. Late staff decisions are refused and the task closes. Background
maintenance also settles overdue requests. The producer receives the same
retained result on each subsequent check. Only a 200 response carrying
`status: expired` confirms timeout. Cancellation and supersession preserve
their own meanings. A 410 means that evidence is no longer available.

For either route, `GET /v1/review-requests/{requestId}/acceptance` returns
the original binding, `createdAt`, the optional `dueAt`, and the admission
receipt's `recoveryDeadline`. After settlement it also returns the result's
`availableUntil`. Check the full binding before using any of these values.
Apply database migration 0209 before serving these routes. Existing reviews
keep their original deadlines and submission digests.

### Progress and human review

A stage may declare `publicProgressCode`, a lowercase local identifier such as
`identity-check`. The code is part of the frozen policy digest. The admitted
producer can request the current mapped code with
`GET /v1/review-requests/{requestId}?include=progress`.
Casework includes `progressCode` only when a reviewing request's active stage
declares one. Producers map the code to applicant-facing language and verify the exact accepted
request, subject, policy and submission digest before displaying it.
Upgrade clients that decode full policy or task-context closures before
activating a policy that sets progress codes. Older Casework clients may
reject the added stage field.
Policies that omit the field retain the earlier closure shape and digest.

The same admitted producer can cancel an open Review even when its current source
conceals the item. Cancellation uses the retained exact subject binding, settles
its tasks and clocks, and retains the terminal evidence without reading source
content. This does not expand reviewer or supervisor visibility or cancellation
authority. A source package activation can use this operation to close a round
that requires Rebase and fresh Review.

Human reviewers read `GET /v1/review-tasks`, then claim, assign, delegate,
release, draft privately, or decide a task under its current revision. Send
`If-Match` and `Idempotency-Key` on the documented mutations. The decision
vocabulary includes `approve`, `approve-form`, `reject`, `changes-requested`,
or `answer`, each naming one of the policy's declared outcomes, with a reason
or structured result when the selected outcome requires them. An approval
names an outcome too; one without it is refused at `$.outcome`, and the
`Registry-Casework-Validation-Allowed` header lists the current stage's approval
outcomes. Each outcome declares `publicReason: required`, `optional` or
`none`: a public reason of at most 2000 UTF-8 bytes reaches the producer on
the ReviewResult, while the private `reason` stays in the accountability
record and the audit journal records only that a public reason was given.
An approval carries no private `reason`. Ordinary `approve` keeps its
outcome and optional public reason. Use [signed forms](signed-forms.md) for a
decision that requires all signers to agree on fields and files. A
member the request type does not declare, such as `reason` on an approval, is
refused with 422 `request.unprocessable`, and the
`Registry-Casework-Validation-Path` header names it (`$.decision.reason`) with
reason `schema-mismatch`; the submitted value is never echoed.
For a supplementary question, an applicant upload or an explicit
successor to a settled result, see [office exchanges](office-exchanges.md).

Stage thresholds count independent
eligible reviewers. Every approval in one stage names the same outcome: one
naming another outcome than the stage already chose is refused at
`$.outcome` with `approval-outcome-differs`, and the
`Registry-Casework-Validation-Allowed` header names the chosen outcome. The
final stage settles the request with that outcome and the public reason of
the approval that meets its threshold; earlier stages' outcomes and reasons,
and other approvers' public reasons, are kept for accountability and not
released. Decisions and task holdings are revision-fenced; an old
response cannot authorize a later state.

A stage whose `asks` policy sets `requireAnswerBeforeApproval: true` refuses an
`approve` decision while the task's latest ask marker is `waiting` or
`expired`. Casework returns 409 `review.ask-answer-required` without recording
the decision. Answering the ask changes the marker to `answered` and permits a
revision-fenced approval. A newer ask supersedes an older expired ask for
this check, so an expired ask blocks approval only while it is the latest.
`reject` and `changes-requested` remain available so an office can end or return
work when the applicant cannot supply the reply.
Omitting the field, or setting it to `false`, preserves the earlier approval
behavior and policy bytes.

Each stage may set `outcomes` to the non-empty subset of policy outcome ids it
offers. Omitting the field offers every policy outcome, preserving existing
projects. `caseworkctl check` refuses an unknown outcome id and a stage with no
available path to advance or settle the review: every stage must offer an
outcome whose settlement is `approved` (`answered` for an answer policy).
`caseworkctl explain` always
reports the effective outcomes for each stage, including the all-policy default.
A `changes-requested` result ends that review version. A resubmission is a new
request at the first stage by default. With
`resubmission: resume-at-returning-stage`, Casework starts at the stage that
returned the same producer's latest round for that subject and policy, only if
that round settled changes-requested. A later approved, rejected, cancelled or
still-open round starts at the first stage. When a request names `work`, only
rounds of the same procedure and step count, and only those are closed by a
new request. Casework checks every retained sibling under the subject lock.
Use a higher round only with the same revision and subject digest. For a
changed filing, send an increasing positive decimal revision without leading
zeros, up to 18446744073709551615. A late, conflicting or incomparable
replacement fails without closing work. Repeating the exact original
submission recovers its existing acceptance while the receipt is retained.
Casework reads the stage of the settling decision. Casework resumes
within the earlier request's result retention, and starts later resubmissions
at the first stage. Any revision of the policy also starts at the first stage. Casework resumes
only when every input the producer names in `changedInputs` is in the policy's
`correctable` list and its `comparedSubmissionDigest` equals the submission
digest of that latest round. The digest shows that the names were compared with
the round Casework holds, which a database restore or a change of producer
identity can otherwise break. The earlier stages' approvals then carry to the corrected
version, each recorded with the request it was given on, the digest approved and
the digest carried to. A change to any other input, a request without
`changedInputs` or `comparedSubmissionDigest`, another digest, or a policy
without `correctable` starts at the first stage. A digest without
`changedInputs` is refused as invalid. An approval is not carried to a request
its own approver initiated on a stage that excludes the initiator. The subject clock starts fresh.

The same producer reads `GET /v1/review-requests/{requestId}/result` or its
resumable result feed. A `ReviewResult` repeats the subject, policy, and
submission digest and carries a terminal status such as `approved`,
`rejected`, `answered`, `cancelled`, `superseded` or `expired`. A decided result
names its `outcome` and any `publicReason`. Cancellation, supersession and
expiry carry no decision payload. A configured completion destination receives a Standard Webhooks-signed
[completion wake](https://docs.registrystack.org/configure/casework-completion-receivers/)
with event, request and result identifiers. Delivery is at-least-once. A wake carries
no decision payload; the producer fetches the result and authorizes any later
mutation independently.

## Observe review and delivery status

Use a separate human access profile for people responsible for all queues and
producers in one deployment. Omit both operator and recovery profiles to keep
these reads disabled.
For example, add the following entry under the project's existing `accessProfiles`
when its human profiles use `sub`.

```yaml
review-monitor:
  principalClaim: sub
  requiredScopes: [casework:observe]
  actsAs: operator
```

Reserve this scope for the named operators. Upgrade clients that read policy
descriptions first. No policy uses this profile, so adding it changes no
policy digest.

Use the operator's Casework token without source headers. Start with
`GET /v1/operator/review-requests?state=reviewing&minAgeSeconds=3600` to find
requests open for at least an hour. The only other state is `closed`, which
withholds the outcome. Append `/{requestId}` to the collection path to check
one request. Use `GET /v1/operator/completion-deliveries?state=dead-lettered`
to investigate failed deliveries, filter by `requestId` or append `/{eventId}`
to the collection path for one delivery. A pending delivery after an attempt
appears as `retrying`. Acknowledgement does not prove the producer applied a
result. Check with the producer before taking further action.

Both lists filter before paging. Age starts at creation for requests and
completion for deliveries. The default limit is `inbox.defaultPageSize`
(25 unless configured). Choose `limit` from 1 to 100. Pass `nextCursor` as
`cursor` with the same filters to continue in ascending UUID order. Each page
reflects current state. An absent or expired detail returns 404.

## Redeliver a failed completion

Leave `operator` read-only. If someone needs to queue a failed completion
again, give that person a separate human profile with `actsAs: recovery`,
the same principal claim and its own scope such as `casework:recover`.
This grants the same deployment-wide reads plus one action. The client
upgrade step above applies to this profile too.

1. Check that the producer can handle a duplicate notification. Read the
   exact delivery with the recovery profile. Proceed only if it includes
   `redeliveryGeneration`.
2. Send `POST /v1/operator/completion-deliveries/{eventId}/redeliver` with
   that number in quotes in `If-Match`, a fresh `Idempotency-Key` and a
   JSON body such as `{"reasonCode":"receiver-recovered"}`. The other
   accepted reasons are `response-lost` and `incident`.
3. A 204 confirms queuing. Read the event again to check delivery. If the
   response was lost, repeat only the identical request with the same key.
   If the generation changed, check the new state and consult the producer
   before deciding whether to act again.

Casework restarts the existing worker's attempt budget with the same event,
destination and expiry. The review stays closed.

## Distinct approvals and source versions

Each approval in a stage must come from a different eligible person.
A development clients file may bind several clients to the same access profile.
Each client has its own identity and token. Two clients on a team's staff list
that resolve to the same principal are refused. Use two clients on one Staff
profile to exercise `requiredApprovals: 2` locally; separate profile names are
not a substitute for independent people.
A repeat claim after that person's decision returns `403 review.distinct-approver-required`.
The bounded `insufficient-distinct-approvers` task notice identifies a staffing shortfall without
listing team members. `caseworkctl doctor` warns when current serving-team membership cannot staff
a configured stage; offline `check` cannot inspect live Directory membership.

The BReg context provider checks the exported contract's id, revision and schema digest on every
read, before it releases a field. Casework and BReg can run different Registry Stack versions while
that contract is the same. `source.version-mismatch` means Casework cannot read the metadata of a
BReg on another version. `source.version-unavailable` means it cannot read the metadata of a BReg
that reports no version. Neither refusal echoes the peer's header or source data.

The task list's optional `unreadMessages` count is the number of party messages
past the office's shared read position. Casework uses the count only when the
caller's admitted BReg batch display reports `readerSide: official` on that
summary. Party-side summaries, older summaries without a reader side, zero
counts, and delegated institutional reads omit the marker. It is computed on
each list read and is never stored.

## Approval patterns

Create a submitted-snapshot approval project with a shared pattern:

```sh
caseworkctl init ./review --template two-peer-approval
caseworkctl check ./review
caseworkctl explain ./review
caseworkctl test ./review
```

`single-reviewer-approval` requires one reviewer. `two-peer-approval` requires
two distinct people on one Staff profile and creates two synthetic local
clients for them. `technical-check-then-authorization` creates a technical
check followed by a separate authorizer. Every pattern excludes the initiator;
the authorization stage also excludes earlier reviewers. Inspect the generated
policy, staffing, retention, and producer bindings before using it for your
institution.

A created project has no deadline. To add one, choose the number of working
days, the working week and the time zone. None of them has a default:

```sh
caseworkctl init ./timed-review --template two-peer-approval \
  --deadline-working-days 10 \
  --working-week sunday,monday,tuesday,wednesday,thursday \
  --timezone Africa/Cairo --due-time 16:00
```

Every stage then becomes due that many working days after it starts. Without
`--due-time` it is due at the end of that day. The clock marks a stage as due
and does nothing else: it decides nothing, reassigns nothing and reminds
nobody. Fill the empty `holiday-sets/holidays-1.yaml` with the days that are
not worked. An administrator publishes it to the running service, and until
then no due time is calculated. `provider add` takes the same options for a new
project. For an existing one it neither compares nor changes clocks.

By default, `negativeDecisions: settle` lets a rejection or request for changes
settle the review immediately. Set `negativeDecisions: advise` on a non-final
stage to record the finding and continue. On that stage, `requiredApprovals`
counts completed decisions by distinct eligible people, including negative
ones. The next stage opens when the threshold is met even if every finding was
negative. The technical-check pattern uses this mode; only the authorizer can
settle its review. A final advisory stage is refused with
`casework.review-policy.advisory-final-stage` at its `negativeDecisions` field.

Later authorized reviewers serving an active-stage task's effective queue can
read earlier advisory decisions and private reasons through the existing
decision history. Routing determines that queue; membership in the stage's
default queue alone does not grant access. Each advisory decision is
audited. The producer receives only the settling outcome and that decision's
public reason; earlier findings and reasons remain in Casework. `explain`
reports each stage's effective mode. Omitting the field preserves existing
policy behavior and digests.

## Current-source BReg review

To generate one of the approval patterns for an existing Proposal-mode Action,
use `caseworkctl provider add`:

```sh
caseworkctl provider add ./review --breg-project ./facility \
  --action correct-address --pattern single-reviewer-approval \
  --breg-package ./facility-package
```

The command reads BReg through the matching `bregctl` public CLI. Missing
review requirements, context, or reader grants produce
`casework.provider-add.breg-changes-needed`, proposed YAML, and no project.
The flat JSON report names the command result in `outcome`, such as
`changes-needed`, `created`, or `in-agreement`; `status` remains the process
result class.
Review and apply those source changes, then rerun. Existing context, policy
IDs, and authority names are retained. The suggested context contains the
Plan's used inputs and changed fields; a changes projection needs ordinary
Record read authority over those fields and rows. An inputs-only alternative
is printed beside that grant. Bypass writes are warnings for an operator to
assess, and documents are never added to the proposed context.

`bregctl check` rejects a Proposal-mode Action that writes an encrypted field,
even with an inputs-only review context. The error names the Action and field.
Keep the field encrypted and remove the write from the Proposal.
Leave any required review in place.

If the default context exceeds 64 context fields or 64 selected fields in one
changes projection, `caseworkctl provider add` stops without dropping fields.
Write a minimized `reviewContext` and rerun the command.

The command stops with `casework.provider-add.ambiguous-reviewer-boundaries`
when the Action's profiles use different row boundaries or state none, or when
a boundary depends on the caller: the principal claim, `sub`, a `registry:`
claim or a membership. Author the human reviewer's Proposal grant with the rows
a reviewer needs, then rerun. If that grant uses a membership, author its
context fields and Record grants too. Any other claim, a fixed value and
`unrestricted` are copied from the Action's targets under
`permissions.actions`. The explanation of the proposed profile names each
copied claim, which you replace if it identifies one person, and each record
type that is `unrestricted`. A Record grant that the reviewer's profile already
has keeps its `rowBoundaries`. The command preserves a complete reviewer grant
bound to `actorKind: human` and explicit `requesterClients`. Existing profiles
without a human binding remain unchanged; the proposed profile uses a separate
ID. Bind its suggested reviewer client ID to the intended UI clients before
applying it. Its status service must have only the selected Action's Review
status authority, with no Record, Action, other Proposal, or statistical
dataset authority.

When BReg is ready, Casework writes the pattern with exact current-source
pins and the native exported schema. With `--breg-package`, its compiled registry
revision must match the inspected project before pairing and schema comparison.
The selected policy ID must fit Casework's local identifier format. An exact
BReg policy selection must match the compiled Casework policy's version and
digest; matching exact selections and ID-only selections are both supported.
`--package-output` writes a package when creating the project and sets the
runtime example's package root to that destination.
Without a package it checks the generated project and prints the pairing
step. A repeat invocation compares effective policy values and the source status
profile, accepts explicitly written defaults, and rechecks agreement without
rewriting files. When `runtime.example.yaml` is present, its status profile must
match and its scopes must include every scope currently required by BReg;
additional operator-configured scopes are preserved. To write
a package for an existing project, use `caseworkctl package --output`.
Generated producer identities use reserved `.test` placeholders; runtime
examples contain secret references only. The command never edits BReg or
creates credentials.

The canonical project pins a BReg Proposal review-context export. Its
`facility-address-review` policy has `purpose: approval` and
`context.mode: current-source`, one provider and exact contract, and a vendored bounded
display schema. Casework keeps the request binding and derived task metadata,
not the current-source business projection. The provider exposes only the
capabilities a compiled policy uses. Human display, service status, and
task-grant context are separate purpose-bound reads; routing context remains a
separate capability. A BReg provider can expose task-grant context only when
the paired package declares a distinct `get-task-grant-context` service
profile with the exact source fields. `caseworkctl check` and the runtime
refuse a task template with `subjects` when the provider or runtime binding
omits that capability. There is no fallback to human display or service status.

Build the matching BReg package, then pair and verify its native export:

```sh
caseworkctl provider pair products/casework/examples/canonical-review \
  --provider-id facility-proposal-context \
  --breg-package /absolute/path/to/breg-package \
  --action-id correct-address --apply
caseworkctl check products/casework/examples/canonical-review \
  --against-breg-package /absolute/path/to/breg-package
```

The `registry-mcp` supporting service can use the default-off
`delegatedStaffReaders` contract for assigned-task listing and context reads at
`/v1/delegated-staff`. Each reader explicitly admits a trusted gateway,
represented staff profile, required scopes, short token lifetime and optional
source profiles, and names in `representedHuman` the claim that says the
represented person is human. Ordinary staff and producer routes retain their
own authentication. Current-source context additionally requires
`delegatedDisplayExchange` and an institution-approved source agent profile;
the Casework bearer is never forwarded to BReg. See
[the MCP gateway configuration](https://docs.registrystack.org/configure/citizen-chat-assistant/) and
[the staff runtime example](../platform/examples/mcp-runtime/casework.example.yaml).

Pairing refusals retain `casework.provider-pair.contract-mismatch`,
`casework.provider-pair.unserved-capability`, or
`casework.provider-pair.version-mismatch`. The diagnostic names the review
policy's contract path, the provider's capabilities path, or `--bregctl-bin`, with a
specific corrective action. Peer command output and secret values are excluded.

After the BReg Action changes what reviewers see, compare it with the project
and then copy the change:

```sh
caseworkctl provider refresh ./review --provider-id correct-address-context \
  --breg-project ./facility --action-id correct-address
caseworkctl provider refresh ./review --provider-id correct-address-context \
  --breg-project ./facility --action-id correct-address --apply
```

The first command lists the fields that reviewers gain and lose, and the fields
whose definition, source or classification changes. It writes nothing. `--apply`
writes the context pins, the display schema file and the retained export, and
keeps every other byte of `casework.yaml`. If a write fails, it puts the old
files back. If the command itself is stopped while it writes, the project can be
left with files that do not match: restore them from version control and run the
command again. Stages, outcomes, queues, producers and people never change.
The report warns when the policy keeps its version and when the BReg project
selects the policy by an exact digest that must change too.

The offline check compares the export's exact source, action, context contract,
and schema bytes with the Casework package. The registry revision is diagnostic
metadata; unrelated package changes do not alter the accepted context binding. Set
`runtime.yaml` `contextProviders.facility-registry` to the BReg URL,
`statusProfile`, token endpoint, exact audience/resource/scopes, status
reader secret references, and `humanSourceAuthentication.audience` (the BReg
resource audience for human source tokens). The status reader needs only the
BReg `get-review-status` purpose. It never supplies fields displayed to a
person. The human caller sends a separate source-audience bearer in
`Registry-Source-Authorization` alongside an authorized
`Registry-Source-Profile` for open work, source context, lists, decisions, and
new notes; Casework verifies that both bearers belong to the same direct human
and forwards only the source bearer to BReg. BReg applies that
profile's `get-review-context` disclosure and checks the exact Proposal
binding; Casework refuses or omits concealed or changed work. Open work must
also still be reviewable at the source: claim, decide, `next`, and reads of an
open task refuse or omit it once it is not. Decided tasks and settled requests
release their retained Casework-owned task, decision, history, and existing
notes under current Casework authority and retention. Their `/context` read
still requires current source disclosure. Once the request has left review
(it is terminal) and the exact source binding remains disclosed but is no
longer reviewable, the reviewer who recorded a task's retained decision may
read that task's context, and only that task's. Other eligible reviewers,
including the authors of other tasks on the same request, receive not found,
and an earlier stage's author receives not found while the request is still
in review. The author reads the source's current projection, still authorized
by the source with the caller's own source bearer and source profile, until the
result's retention ends. Casework checks authorship and the reviewer's current
membership, profile and retention before the provider read and re-checks them
after it (defence in depth). New notes still require current source
disclosure.
There is no generic Proposal read or source synchronization in this integration.

For local development, list BReg and Casework in one `rstack dev` plan. See
[the pairing guide](https://docs.registrystack.org/configure/casework/#pair-a-current-source-provider) for provider and secret-file configuration.
The BReg producer owns Proposal submission, cancellation, and result
consumption. Applying the Proposal uses a separate BReg principal and BReg's
own fresh authority check.

## Package, activate, and recover

Use a fresh Casework database for this pre-1.0 contract. It does not upgrade a
retired schema in place and never discards existing operator data to proceed.
The reviewed package contains `casework.yaml`, every referenced local schema,
provider description, and exact `SHA256SUMS`. Point `package.root` at that
package, and set `package.expectedDigest` to the printed package digest when
pinning a deployment. `runtime.yaml` also names a logical `databaseId`,
listener, OIDC verifier, access credentials, audit destination, and optional
context-provider bindings. Configure a distinct migration role for apply
where the database uses split roles.

```sh
caseworkctl check ./casework --runtime-config /etc/registry-casework/runtime.yaml
caseworkctl check ./casework --production
caseworkctl package ./casework --dry-run
caseworkctl package ./casework --output /srv/registry-casework/package
caseworkctl doctor --runtime-config /etc/registry-casework/runtime.yaml
caseworkctl plan --runtime-config /etc/registry-casework/runtime.yaml
caseworkctl apply --runtime-config /etc/registry-casework/runtime.yaml
caseworkctl status --runtime-config /etc/registry-casework/runtime.yaml
casework --runtime-config /etc/registry-casework/runtime.yaml serve
```

`generate identity-facts` writes the identity facts Casework expects of its
token issuer, so the issuer's configuration is derived from this product and
never written twice:

```sh
caseworkctl generate identity-facts ./casework \
  --runtime-config /etc/registry-casework/runtime.yaml --output ./casework.identity-facts.yaml
```

The facts state the issuer, audience, and admitted clients from the selected
issuer entry under `authentication.oidc.issuers`, the human-actor claim, each
reachable access profile's scopes and whether it requires a human (as Casework
does for a profile that does not act as a requester, or that initiates
reviews), and, when `taskAuthority` is configured and reachable from that
entry, the task authority as an assertion issuer, a status profile limited to
its admitted `statusClients`, and the exchange profile for the clients that
present its assertions. The assertion issuer's key location is
`<taskAuthority.issuer>/.well-known/jwks.json`, where the Casework service
publishes it. Pass `--issuer <id>` to select one issuer entry; `--issuer` is
optional when `authentication.oidc.issuers` has one entry and required when it
has two or more. The command refuses an unknown `--issuer`, a runtime file with
two or more issuer entries and no `--issuer`, a `scopeClaim` other than
`scope`, or an existing output file, opens no secret, and prints only the
output path and counts.

`check --runtime-config` checks authored configuration offline. At runtime
validation and service startup, Casework requires a matching
`taskAuthority.statusClients` entry for each BReg template unless it is
limited to Record reads (`get`, `lookup`, `list`, `revisions`, `snapshot`).
Proposal reads and writes require a mapping, as
[Status clients](https://docs.registrystack.org/reference/casework-task-grants/#status-clients)
describes. `check
--production` also reads the exact package input closure and points an unpaired
context provider back to its authored `description` with the `provider pair`
recovery command. It writes no package and contacts no runtime dependency. `plan` reads
the configured database; `doctor` also checks the audit destination. `apply` alone
uses the migration credential and records package activation. A candidate
that removes a still-needed policy, producer, profile, team, provider, or
contract is refused until affected reviews finish. There is no orphan bypass.
The service verifies the activated package before it serves traffic. Review
results, idempotency receipts, cursors, and accountability have separate
bounded retention; a producer should retain its request ID and original
idempotency key, retry safely after a lost response, and fetch the immutable
result after a completion wake. Audit failure refuses sensitive operations;
restore the audit destination and use `status` to inspect activation.
The [logical backup/restore proof](scripts/test-backup-restore.sh) runs a
submitted review against an owned disposable Docker database. It checks the
backup-point activation and holding, fresh readiness, and append-only audit
after a restore. A logical database restore does not rewind the external audit
journal or inherit authority from a later result.

The runtime's [configuration reference](https://docs.registrystack.org/reference/casework-configuration/) owns every field and
recovery diagnostic. JSON CLI reports use one versioned typed envelope with
machine-readable codes and suggested actions. A domain refusal exits 1,
invalid usage 2, and unavailable local or remote resources 3.

## Verification database

The maintained review checks use disposable PostgreSQL databases and unique
test schemas. Never point them at retained operator data. The aggregate runner
uses `CASEWORK_REVIEW_TEST_DATABASE_URL`; it defaults
`CASEWORK_ACTIVATION_TEST_DATABASE_URL` and
`CASEWORK_ASSIGNMENT_TEST_DATABASE_URL` to that URL when omitted. The native
BReg journey additionally needs `BREG_TEST_DATABASE_URL`. The separate
`caseworkctl` retained split-role session test uses `CASEWORK_TEST_DATABASE_URL`
and creates its own schema and role.

```sh
CASEWORK_REVIEW_TEST_DATABASE_URL=postgresql://localhost/casework_review_test \
  products/casework/scripts/check-review-examples.sh
```

That runner checks authored examples, generated contracts, review and migration
transactions, HTTP, grants, and the installed local-client journey. Its final
journey needs a running Docker daemon, Node, Python, and the documented native
build prerequisites. Focused product contract checks run with
`python3 products/casework/scripts/test_product_contracts.py`.

The cross-product task-grant journey is an ignored Rust test owned by the Casework
maintainer and the `casework-postgres` CI job. CI builds the Booking probe and runs the
exact ignored test against its disposable database and stock ThunderID. The journey loads
Evidence through its runtime configuration and crosses into Booking through its maintained
probe. To reproduce it locally, build the probe, export the inputs named by the test's ignore
reason, then run:

```sh
cargo test --locked -p registry-casework --features postgres-test --lib \
  approved_casework_tasks_reach_evidence_breg_and_booking_through_stock_thunderid \
  -- --ignored
```

The private-network issuer proof is a second ignored test, and no CI lane runs it. It starts
the pinned ThunderID image on a test-owned Docker network and checks that a runtime
configuration with `allowInsecureHttp: true` discovers that issuer at a private address.
The maintainer runs it on Linux before a release. The probe image is the release images'
pinned runtime base, which carries the probe's dynamic libraries:

```sh
cargo build --locked -p registry-breg --features runtime --example oidc-runtime-config-probe
export BREG_OIDC_NETWORK_PROBE_BIN="$PWD/target/debug/examples/oidc-runtime-config-probe"
export BREG_OIDC_NETWORK_PROBE_IMAGE="$(sed -n 's/^FROM \(gcr.io[^ ]*\) AS runtime$/\1/p' release/docker/Dockerfile.casework)"
docker pull "$BREG_OIDC_NETWORK_PROBE_IMAGE"
cargo test --locked -p registry-casework --features postgres-test --lib \
  configured_private_thunderid_is_discovered_on_an_owned_docker_network -- --ignored
```

The test removes its container and network. Use the default `target` directory, or point
`BREG_OIDC_NETWORK_PROBE_BIN` at your `CARGO_TARGET_DIR`.

For an explicitly declared synthetic browser run, `rstack dev` binds the run
issuer itself. It checks that the existing producer's exact issuer, profile and
subject match the plan's declared development identity and grant, writes the
allocated loopback issuer into a private copy of the project, then runs the
public `caseworkctl check` and `package` on that copy. Subjects and grants never
change. Initiator opt-in acknowledges issuer trust under the existing producer,
not an enforced subject allowlist. See the
[run declaration](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/).
