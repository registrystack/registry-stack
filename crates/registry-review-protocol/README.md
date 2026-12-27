# Registry review protocol

This crate owns the runtime-free wire types exchanged between an admitted
producer and an independently authorized review provider. Registry Casework
provides human review; Registry Coordinator may hand a workflow item to Casework
under its own admitted producer identity.
Business sources such as BReg use the types to bind submissions and verify
results without depending on the Casework runtime, task model, policy engine,
or database.

Producer operations select an optional provider profile with the
`accessProfile` query parameter and bounded
`Registry-Review-Validation-Path`/`Registry-Review-Validation-Reason` diagnostics.
Problem type URIs may belong to the provider. Clients treat them as opaque
identifiers, never dereference them, and conservatively classify unknown failures.
Provider-specific human task and policy-evaluation APIs remain provider-owned.

`TimedReviewCreateRequest` binds a positive elapsed interval in seconds to
the complete original submission. Use `timed_submission_digest`, retain the
authenticated producer ID and store the entire `TimedReviewRequestAccepted`.
The original submission digest for ordinary requests is unchanged.
`TimedReviewResult::check_for` rejects a different accepted tuple, a decision
outside the interval or a premature expiry. The terminal status `expired` is
payload-free and is distinct from HTTP 410, which means the evidence is no
longer retained. `ReviewAcceptance` separates the original receipt recovery
deadline from result retention, which starts at settlement.

A policy that accepts independent initial work advertises
`Registry-Review-Work: registry.review.work.v1`. Post `ReviewWorkSubmission`
to `/v1/review-submissions/work`. It includes a fresh opaque `workId` UUID,
the pinned `request` naming its procedure, step and first round, and
optionally `expiresAfterSeconds`. Keep the actual case in `request.subject`.
The admission and result both carry the digest of the complete submission
computed by `work_submission_digest`. Preserve the key for recovery.

A policy advertising `Registry-Review-Group` with value
`registry.review.group.v1` uses `ReviewGroupSnapshot` in the same work
submission's protected submitted context. The decision policy pin identifies
the permitted roles. A single answer carries its role and, for a relationship,
its item key and revision. A fresh visit names its exact predecessor. It has a
fresh work ID and starts at round one. A decision includes every role and its
final proofs in canonical member order. Use `ReviewGroupSnapshot::read` to
check the shape of the snapshot. Only the display belongs in ordinary task
views. Casework still verifies eligibility, membership, separation and
successor authority. BReg must recheck membership when committing a write.

An authenticated single-policy response advertises close by creation key
with `Registry-Review-Close: registry.review.close.v1`. The producer posts a
`ReviewCloseRequest` with `producer`, `source` and the original `policy` selector
to `/v1/review-submissions/close`. It includes the original `Idempotency-Key`
and `Registry-Review-Submission-Digest` headers. A successful response names
the authenticated producer and returns `ReviewSubmissionClosure`. Check
`keyDigest` with `review_submission_key_digest` and match `submissionDigest`
against the complete original request. A `prevented` key cannot create work.
Both `cancelled` and `already-terminal` carry the exact admission and retained
result. An earlier winner is immutable. No response grants authority to
act on a source.

Successful creation and recovery responses may include `Registry-Review-Producer`.
It names the authenticated producer selected by the provider, not an identity
inferred from a digest. The header has one value of 1 to 128 ASCII letters,
digits, hyphens, underscores, periods or colons. Registry Casework supplies it
on both 201 creation and 200 recovery. The accepted JSON envelope is unchanged.

The submission digest covers the authenticated producer, source namespace,
and complete create request, including its original `PolicySelection`.
When a request names a human initiator, `HumanIdentity` carries the issuer,
the principal claim name, and that claim's value. A provider uses the claim
name only to verify its configured identity agreement. It never reads another
claim from the producer's token.

An ordinary approval has no result data. Only a policy that defines a
signed approval form may return an approved object. Check such a result with
`check_with_approval_form(Some(&pin))` or, for elapsed intervals,
`check_for_with_approval_form(&accepted, Some(&pin))`. The pin is a trusted
`PolicyBinding` installed independently of the response. A different ID,
version or digest never enables that object. The receiver must still check
every selected property against the installed policy and proposed effect.
The payload-free approval checks remain the default.

For named work, keep `work.procedure` and `work.step` stable across filings.
Use a higher `work.round` for another request on the same unchanged filing.
Casework orders different revisions as canonical positive integer strings
in the unsigned 64-bit range. It rejects ambiguous replacements. Keep the
original submission and key to recover identical work after a lost reply.
Omitting `work` keeps the legacy contract.

On a resubmission, the optional `changedInputs` names the inputs whose values
differ from the version the provider received before: at most 256 distinct
names, never values. An empty list says no input changed. A producer that
cannot narrow the change leaves the member out, and the provider then treats
the whole subject as changed. Name inputs only when nothing else in the
reviewed effect changed. BReg leaves the member out for a Rhai planner or when
anything beyond the inputs moved, such as a target's revision or a value a
change replaces. Casework carries earlier approvals only when every named
input is correctable under its policy. The list is part of the submission
digest, so a retry sends the same list. A request without it has the same
digest as before the member existed.

`comparedSubmissionDigest` goes beside the list. It is the `submissionDigest`
the provider returned when it accepted the exact earlier submission the list
was compared with. The names say nothing about changes made before that
submission, so a provider that holds another round as its latest must not
carry approvals from it. Casework resumes only when the digest equals the
submission digest of the round it would resume. A list without the digest
stays valid, and the provider then treats the whole subject as changed. A
digest without the list is refused, like a policy version without its digest.
The digest is part of the submission digest too, so a retry repeats it.

`work` names the piece of the producer's work a request is for: a `procedure`,
a `step` and a `round`, a whole number from 1 that is 1 when left out.
Procedures that share a policy can then ask about the same subject side by
side. The provider compares the three parts and gives them no other meaning.
A request is a repeat of an earlier one only when all three match. It
supersedes, and resumes after a return, only requests of the same procedure
and step, whatever their round. A request without `work` is apart from every
request that has it. `work` is part of the submission digest, where round 1 is
the same digest named or left out, and a request without it has the same
digest as before the member existed. `procedure` and `step` are identifiers of
at most 128 bytes that a provider may keep after it erases the request, so they
hold no personal data. A provider that does not know the member refuses the
request, so upgrade the provider first.

The default selector is `{"id":"review-policy"}` and delegates version choice
to the trusted provider at first acceptance. Strict mode adds both `version`
and `digest`; partial pins are invalid. The provider atomically persists the
concrete `PolicyBinding`, policy snapshot and idempotent acceptance. Retries
recover that acceptance before consulting current policy. Results repeat the
accepted exact binding, while the original selector and submission digest stay
unchanged. A new request from the same producer for the same subject and
policy supersedes every live one: the provider settles each as `superseded`.
The subject here is its source, type and identifier, not its version. When the
request names `work`, it supersedes only live ones of the same procedure and
step. JSON
values are bounded by canonical byte size,
nesting depth, and node count so the same contract applies to parsed and
programmatically constructed values.

`ReviewRequestView.progressCode` is an optional, provider-authored projection
with the bounded local-identifier grammar `^[a-z][a-z0-9_-]{0,63}$`. Providers
omit it unless a producer explicitly requests progress. It is not a shared
stage model: absent mappings and terminal requests have no code, and raw
provider stage, task or reviewer details remain provider-owned.

The crate contains no HTTP client, credentials, persistence, source adapter,
policy evaluator, reviewer task, or source execution code. In particular, a
completion envelope is only a synchronization hint. It cannot carry approval
evidence or authorize a source operation.

An ask is a reviewer's request for more from the subject's owner. The provider
owns it. The producer finds it through the ask feed (`GET /v1/review-asks`,
announcements of ids and times only), reads it at
`/v1/review-requests/{requestId}/asks/{askId}`, and reports it answered with
`POST .../answer`. `ReviewAsk` carries reviewer text bounded like a public
reason, up to eight distinct `wants` (`answer`, `document`), an optional
absolute `dueAt` and a state (`open`, `answered`, `expired`, `closed`).
`askedAt` comes first: `dueAt`, `answeredAt` and `closedAt` are never before it.
`answeredAt` is present exactly when the ask is answered, and `closedAt` exactly
when it is expired or closed. An expired ask has a `dueAt`, and its `closedAt`
is not before it. `ReviewAskAnswer` holds only the subject binding and the
answer time, so it cannot carry the answer itself. The answer time has at most
microsecond precision, so the producer stores and replays exactly the value the
provider keeps.

Rules for the provider:

- A provider judges an answer by its `answeredAt`, not by when it arrives. An
  answer whose `answeredAt` is at or before `dueAt` is accepted even if the ask
  already reads `expired`, and the ask then reads `answered`. A delivery delay
  never makes an on-time answer late.
- Only a not-open ask refuses an answer with 409 and the problem code
  `review.ask-not-open` (`REVIEW_ASK_NOT_OPEN_PROBLEM`). Every other 409, such
  as a reused idempotency key, carries its own code.
- A concealed or unknown ask is an empty 404, as for the result read.
- A provider sends only want kinds the producer's protocol version knows. An
  unknown kind is refused when the ask is decoded, so a producer on an older
  version cannot read the ask at all. The limit of eight wants stays for kinds
  that may repeat.
- A provider validates an ask with `ReviewAsk::check` before it stores it.

Keep producer and provider clocks synchronized within five minutes: Casework permanently refuses an `answeredAt` beyond that future tolerance with `review.ask-answer-time-invalid`.

Rules for the producer:

- Never stall the feed on one bad ask. For a deterministic refusal (a
  protocol failure on the ask, or a not-found), record it and move on. For a
  transient failure (transport, 5xx), stop the page and retry from the same
  cursor.
- A stored copy of an ask only moves forward: `open` becomes exactly one of
  `answered`, `expired` or `closed`, never back. Two readers of the same ask
  must not store an older copy over a newer one.
- After a `NotOpen` outcome, read the ask to learn which state it is in.
- Use one idempotency key per ask, and store it with the `answeredAt` that was
  sent, so a retry after an ambiguous failure replays the same body.
