# Registry Casework Node binding

This internal napi-rs binding supplies the `casework` module assembled into
`@registrystack/client-node`. Applications should use that unified package.

Producer, human-review, and Directory calls take a bearer token and an explicit
Casework profile. Current-source context operations also take the caller's source
profile; submitted-context reviews need no provider or source profile.
The binding does not retain credentials and exposes no browser credential API.
Transport configuration uses `attemptTimeoutMilliseconds`,
`connectTimeoutMilliseconds`, and `maximumResponseBytes`.

`reviewTasks(token, profile, { ownership: 'assigned-to-me' })` filters the
reviewer inbox before pagination. `supervisoryReviewTasks` provides current
supervisors with bounded task and accountability references for served queues.
Its `state` is a holder-free string. A single decided-task read carries `decisionReceipt` only for the principal
whose decision it records.

`ownReviewDecisions(token, profile, { queue: 'review', limit: 25 }, sourceProfile)`
discovers that caller's retained decisions, newest first, without a saved task
link. Rows carry only task/request ids, queue, producer `requesterReference`
and the own `decisionReceipt`; reopen with `reviewTask`. Author, pinned deciding
profile, membership, queue service, source visibility and result retention are
checked before disclosure. Prior holding is not authorship. Keep the caller,
profiles, queue and own-decisions view unchanged when following `nextCursor`;
on `410 review.result-expired`, refetch without a cursor.

`decisionReceipt.outcome` names the outcome every decision selects, and
`decisionReceipt.outcomeLabel` is the decision-time pinned policy label, never
the current policy's label. The explicit
audited `reviewAccountability` read also returns that receipt through its
independent accountability retention, including after result erasure. Own history
and single-task receipts end at result expiry or erasure.

Pass `{ requestId: canonicalRequestUuid, queue: 'review', limit: 25 }` to
`supervisoryReviewTasks` to select a shared request before pagination.
Add `state: 'open'` to find only open tasks. The optional exact `state` filter
accepts `open`, `held`, or `decided`, alone or with `queue` and `requestId`.
The binding validates the UUID before I/O and checks each row against the
requested UUID and state. Unknown or inaccessible requests
produce a neutral empty page under current list semantics. The reference
grants no decision, content, or accountability authority.

A partial page can be empty. While `page.value.nextCursor` is present,
pass that opaque value as `cursor` on the next call with the same profiles
and filters. Start without a cursor if you change any filter.

Task grants use the current human profile for template previews, grant
approval, listing, and revocation. Approval accepts only the template ID and
version, with the task revision and a caller-owned idempotency key. The preview
contains the exact destination, purpose, immutable bounds, derived subjects,
and lifetime; the grant list omits stored subjects. Agent assertion and grant
status calls take only a bearer token and grant ID, without human or source
profile headers. The binding retains no credentials and resends no mutation
beyond the bounded same-key retry below.

Previews and grant views include `authorizationMode: "deferred"` for a deferred
template; omission means the existing immediate mode. Approval still selects
only the governed template ID and version. Keep the grant ID, original deadline,
and business operation's idempotency key across a delay or restart. Acquire a
fresh assertion when executing; its short credential lifetime does not extend
the approved deadline. See the [task-grant lifecycle](https://docs.registrystack.org/reference/casework-task-grants/)
for expiry, revocation, and changes that require another approval.

A keyed mutation whose outcome is unknown (a timeout or broken exchange after
it was sent, an unusable answer, or a 5xx) is resent identically under the same
key up to `maximumMutationRetries` times: 0 to 2, default 2, and 0 sends it once.
Reads, unkeyed operations, `redeliverCompletion`, and review request creation
and cancellation are never resent automatically.
When the returned `CaseworkClientError` still reports `outcomeUnknown`,
the mutation may have taken effect: recover by sending it again under the same
key, because a new key could apply it twice. `outcomeUnknown` is false for a
configuration or request defect, a connection never established, and every 4xx
refusal. It is false for `410 idempotency.expired` too, but there an earlier
attempt under the key committed and only its stored response was erased by
retention: reconcile the original operation, by reading the task, review
request, or directory, before choosing a new key.

`reviewPolicies` and `reviewPolicy` return compiled policy closures. Admission
supplies the exact `{ id, version, digest }` in `policy`. Use a binding from the
reviewed project or explicitly accept a discovered closure; keep that binding,
the complete request, and the idempotency key unchanged during recovery.

This producer function uses the standalone decision policy. The host supplies
its declared trusted-producer ID, real immutable subject binding, and retained
idempotency key. `submissionDigest` validates and hashes locally through the
same Rust implementation as admission; it performs no network or token work.

```js
const { casework } = require('@registrystack/client-node');
const client = new casework.CaseworkClient({ baseUrl: 'https://casework.example.invalid/' });

async function submitReview(token, producerId, policyBinding, subject, key) {
  const request = {
    policy: policyBinding,
    subject,
    requesterReference: subject.id,
    context: {
      mode: 'submitted',
      snapshot: { summary: 'Confirm the prepared batch', reference: subject.id },
    },
  };
  const digest = casework.submissionDigest(producerId, subject.source, request);
  const { value: accepted } = await client.createOrRecoverReviewRequest(
    token, 'requester', key, request, digest,
  );
  return accepted;
}
```

Persist the accepted binding and use `reviewResult` or the authenticated
`reviewResults` feed. A `ReviewResult` records a human outcome and grants no
external apply or write authority; the producer independently authorizes any
later business mutation. A policy mismatch requires reviewing the changed
policy, not replacing the expected digest during a retry.

`ReviewStaffingQuery` accepts all five subject selectors together, a visible
reference, queue, ownership, and `sort` (`due`, `subject`, or `reference`).
`nextReviewTask` returns one due-ordered task or null; `reviewTaskHoldings`
returns a bounded page. Caseload and clock preview/apply calls apply only the
revision-fenced preview ID. Keep filters and caller profiles unchanged across
snapshot cursors; after `410 review.result-expired`, start again without one.

The client accepts development-marked responses by default. Set `refuseDevelopmentPeer: true` when constructing the client to reject them.
