# Registry Casework client

`registry-casework-client` is the canonical bounded Rust client for Registry
Casework. Its public model is ReviewPolicy, ReviewRequest, ReviewTask, Decision,
and ReviewResult, with policy discovery, producer admission and recovery,
review task staffing, private decision drafts, receipts, and Directory operations.
A ReviewResult records the review outcome and grants no authority to mutate
another product. It does not contain Base Registry
Engine routes or policy authority.

For a deadline, `timed_review_policy` verifies the provider capability and the
policy closure. Check the exact approved pin. Submit the full interval and
request via `create_or_recover_timed_review_request` and persist its
`TimedReviewRequestAccepted` before consuming a result. `review_acceptance`
reads the creation receipt window and any terminal retention date for timed
and ordinary requests. `timed_review_result` reads evidence. A repeated
`settle_review_expiry` asks the owner to check its clock under lock.
Only `ReviewResultResponse::Available` with `TimedReviewResultStatus::Expired`
proves a deadline ended the work. `ReviewResultResponse::Expired` means the
evidence is gone. For a withdrawal use `cancel_timed_review_request` and
check whether it won.

For independent requests that share a filing and policy, verify
`work_review_policy` first. Submit a `ReviewWorkSubmission` through
`create_or_recover_review_work`, keeping its original key and the digest from
`work_submission_digest`. Use `lookup_review_work_acceptance` to read a lost
acceptance without creating work or `close_review_work` to withdraw.
For a policy with `requiredAnswers`, submit a `ReviewAnswerSubmission` snapshot.
Keep the visible `display` separate from `answers`, with one current
`ReviewAnswerReference` per role from independent work on the same filing.
Office corrections use their own contract.

Before admission, use `closable_review_policy` to check the owner's close
capability. For withdrawal without an acceptance, call `close_review_submission`
or `close_timed_review_submission` with the expected producer ID, original
creation key, request and digest. Keep the returned `ReviewSubmissionClosure`.
A lost reply is recovered by the same close, never by submitting the work.
[Casework's withdrawal guide](../../products/casework/README.md#stop-a-submission-whose-acceptance-may-be-lost)
describes the three outcomes and the retention boundary.

For a signed approval policy, scope the producer client with
`with_approval_form(binding)` using the independently installed ID, version
and digest. Keep a plain client for ordinary approvals. A person holding a
task can inspect a prior signature at this stage in `signed_form` on the
verified task context. Sign the identical outcome, fields and ordered file
references via `DecisionKind::ApproveForm`. Ordinary approvals still use
`DecisionKind::Approve`.

Use `attach_review_task_file_at`, `review_task_file_at` and
`remove_review_task_file_at` with `Some(&ReviewFileSlot { field, index })`
for a named upload. Indices start at zero. Legacy single files retain the
same methods without the `_at` suffix. Wait for readiness and preserve the
complete returned reference, including its content digest and version.
The opening methods address that exact version. Result and task reads
still require the caller's current authority. See the [signed form
guide](../../products/casework/signed-forms.md) for multi-signer examples.

Reviewer discovery accepts the optional `ReviewTaskOwnership::AssignedToMe`
or `Unclaimed` filter. `supervisory_review_tasks` is a separate bounded view
for current supervisors of served queues; its rows contain only task and
accountability references, and its state is a holder-free string. A single decided-task read includes
`decision_receipt` only when `decided_by_caller` is true, so response-loss
recovery exposes the caller's own decision without private reasons or result
data.

Every decoded `ReviewTask` across Rust and the native Node.js and Python
bindings requires an explicit boolean `heldByCaller` (`held_by_caller` in
Rust), matching the Casework OpenAPI schema and the generated TypeScript
client (`@registrystack/client`), while `title` stays optional. A missing,
`null`, or non-boolean `heldByCaller` fails decoding with a protocol body
error (`CaseworkProtocolFailure::Body`) instead of defaulting to `false`. An
explicit `false` means only that the caller does not hold the task, not that a
colleague does, because `open` and `decided` tasks also report `false` (check
`state`). Pair the client with a compatible Casework server that emits boolean
`heldByCaller`, and add it to custom HTTP test fixtures or mocks. Stored
idempotency receipts keep their contract and replay with boolean `heldByCaller`.

`own_review_decisions(auth, &OwnReviewDecisionQuery)` discovers the caller's
retained decisions after a fresh sign-in. Optional queue, limit and continuation
select a bounded page ordered newest decision first. Each `OwnReviewDecision`
contains task/request ids, current queue, the retained producer
`requester_reference`, and the same own `decision_receipt` a single task read
returns. Current deciding profile, team, queue, source and result retention
checks apply; prior holding is not authorship.

Every receipt names the `outcome` its decision selected and includes the
optional `outcome_label` from the decision's pinned policy, so later policy
edits cannot relabel a selection. The separately audited Supervisor `review_accountability` read also
exposes that receipt through accountability retention, after result erasure.
No context or structured result is added to either read.

Set `SupervisoryReviewTaskQuery::request_id` to the canonical request UUID to
find a shared request. To list open tasks, set `state` to
`Some(SupervisoryReviewTaskState::Open)`. The other exact states are
`Held` and `Decided`. Use `None` for all states. Casework applies these
filters with `queue` before pagination. You can still set `limit`.
The client rejects a response row
for another request or state.
Unknown or inaccessible requests return the same neutral empty page under
current list semantics. A reference grants no authority to decide, read review
content or retrieve the separate audited accountability record.

While `page.value.next_cursor` is `Some`, pass it unchanged as `cursor` with
the same caller, profiles and filters, even on an empty page or one marked
`complete`. The client rejects partial pages without a cursor.
On `410 review.result-expired`, restart without the cursor.

Supervision resumes from a live position. Later tasks can enter or leave
the selected state between pages. Restart without a cursor to see changes
at or before that position. Server-issued checkpoints expire within 15 minutes.
Without a `state` filter, a disclosed task ID can serve as the cursor without
that time limit. Current visibility, membership and retention still apply.

Producer, human-review, and Directory calls take a bearer token and explicit
Casework profile. Agent assertion and grant-status calls take only a bearer
token and grant ID. Open current-source task reads, context, lists, mutations,
and new notes take the human caller's source profile. A retained decided-task
read and settled history use Casework authority without a source profile;
submitted-context tasks need no provider. The client never retains a
human token or follows redirects, and it resends a mutation only under the
bounded same-key retry below. Direct mutations carry the task or directory
revision the caller displayed and a caller-supplied idempotency key.
Response-loss recovery reuses the original key. Read the decided task to
recover the caller's retained receipt; producers poll the accepted request or
resume the authenticated result feed.

The native Rust `CaseworkTaskAssertionSource` obtains a fresh task assertion
using only the agent's narrow bootstrap scope. A Casework 4xx refusal, including
an expired, revoked, or absent grant, becomes a fixed-text invalid credential
error. HTTP 408, 429, 5xx, and transport failures remain transient. The source does
not resend an assertion request or expose remote problem values in token errors.

## Unknown outcomes and the same-key retry

A 5xx answer may follow a commit, and so may a timeout or a broken exchange
after the request was sent. `CaseworkClientError::is_outcome_unknown()`
reports those cases, and an oversized or unparseable answer, as true; it is
false for a request defect, a connection that was never established, and
every typed 4xx refusal such as `idempotency.key-reused` (409) or
`idempotency.expired` (410). A 410 does not run the mutation again, but an
earlier attempt under the key committed and only its stored response was
erased by retention: reconcile the original operation, by reading the task,
review request, or directory, before choosing a new key.
`CaseworkClientError::mutation_class()` agrees with it: `Ambiguous` exactly
when the outcome is unknown.

The client resends a keyed mutation whose outcome is unknown, with the same
key, headers, and body bytes, at most twice by default, waiting 250 ms and
then 500 ms, or the service's `Retry-After` when that is longer and at most 5
seconds. Casework answers every 503 with `Retry-After: 5`, so a resend after
one waits 5 seconds. A longer requested wait ends the retries. Configure the
count with `CaseworkClientConfig::with_maximum_mutation_retries` (0 to 2; 0
disables the resend). Reads, unkeyed operations (task grant revocations, task
assertions and previews), `redeliver_completion`, and the review request
create and cancel calls, which go through the review client's single exchange,
are never resent automatically. Each attempt has the full attempt timeout,
so a call can take up to three attempt timeouts plus the waits.

When the returned error still reports `is_outcome_unknown()`, recover by
sending the same request with the same key, which the service replays or
settles. A new key could apply the mutation twice. A refusal that answers a
resend does not prove the earlier attempt left no effect, so the client then
returns the earlier unknown-outcome error instead of the refusal.

## ReviewTask staffing

`ReviewStaffingQuery` selects an exact five-part `SubjectBinding`, a visible
reference, queue and ownership; `ReviewTaskSort` chooses due, subject or
reference ordering. Partial bindings fail before I/O. `next_review_task` returns
one eligible task or `None`; `review_task_holdings` returns a bounded page.
Keep the caller, source profile, selectors, sort and limit unchanged across cursors.
Staffing cursors expire after 15 minutes. Filtering or sorting by reference
binds the cursor to a snapshot of the results. Other staffing queries resume
from a saved position.
Current-source disclosure is rechecked before matching and ordering; a broad
live-reference query can require narrowing, and stale continuation is refused.

Caseload movement and clock recomputation use preview and apply calls. Apply
sends the returned preview ID and the caller's idempotency key. The service
revision-fences the preview's complete task set and refuses changed work
atomically. Clock recomputation uses each request's pinned policy closure.
Admission sends the exact reviewed or explicitly accepted discovered
`PolicyBinding` in `ReviewCreateRequest`. Compute its producer-bound digest
locally with `submission_digest(producer_id, source_namespace, &request)`;
Node and Python expose that same implementation as `submissionDigest` and
`submission_digest`. A changed expected binding is refused without accepting
work. Keep the binding, request, key, and digest unchanged during recovery.


### Separate human source credentials

For an explicitly configured current-source provider, borrow a separate source
bearer for one call without changing the client's state:

```rust,ignore
let source = HumanSourceCredential::new(&source_token, declared_source_profile);
let auth = CaseworkAuth::new(&casework_token, selected_casework_profile)
    .with_source_credential(source);
let page = client.review_tasks(auth, &query).await?;
```

Casework independently verifies both credentials as the same direct human;
BReg still decides source client, profile, scope, purpose and disclosure. The
source selector is explicit. A conflicting `with_source_profile` refuses before
I/O. Human reads of a current source require `HumanSourceCredential`; omitting
it refuses before source I/O with `401 source-authorization.required`. Never
put the source token in a task, draft, request body or recovery object.

Node ordinary source methods append optional
`sourceCredential: {sourceProfile, token}` after existing positional arguments;
task-template/grant read options contain `sourceCredential` instead. Python
uses the optional `source_credential` argument with `source_profile` and `token`
keys. Native capability is `registry.casework.human-source-credential.v1`,
returned by `humanSourceCredentialContract()` or Python
`human_source_credential_contract()` on the loaded native client. Missing or
unknown capability must fail closed; package versions, function arity and
silently ignored extra arguments do not prove support. Source-free release,
revocation, accountability, requester history and delegated routes cannot use
this credential.

For an opted-in [office exchange](../../products/casework/office-exchanges.md),
the current holder uses `request_followup`, `task_followups` and
`open_supplement`. The original filing initiator uses `applicant_followups`,
`attach_supplement` and `reply_followup`. Retain the original prompt when
recovering a reply. An upload alone keeps the attachment private.

The original producer calls `create_or_recover_successor` with the exact
predecessor ID and result proof, an idempotency key and the expected new
submission digest. Preserve the two linked bindings. For a timed successor
read the deadline with `review_acceptance`. The original decision remains
a historical fact. Its presence does not establish current authority.
