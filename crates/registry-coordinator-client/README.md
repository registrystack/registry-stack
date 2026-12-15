# Registry Coordinator client

A bounded server-side client for Registry Coordinator's HTTP contract. Build
this crate from source. The unified Node.js and Python client packages carry the
`coordinator` namespace from v0.44.0, built from the internal bindings. Browser apps call their
own authorized server routes.

The operations are `workflow`, `start`, `list`, `status`, `inspect`, `reconcile`,
`retry_same`, `retry_same_if`, and `cancel`. The operator routes (doctor, holds, execution
recovery and retention) are not part of this client; `coordinatorctl` owns them.
`workflow` discovers the permitted active input and outcome contracts under current start
authority, including the computed `workflowRevision`, without starting a run. Admission requires
a caller-chosen idempotency key and `{workflow, workflowRevision, input}`. HTTP
200 confirms admission and returns the run's current status. The runtime
answers the same run again for the same caller, workflow, key, expected revision, and input, and
refuses conflicting revision or input under that key. A fresh start must match the active revision;
a mismatch is `409 workflow.revision-mismatch`. Recovery of an unknown admission retains the
original revision even when activation changes. A key is scoped to the caller and
the workflow, so the same key under two workflows starts two runs, and an allowed workflow
the deployment does not serve is refused with 404 `workflow.not-served`, a known
outcome the client never resends. When an admission's outcome is
unknown, after a timeout or broken exchange or on a 5xx answer, the client
resends the identical request under the same key, at most
`with_maximum_mutation_retries` times (2 by default, at most 2, 0 disables it).
It never resends after a 4xx status line. An error that still leaves the
outcome unknown may have admitted a run: the caller retains the exact key,
workflow, revision, input, and service identity in durable state before dispatch and
recovers under that same identity. Changing the key or the verified
issuer/subject can create another run. `workflow`, `list`, `status`, `inspect`,
`reconcile`, `retry_same`, `retry_same_if` and `cancel` send exactly once. The
retry methods and `cancel` take no idempotency key, so the client never resends them: after an
error that leaves the outcome unknown, read the run before asking again.
`list` takes a limit from 1 to 100 and returns the first page of runs the
caller may read, newest admission first. `list_page` also accepts the opaque
cursor returned as `next_cursor`, an exact state, an attention filter, a BReg
Proposal id and a turn. Pass a cursor unchanged with the same caller and
filters. Attention means the effective states `attention` and `failed`; the
state filter exposes all eight closed runtime states individually. `proposal`
selects runs waiting on that Proposal, and `turn` (`party`, `official` or
`nobody`) selects runs whose Proposal wait last showed that turn. The client
cannot check those two filters against a returned run, so it trusts the
runtime for them. A returned page must match the requested
filters and list distinct runs in strictly descending `(admittedAt, runId)`
order, the order its cursor continues from.

The computed Workflow revision identifies execution semantics, including the typed input,
graph, declared outcomes, used Operation and Function revisions, and host execution contracts.
Presentation titles and descriptions do not change it. Exact package bytes have a separate
package checksum. Status retains the admitted `workflow` and `workflowRevision` after upgrades.
The client ignores response members it does not recognise, so a newer runtime
can add members without breaking it, and it keeps none of their values.
Every returned run identity must be nonnil, and its deadline must follow its admission.
Historical deadlines remain readable; this check does not compare them to the local clock.
A finished run requires an outcome. Other states carry no terminal evidence, except
`attention` with `restoreReviewRequired` after a leased Finish commits during restore review.
That retained outcome does not complete the operator's recovery review. Output may be null
for an authored null result or after retention; non-null output always requires an outcome.
Run and step `failurePath` values preserve valid RFC 6901 pointers, including the empty
root path. Validation checks their syntax without resolving them against omitted command data.
Inspection requires `retryAllowed` to be true
exactly when its blocking `reason` is null. Each wait has a minimum interval from 30 to
86,400 seconds, a positive observation limit, and a count no greater than that limit.
Inconsistent documents are protocol failures;
a malformed successful admission or control answer leaves the outcome unknown and is never
automatically resent. Inspection adds accepted or unknown `effects` and named completion `waits`, including pinned
revisions, deadlines, next observations, persistent floors, and count/limit. A wait that
follows a BReg Proposal also carries `lastObservation` (state, turn, submission version,
any hand-off refusal code, when it was read and since when Coordinator has seen that state)
once a read has answered. A BReg Proposal wait or an active Casework review wait can carry
`requestLink` from its connection's template. Coordinator keeps original inputs, raw product
responses and prepared requests in protected custody.
The reviewed Workflow declares any terminal output projection.

`retry_same_if` is the conditional form for operator interfaces. It binds the
request to the exact Coordinator step name and positive generation from the
latest inspection, and Coordinator refuses it if either value is stale. The
legacy `retry_same` remains available for callers that do not supply that
freshness check. Inspection's optional `recovery.retry_authorized` member is
absent for an older Coordinator and otherwise preserves the caller-specific
`true` or `false`. An explicit `null` is refused as a malformed response.

`coordinatorctl types --project DIRECTORY --language typescript --output FILE` and the equivalent
`--language python` export typed Workflow wrappers over the maintained public generic clients.
Their `start`, `get`, and `cancel` methods pin the compiled revision and check returned workflow
identity and declared outcome names. They add no transport or authorization semantics; runtime
schema checks remain with Coordinator. Regenerate the wrapper when the execution contract changes.

Status is protected by current Coordinator policy and ownership. A run started
by a backend is owned by that backend, even when its input mentions a citizen's
record. Applications must independently authorize source-record access and use
their explicit record-to-run correlation before displaying selected progress.
The same holds for start input: Coordinator does not compare the identifiers a
backend passes with its subject, so the backend authorizes them first.

`reconcile`, `retry_same`, `retry_same_if` and `cancel` take a `CoordinatorReason`
(`OperatorReason<CoordinatorReasonCode>`): one of Coordinator's closed reason
codes and an optional `OperatorReference` (1 to 64 ASCII letters, digits, and
`. _ : / # -`, starting with a letter or digit; required with `other`), checked
before sending. `reconcile` observes the original
supported product receipt from the runtime's saved command. It does not
resubmit a notice. A missing or expired receipt remains uncertain. A Messaging
acceptance is never proof of provider delivery. `retry_same` schedules the
saved command again, unchanged, only when the run's inspection allows it.
`cancel` stops further progression and never undoes a product effect.

Configuration validates a fixed HTTPS endpoint, or an explicit loopback HTTP
endpoint for local development. Deployment prefixes are preserved. Shared
transport disables redirects and ambient proxies; body and header limits apply
to successes and failures. Every refusal is an RFC 9457
`application/problem+json` document with required `type`, `title`, `status`,
`detail`, `code` and `traceId` members and an optional `pointer`. The client accepts it only when its status
equals the answer's, its `traceId` equals the answer's `traceparent` trace,
and its `type` is its `family.reason` code under
`https://id.registrystack.org/problems/registry-coordinator/`; anything else is
a protocol failure. It discards the title, detail and pointer and reports closed error
categories with the answered status and the product's code. The code
vocabulary is listed in the runtime's generated OpenAPI document.

Run `cargo test --locked -p registry-coordinator-client` and
`cargo clippy --locked -p registry-coordinator-client --all-targets -- -D warnings`.
HTTP tests bind disposable loopback sockets. They verify transport behavior,
not product authorization.
