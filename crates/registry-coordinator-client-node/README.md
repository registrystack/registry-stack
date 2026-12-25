# Registry Coordinator Node binding

This internal napi-rs binding joined the unified Node package in the v0.44.0
client roster. Install `@registrystack/client-node` for v0.49.0 and later.

Each operation accepts the bearer token for that call. `workflow(token, workflow)` discovers
the active permitted contract and computed `workflowRevision` under current start authority.
`start(token, idempotencyKey, request)` takes `{workflow, workflowRevision, input}` and the caller's
chosen key. A fresh start must match the active revision, or it returns
`409 workflow.revision-mismatch`. Retain the original identity, key, revision, and input when
recovering an unknown admission, including after activation changes. The binding never acquires a
token or invents a key. `start` resends an admission whose outcome is unknown,
identically and under the caller's same key, at most `maximumMutationRetries` times
(default 2, at most 2, 0 disables); a 4xx refusal is never resent. A key is
scoped to the caller and the workflow, so the same key under two workflows starts two
runs, and an allowed workflow the deployment does not serve is refused with 404
`workflow.not-served`, a known outcome never resent. All other methods send
one request. `reconcile` reads the receipt for the original operation and updates
recovery state without resubmitting the operation. `retrySame`, `retrySameIf`, `cancel`, and `cancelIf`
take no idempotency key, so after an unknown outcome read the run before
asking again. Use `coordinatorctl` for deployment, restore and retention.

`retrySameIf(token, runId, reason, { step, generation })` is the conditional
form for an operator interface. The step must be a Coordinator name and the
generation must be a positive safe integer. Coordinator refuses the request
if either value no longer matches the current job. The legacy `retrySame`
method remains available for callers that do not supply that freshness check.
`cancelIf(token, runId, reason, { step, generation, held })` does the same for a
cancel, which cannot be undone. `held` says whether the inspected run had the
failure code `definition-refused`: such a run ends without its cancel route.
`checked` (`'receiver'`, or `'payment-provider'` for a payout) ends a run whose
command is in doubt, after somebody looked for the effect there. It takes an
`operatorReference` and the `attempt` of the inspected step: if Coordinator sent
the command again since then, it refuses the cancel.
Inspection's optional `recovery.retryAuthorized` is absent for an older
Coordinator and otherwise preserves the caller-specific `true` or `false`.

The computed Workflow revision identifies execution semantics, including the typed input,
graph, declared outcomes, used Operation and Function revisions, and host execution contracts.
Presentation titles and descriptions do not change it. Exact package bytes have a separate
package checksum. Status retains the admitted `workflow` and `workflowRevision` after upgrades.
Inspection adds accepted or unknown `effects` and named completion `waits`, including pinned
revisions, deadlines, next observations, persistent floors, and count/limit. A wait that
follows a BReg Proposal also carries `lastObservation` once a read has answered. A BReg Proposal
wait or an active Casework review wait can carry `requestLink` from its connection's template.
When present, `followUp` identifies the office, work and resolution rule. An open handover
has `resolvedAt: null` and may link to the original Casework request.
For a late decision, `followUp.continuation` gives the linked run ID when available.
The original run stays closed. If the linked run reports `recovery.nextAction` as
`reconcile`, check the original receipt with `reconcile`. Never retry that write.
If `followUp.noticeRequired` is true, the receipt
arrived late and the office must record the outcome and notice.
If `followUp.requestMayBeOpen` is true, a withdrawal was never confirmed: the office looks
in Casework whether the request is still open before it closes the work. Optional `reminders`
record the state for each wait visit. Messaging acceptance does not confirm delivery.
Coordinator keeps original inputs, raw product responses and prepared requests in protected custody.
The reviewed Workflow declares any terminal output projection.

`coordinatorctl types PROJECT --language typescript --output FILE` and the equivalent
`--language python` export typed Workflow wrappers over these source-built client bindings.
Their `start`, `get`, and `cancel` methods pin the compiled revision and check returned workflow
identity and declared outcome names. They add no transport or authorization semantics; runtime
schema checks remain with Coordinator. Regenerate the wrapper when the execution contract changes.

Use named filters to find open work. Keep the same filters on each page.

```js
let cursor;
do {
  const page = await client.list(token, 20, { office: 'permits', cursor });
  for (const run of page.value.runs) console.log(run.runId);
  cursor = page.value.nextCursor;
} while (cursor);
```

`list(token, limit, filters?)` reads one page. `attention: true` selects
runs whose effective state is `attention` or `failed`; `state` accepts any one
of the eight closed run states. `proposal` selects runs waiting on that BReg
Proposal, and `turn` (`'party'`, `'official'` or `'nobody'`) selects runs whose
Proposal wait last showed that turn. `outcome` selects finished runs with the
exact named outcome. `workflow` selects one workflow, and `workflowRevision`
and `step` need it. `failureCode` is matched exactly, with `'none'` for runs
without a code. `uncertain`, `deadlineBefore` and `order: 'deadline'` work for
every caller. `current`, `waiting`, `waitEndsBefore` and `openWork` require
inspection access. So does `ranOut` (`'wait'` or `'case'`), which selects runs
that ran out of time from `ranOutAfter` until `ranOutBefore`, at most 31 days.
`ranOutStep` is the step where the run was then. Times are RFC 3339 strings. `office` requires inspection access and selects open
handovers for that office, including those on closed runs. Set `unknownReminders`
to `true` to find unconfirmed reminders and correction notices even without a
handover, `retryReminders` to find notices that have not gone out yet, or
`rejectedReminders` to find those that were not sent. Use one of the three. This also requires inspection access. When you supply both filters, a run must match both.
`caseReference` finds the cases with exactly that reference, for the operators
of a workflow. The client sends it as a header, because proxies write addresses
to their logs, and refuses a page with a run that does not show it
(`protocolFailure` is `case-reference-unanswered`).
False, null or omission leaves the reminder filter off. Invalid cursors and
filters fail before I/O.

`counts(token, query?)` counts current runs in groups, open office work, runs
with an unconfirmed reminder and runs that ran out of time, in the workflows
that the caller may inspect. `query` takes `workflow`, `deadlineBefore`,
`waitEndsBefore`, `ranOutAfter` and `ranOutBefore`. To
open a group, call `list` with `current: true` and the values of the group,
and use `failureCode: 'none'` when it is null.

`history(token, runId, limit, cursor?)` reads what happened to one run, oldest
entry first, and requires inspection access. Accept a `kind` or `cause` that
you do not know. The history never permits an action: only `recovery` in the
inspection does.

Each office action sends a single request. Inspect the original run again if
the response is lost. Use non-personal ticket references.

- `reconcileReminder(token, runId, step, visit, reason)` checks the original
  receipt for the visit shown by `inspect`. It never resends the message.
- `resolveFollowUp(token, runId, operatorReference)` records an external
  settlement when the handover accepts a recorded reference.
- `confirmFollowUp(token, runId, reasonCode)` asks the service that issued a
  handover's receipt to confirm the work. It takes no reference, so `'other'`
  is refused before I/O. A refusal leaves the handover open.
- `acceptLateDecision(token, runId, operatorReference)` requires the designated
  office's authorization. It returns the linked run's status.
- `resolveLateDecision(token, runId, outcomeReference, noticeReference)` records
  the office outcome and notice receipt with two distinct references.

Configuration, request documents, UUIDs, and JavaScript integer bounds are
checked before I/O. Errors expose a fixed safe message and the closed failure
category. A refusal is a `problem` error only when the service answered an
exact RFC 9457 `application/problem+json` document whose status, type and
trace agree with the answer; its `family.reason` code stays a string because
the Coordinator contract authors the vocabulary. Problem titles and details,
credentials, request bodies, and transport chains are not copied into errors.

The client accepts development-marked responses by default. Set `refuseDevelopmentPeer: true` when constructing the client to reject them.
