# Registry Coordinator Python binding

This internal PyO3 binding is not published separately. Registry
Coordinator is part of the released `registry-stack-client` wheel from v0.44.0.
Built from source, the internal binding can be used like this, assuming an authorized `permit-notice` Workflow with the shown
input contract:

```python
import registry_coordinator_client as coordinator

client = coordinator.CoordinatorClient("https://coordinator.example.invalid/")
contract = client.workflow(requester_token, "permit-notice")["value"]
# Persist this exact request and key before dispatch, then reuse them for recovery.
request = {
    "workflow": contract["workflow"],
    "workflowRevision": contract["workflowRevision"],
    "input": {"requestId": "one"},
}
started = client.start(requester_token, "permit-notice-0001", request)
run_id = started["value"]["runId"]
status = client.status(requester_token, run_id)
inspection = client.inspect(operator_token, run_id)
recovered = client.reconcile(
    operator_token,
    run_id,
    {"reasonCode": "response-lost", "operatorReference": "INC-4821"},
)
latest = client.list(operator_token, 20, state="attention", attention=True)
cursor = latest["value"].get("nextCursor")
next_page = (
    client.list(operator_token, 20, cursor=cursor, state="attention", attention=True)
    if cursor
    else None
)
current = next(
    step for step in inspection["value"]["steps"]
    if step["step"] == inspection["value"]["run"]["step"]
)
expected = {"step": current["step"], "generation": current["generation"]}
retried = client.retry_same_if(
    operator_token,
    run_id,
    {"reasonCode": "receiver-recovered", "operatorReference": "INC-4822"},
    expected,
)
cancelled = client.cancel(
    operator_token,
    run_id,
    {"reasonCode": "request-withdrawn", "operatorReference": "INC-4823"},
)
```

The computed Workflow revision identifies execution semantics, including the typed input,
graph, declared outcomes, used Operation and Function revisions, and host execution contracts.
Presentation titles and descriptions do not change it. Exact package bytes have a separate
package checksum. Status retains the admitted `workflow` and `workflowRevision` after upgrades.
Inspection adds accepted or unknown `effects` and named completion `waits`, including pinned
revisions, deadlines, next observations, persistent floors, and count/limit. A wait that
follows a BReg Proposal also carries `lastObservation` once a read has answered. A BReg Proposal
wait or an active Casework review wait can carry `requestLink` from its connection's template.
Coordinator keeps original inputs, raw product responses and prepared requests in protected custody.
The reviewed Workflow declares any terminal output projection.

`coordinatorctl types PROJECT --language typescript --output FILE` and the equivalent
`--language python` export typed Workflow wrappers over these source-built client bindings.
Their `start`, `get`, and `cancel` methods pin the compiled revision and check returned workflow
identity and declared outcome names. They add no transport or authorization semantics; runtime
schema checks remain with Coordinator. Regenerate the wrapper when the execution contract changes.

Pass `nextCursor` unchanged with the same caller and filter values. The state
argument accepts one of the eight closed run states. `attention=True` selects
effective state `attention` or `failed`; it can be combined with an exact
state when that is useful. `proposal=` selects runs waiting on that BReg
Proposal, and `turn=` (`"party"`, `"official"` or `"nobody"`) selects runs
whose Proposal wait last showed that turn. `workflow=` selects one workflow,
and `workflow_revision=` and `step=` need it. `failure_code=` is matched
exactly, with `"none"` for runs without a code. `uncertain=`,
`deadline_before=` and `order="deadline"` work for every caller. `current=`,
`waiting=`, `wait_ends_before=` and `open_work=` need inspection access. So does
`ran_out=` (`"wait"` or `"case"`), which selects runs that ran out of time from
`ran_out_after=` until `ran_out_before=`, at most 31 days. `ran_out_step=` is
the step where the run was then. Times
are RFC 3339 strings. With workflow inspection access,
`client.list(operator_token, 20, office="permits")` finds open handovers for
that office, including those on closed runs. Also with inspection access,
`client.list(operator_token, 20, unknown_reminders=True)` finds runs with an
unconfirmed reminder or correction notice, including closed runs without a
handover. `rejected_reminders=True` finds runs with one that was not sent, and
`retry_reminders=True` runs with a correction notice that has not gone out yet.
Use one of the three. `case_reference=` finds the cases with exactly that
reference, for the operators of a workflow. The client sends it as a header,
because proxies write addresses to their logs, and refuses a page with a run
that does not show it (`protocol_failure` is `case-reference-unanswered`).
Adding `office=` limits the results to runs with an open handover for that
office. Inspect a run to read its optional `followUp` and `reminders`. An open
handover has `resolvedAt=None`.
`client.counts(operator_token)` counts current runs in groups, open office
work, runs with an unconfirmed reminder and runs that ran out of time, in the
workflows that the caller may inspect. It takes `workflow=`,
`deadline_before=`, `wait_ends_before=`, `ran_out_after=` and `ran_out_before=`.
To open a group, call `list` with `current=True` and the values of the group,
and use `failure_code="none"` when it is `None`.
`client.history(operator_token, run_id, 20)` reads what happened to one run,
oldest entry first, and requires inspection access. Pass `nextCursor` back as
`cursor=`. Accept a `kind` or `cause` that you do not know. The history never
permits an action: only `recovery` in the inspection does.
For a late decision, `followUp.get("continuation")` gives the linked run ID when
available. The original run stays closed. If the linked run reports
`recovery.get("nextAction") == "reconcile"`, check the original receipt with
`client.reconcile`. Never retry that write. If `followUp.get("noticeRequired")`
is true, the receipt arrived late and the office must record the outcome and notice.
If `followUp.get("requestMayBeOpen")` is true, a withdrawal was never confirmed: the
office looks in Casework whether the request is still open before it closes the work.
Each reminder identifies the step and visit. Its state describes submission to
Messaging. An accepted submission does not confirm delivery.

With workflow recovery access,
`client.reconcile_reminder(operator_token, run_id, step, visit, reason)` checks
one unknown reminder against its original Messaging receipt and never sends the
reminder again. Take `step` and `visit` (1 to 256) from the inspected
`reminders`. A complete answer shows that step and visit as accepted. If the
receipt stays uncertain, inspect the run again.

For a handover whose `resolution` is `"recorded-reference"`,
`client.resolve_follow_up(operator_token, run_id, operator_reference)` records
the responsible office's reference with reason `settled-out-of-band` and leaves
the run's outcome unchanged. For a `"source-confirmation-required"` handover,
`client.confirm_follow_up(operator_token, run_id, reason_code)` asks the service
that issued the receipt to confirm the work. It takes no reference, so `other`
is refused before I/O, and a refusal leaves the handover open.
Where the workflow and deployment authorize a
designated office to act on a late decision,
`client.accept_late_decision(office_token, run_id, operator_reference)` sends
reason `other` and returns the linked run's status. After an uncertain answer,
inspect the original run for `continuation`.
`client.resolve_late_decision(office_token, run_id, outcome_reference, notice_reference)`
records two distinct references on the original run: the office's outcome and
its notice receipt. These three resolution methods return an inspection of the
original run with the handover resolved. Keep personal data out of every
reference.

The client keeps service configuration, but never a bearer token. Supply it
explicitly on each call. The binding never acquires a token and never invents
an idempotency key. `start` requires the key chosen by the caller, 1 to 256
visible ASCII characters, a workflow identifier of up to 64 letters, digits, hyphens, and underscores, and a computed
`workflowRevision` in `sha256:` form with 64 lowercase hexadecimal digits. A fresh start must
match the active revision, or it returns `409 workflow.revision-mismatch`. The binding refuses any other key, workflow, recovery
reason, list limit outside 1 to 100, or run identifier before a request is
sent. Run identifiers are lowercase hyphenated UUIDs. Results use the
canonical Rust client's camel-case wire DTOs inside a `{"kind": "complete", "value": ...}` envelope.
Complete outcome envelopes have no trace field; problem validation still binds the response trace.

Configuration members are keyword arguments: `base_url` (required),
`attempt_timeout_seconds`, `connect_timeout_seconds`,
`maximum_response_bytes`, `user_agent`, `trusted_root_certificates`, and
`maximum_mutation_retries`. Timeouts are seconds, as a finite positive `int` or `float`; the response
bound is an `int`. A `bool` is not a number here. An unknown keyword is a Python `TypeError`.

`CoordinatorClientError` preserves the status and the `family.reason` code of
the Coordinator's RFC 9457 problem document, such as `run.not-visible`, and
never carries the problem's title or detail, a token, a key, a URL, or a
request body. A refusal counts as a `problem` only when it is an exact
`application/problem+json` document whose status, type, and trace agree with
the answer; anything else is a `protocol` failure. Its `kind` is one of `configuration`, `invalid-request`,
`transport`, `problem`, or `protocol`; `protocol_failure` is one of
`header-bounds`, `media-type`, `body`, `problem`, `status`,
`case-reference-unanswered`, or `protocol`.

The only resend is the Rust client's bounded same-key retry of `start`. An
admission whose outcome is unknown (a timeout or broken exchange after it was
sent, an unusable answer, or a 5xx) is resent identically under the same key up
to `maximum_mutation_retries` times: 0 to 2, default 2, and 0 sends it once. A 4xx
answer is never resent. Every other method sends exactly one request and
takes no idempotency key, so after an unknown outcome read the run before
asking again. When the returned `CoordinatorClientError` still reports
`outcome_unknown`, the run may have been admitted: recover by sending `start`
again with the same service identity, key, workflow, revision, and input, because a new key can
create another run. A key is scoped to the caller and the workflow, so the same key
under two workflows starts two runs, and an allowed workflow the deployment does not
serve is refused with 404 `workflow.not-served`, a known outcome never resent.
`outcome_unknown` is false for a configuration or request
defect, a connection never established, and every 4xx refusal.

`retry_same_if` binds acceptance to the exact Coordinator step name and
positive generation from the caller's latest inspection. Coordinator refuses
the request if either value is stale. The legacy `retry_same` remains
available for callers that do not supply that freshness check. `cancel_if`
does the same for a cancel, which cannot be undone. Its `held` says whether the
inspected run had the failure code `definition-refused`: such a run ends without
its cancel route. `checked` (`"receiver"`, or `"payment-provider"` for a payout)
ends a run whose command is in doubt, after somebody looked for the effect
there. It takes an `operatorReference` and the `attempt` of the inspected step: if
Coordinator sent the command again since then, it refuses the cancel. Inspection's
optional `recovery.retryAuthorized` member is absent for an older Coordinator
and otherwise preserves the caller-specific `True` or `False`. An explicit
`None` is refused as a malformed response.

`reconcile`, `retry_same`, `retry_same_if`, `cancel`, and `cancel_if` take a structured reason mapping
`{"reasonCode": ..., "operatorReference": ...}` using Coordinator's closed reason
codes and an optional `operatorReference` (1 to 64 ASCII letters, digits, and
`. _ : / # -`, starting with a letter or digit, required when `reasonCode` is
`"other"`), checked before sending. `reconcile_reminder` takes the same mapping,
and its `visit` is an `int`, never a `bool`. Each reference argument of the
office actions follows the `operatorReference` syntax and is checked before
sending. `reconcile` observes the original supported
product receipt from the runtime's saved command. It never resubmits it. A missing
or expired receipt remains uncertain. `cancel` never undoes a product effect.
Deployment-wide operator routes are not part of this binding: `coordinatorctl` owns them.

This crate is private and does not publish a standalone Python distribution.

The client accepts development-marked responses by default. Set `refuse_development_peer=True` when constructing the client to reject them.
